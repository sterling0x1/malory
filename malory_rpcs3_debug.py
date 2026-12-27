"""Malory PS3 debugger for a stock RPCS3. GPL-3.0-or-later.

What a stock RPCS3 allows from outside, and what Malory therefore offers:

  Code view   PowerPC (Cell PPU, big-endian) disassembly of guest memory with the bundled Capstone, and an
              assembler (bundled Keystone) for patches.
  Watch       x86 hardware debug registers set with ptrace on the host bytes behind a guest address (both RPCS3 views
              of guest memory when the second one exists). Every write (or access) traps; the game keeps running.
              A hit names the RPCS3 thread (PPU threads are named after the PS3 thread) and the host instruction.
              It cannot name the PPU instruction: with the PPU recompiler (LLVM, the default) the game runs as
              compiled host code and the guest program counter is not kept up to date. This is a limit of
              watching from outside, not something Malory can fix without a custom RPCS3.
  Patches     RPCS3 compiles PPU code ahead of time, so writing new instructions into guest memory usually changes
              nothing. Code edits are saved as RPCS3 patches instead (patches/imported_patch.yml, enabled in
              patch_config.yml) and apply the next time the game boots. "Write now" is offered as well: it only
              takes effect with the PPU Interpreter or for code RPCS3 has not compiled yet.

NOT verified on a real RPCS3: the patch_config.yml nesting (hash > patch > title > serial > version > Enabled) and the
thread naming are from RPCS3's source and documentation as recalled.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import tempfile
import threading
import time
import uuid

from malory_azahar_gdb import _arm64_assembler, _capstone
from malory_mgba_direct import DirectUnavailable, read_process, write_process
from malory_userfiles import write_user_file
from malory_pine import PineError
from malory_pcsx2_debug import EeTracer, RW_ACCESS, RW_WRITE
from malory_rpcs3 import (GUEST_SPAN, Rpcs3Error, find_config_dir, region_name, _parse_guest, _maps)
from malory_rpcs3_code import (CodeMap, GPR_INDEXES, exact_from_registers, store_width, stores_in)
from malory_rpcs3_cache import inspect as inspect_cache
from malory_rpcs3_live import AllStopped, LiveEdits, LiveError, cia_evidence
from malory_rpcs3_regs import (Layout, RBP_INDEX, format_context, in_code, read_context, register_evidence,
                                   store_fixes)
from malory_vbam_native_debug import NativeDebugUnavailable, _libc

PTRACE_GETREGS = 12
RIP_INDEX = 16                       # user_regs_struct: r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip
WATCH_SECONDS = 60
WATCH_HIT_LIMIT = 50000
KEEP_SITES = 24
NOP = bytes.fromhex('60000000')
PATCH_VERSION_LINE = 'Version: 1.2'
NAME_PREFIX = 'Malory '


class Rpcs3DebugError(Exception):
    pass


# ------------------------------------------------------------------ PowerPC
def decode_ppc(data, address):
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_PPC, cs.CS_MODE_64 | cs.CS_MODE_BIG_ENDIAN)
    rows = []
    for at in range(0, len(data) - 3, 4):
        word = bytes(data[at:at + 4])
        insn = next(engine.disasm(word, address + at, 1), None)
        row = {'address': f'0x{address + at:08X}', 'bytes': word.hex().upper(), 'size': 4,
               'mnemonic': insn.mnemonic if insn else '.long',
               'op_str': insn.op_str if insn else f'0x{int.from_bytes(word, "big"):08X}'}
        row['text'] = f"{row['mnemonic']} {row['op_str']}".strip()
        target = re.search(r'(?:^|,\s*)(0x[0-9a-fA-F]+)$', row['op_str']) if insn and insn.mnemonic.startswith('b') else None
        if target:
            row['target'] = f'0x{int(target.group(1), 16):08X}'
        rows.append(row)
    return rows


_REG = re.compile(r'(?<![\w.])(?:%?r|%?f)(\d{1,2})\b')


def assemble_ppc(text, address):
    """Keystone's PPC parser wants bare register numbers ('li 3, 1'); accept the usual r3 / f1 / sp spelling."""
    source = str(text or '').strip()
    if not source:
        raise Rpcs3DebugError('Type an instruction, e.g. "li r3, 1" or "nop"')
    source = re.sub(r'\bsp\b', '1', re.sub(r'\brtoc\b', '2', source))
    source = _REG.sub(r'\1', source)
    ks = _arm64_assembler()
    engine = ks.Ks(ks.KS_ARCH_PPC, ks.KS_MODE_PPC64 | ks.KS_MODE_BIG_ENDIAN)
    try:
        encoded, _ = engine.asm(source, address)
    except Exception as exc:                 # keystone raises KsError
        raise Rpcs3DebugError(f'Cannot assemble "{text}": {exc}') from exc
    if not encoded or len(encoded) % 4:
        raise Rpcs3DebugError('Assembler produced no whole instructions')
    return bytes(encoded)


def host_instruction(code, rip):
    """The x86 instruction that ended right before rip (a data watch traps after it ran). Best effort."""
    return host_instruction_info(code, rip)[1]


_MEM_DEST = ('byte ptr [', 'word ptr [', 'dword ptr [', 'qword ptr [')


def host_store_size(code, rip):
    """Byte size of the x86 instruction before rip if it is a store (memory destination), else None."""
    size, text = host_instruction_info(code, rip)
    operands = text.split(' ', 1)[1] if ' ' in text else ''
    return size if size and operands.startswith(_MEM_DEST) else None


def host_instruction_info(code, rip):
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    best = None
    for size in range(2, min(15, len(code)) + 1):
        piece = code[len(code) - size:]
        insn = next(engine.disasm(piece, rip - size, 1), None)
        if insn is not None and insn.size == size:
            text = f'{insn.mnemonic} {insn.op_str}'.strip()
            if '[' in text and (best is None or '[' not in best[1]):
                best = (size, text)
            elif best is None:
                best = (size, text)
    return best if best else (0, '')


# ------------------------------------------------------------------ RPCS3 patch files (text level, block owned by us)
def _q(text):
    return '"' + str(text).replace('\\', '\\\\').replace('"', '\\"') + '"'


def _indent(line):
    return len(line) - len(line.lstrip(' '))


def _content(line):
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith('#')


def _top_block(lines, key):
    """(start, end) line indexes of top-level `key:` and its children, else None."""
    pattern = re.compile(r'^' + re.escape(key) + r'\s*:\s*(#.*)?$')
    for i, line in enumerate(lines):
        if pattern.match(line):
            end = i + 1
            while end < len(lines) and (not _content(lines[end]) or _indent(lines[end]) > 0):
                end += 1
            while end > i + 1 and not lines[end - 1].strip():
                end -= 1
            return i, end
    return None


def _child_indent(lines, start, end):
    for line in lines[start + 1:end]:
        if _content(line):
            return _indent(line)
    return 2


def _remove_child(lines, start, end, name):
    """Remove child `name` (quoted or not) of the block lines[start:end]; returns the new end."""
    unit = _child_indent(lines, start, end)
    wanted = {_q(name) + ':', name + ':'}
    for i in range(start + 1, end):
        line = lines[i]
        stripped = line.strip()
        if _content(line) and _indent(line) == unit and any(stripped == w or stripped.startswith(w + ' ')
                                                             for w in wanted):
            stop = i + 1
            while stop < end and (not _content(lines[stop]) or _indent(lines[stop]) > unit):
                stop += 1
            del lines[i:stop]
            return end - (stop - i)
    return end


def _upsert(text, key, name, body_lines):
    """Put `name:` + body under top-level `key`, replacing an older copy. body_lines are relative (indent 0 = child
    of name). Returns new text. Never touches any other entry."""
    lines = text.split('\n') if text else []
    block = _top_block(lines, key)
    if block is None:
        while lines and not lines[-1].strip():
            lines.pop()
        lines += ['', key + ':']
        block = (len(lines) - 1, len(lines))
    start, end = block
    end = _remove_child(lines, start, end, name)
    unit = _child_indent(lines, start, end) if end > start + 1 else 2
    insert = [' ' * unit + _q(name) + ':'] + [' ' * (unit + 2) + b if b else '' for b in body_lines]
    lines[end:end] = insert
    return '\n'.join(lines).rstrip('\n') + '\n'


def _remove(text, key, name):
    lines = text.split('\n') if text else []
    block = _top_block(lines, key)
    if block is None:
        return text
    start, end = block
    end = _remove_child(lines, start, end, name)
    if not any(_content(line) for line in lines[start + 1:end]):
        del lines[start:end]
        while start > 0 and start <= len(lines) and not lines[start - 1].strip() and (
                start == len(lines) or not lines[start].strip()):
            del lines[start - 1]
            start -= 1
    return '\n'.join(lines).rstrip('\n') + '\n'


def patch_body(entry, title, serial, version):
    rows = [f'- [ be32, 0x{int(entry["address"], 16) + i * 4:08X}, 0x{entry["after"][i * 8:i * 8 + 8]} ]'
            for i in range(len(entry['after']) // 8)]
    return (['Games:', '  ' + _q(title or serial) + ':', f'    {serial}: [ {_q(version or "All")} ]',
             'Author: Malory', 'Notes: ' + _q('Saved from Malory at ' + entry['address']),
             'Patch Version: 1.0', 'Patch:'] + ['  ' + r for r in rows])


def config_body(title, serial, version, enabled):
    return [_q(title or serial) + ':', f'  {serial}:', f'    {_q(version or "All")}:',
            f'      Enabled: {"true" if enabled else "false"}']


def _atomic_write(path, text):
    # Readable by RPCS3: keeps the file's owner and mode (the backend runs as root; a 0600 root file is unreadable
    # to RPCS3, which silently dropped saved patches and RPCS3's own patch settings).
    write_user_file(path, text)


def _read_text(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return ''


class PatchFiles:
    """RPCS3's own files. Malory only adds, replaces or removes blocks named 'Malory …' that it wrote."""

    def __init__(self, config_dir):
        self.config_dir = config_dir
        self.patch_path = os.path.join(config_dir, 'patches', 'imported_patch.yml')
        conf = os.path.join(config_dir, 'config')
        self.config_path = os.path.join(conf if os.path.isdir(conf) else config_dir, 'patch_config.yml')

    def write(self, exe_hash, entry, title, serial, version):
        name = NAME_PREFIX + entry['name'] + ' #' + entry['id'][:6]
        text = _read_text(self.patch_path)
        if text.strip() and not re.search(r'^Version\s*:', text, re.M):
            raise Rpcs3DebugError('RPCS3\'s imported_patch.yml is in the old format; Malory will not rewrite it. '
                                  'Open it once in RPCS3\'s Patch Manager to update it, then save again.')
        if not text.strip():
            text = PATCH_VERSION_LINE + '\n'
        _atomic_write(self.patch_path, _upsert(text, exe_hash, name, patch_body(entry, title, serial, version)))
        conf = _read_text(self.config_path)
        _atomic_write(self.config_path, _upsert(conf, exe_hash, name,
                                                config_body(title, serial, version, entry.get('enabled', True))))
        return name

    def remove(self, exe_hash, entry):
        name = NAME_PREFIX + entry['name'] + ' #' + entry['id'][:6]
        for path in (self.patch_path, self.config_path):
            text = _read_text(path)
            if text:
                _atomic_write(path, _remove(text, exe_hash, name))


# ------------------------------------------------------------------ debugger
class Rpcs3Debugger:
    def __init__(self, service, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 tracer_factory=EeTracer, config_dir_fn=find_config_dir, maps_fn=_maps):
        self.service = service
        self.patch_dir = os.path.join(settings_dir, 'rpcs3-patches') if settings_dir else None
        self.read_fn, self.write_fn = read_fn, write_fn
        self.tracer_factory, self.config_dir_fn = tracer_factory, config_dir_fn
        self._lock = threading.RLock()
        self._tracer = None
        self._watch = None
        self._sites = {}
        self._last_value = None
        self.maps_fn = maps_fn
        self._codemap = None
        self._live = None
        self._live_since = float('inf')
        self._hit_stores = {}           # PS3 store address -> {(compiled x86 store address, size)} seen by watches
        self._regs_layout = None        # (pid, base, Layout)
        self._ppu_pointers = {}         # (pid, tid) -> ppu_thread address seen while the thread ran compiled code
        self.stopper = AllStopped

    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported PS3 debugger request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (Rpcs3DebugError, Rpcs3Error, LiveError, PineError, NativeDebugUnavailable, DirectUnavailable, ValueError, KeyError,
                    TypeError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        with self._lock:
            self._stop_watch()
            if self._live is not None:
                try:
                    self._live.undo_all()
                except Exception:
                    pass
                self._live = None

    def _inst(self):
        return self.service.instance()

    # -------------------------------------------------------------- status
    def _do_status(self, _args):
        inst = self._inst()
        self._expire_watch()
        conf = self.config_dir_fn(inst.pid)
        return {'pid': inst.pid, 'serial': inst.serial, 'title': inst.title, 'version': inst.version,
                'exe_hash': inst.exe_hash, 'patch_folder': (conf.split('/root', 1)[-1] + '/patches') if conf else None,
                'watch': self._watch_view(), 'notes': [
                    'Watches keep the game running and name the RPCS3 thread and host instruction; the PPU '
                    'instruction itself is not visible from outside RPCS3.',
                    'Code edits are saved as RPCS3 patches and apply the next time the game boots.']}

    _do_connect = _do_status

    def _do_probe(self, _args):
        result = self.service.request('probe', {}).get('result') or {'steps': []}
        try:                                   # read-only look at RPCS3's saved compiled code (full piece map)
            inst = self._inst()
            cache = inspect_cache(inst.pid, inst.serial)
            detail = cache['detail']
            pieces = cache.get('addresses') or set()
            if pieces:
                import bisect
                starts = self._code_map(inst).starts
                missing = sum(1 for a in pieces
                              if not (bisect.bisect_left(starts, a) < len(starts)
                                      and starts[bisect.bisect_left(starts, a)] == a))
                detail += (f' · {len(pieces) - missing:,} of {len(pieces):,} sampled pieces are in RPCS3\'s lookup '
                           f'table ({missing:,} only in the cache)')
            result['steps'].append({'step': 'Compiled-code cache (for full live edits)', 'ok': cache['ok'],
                                    'detail': detail})
        except Exception as exc:
            result['steps'].append({'step': 'Compiled-code cache (for full live edits)', 'ok': False,
                                    'detail': str(exc)})
        try:
            info = self._do_code_map({})
            result['steps'].append({'step': 'PS3 code behind watch hits', 'ok': info['found'] and info['functions'] > 0,
                                    'detail': (f"{info['functions']:,} compiled PS3 functions mapped"
                                               if info['functions'] else info['error'])})
        except Exception as exc:          # probe reports, never fails
            result['steps'].append({'step': 'PS3 code behind watch hits', 'ok': False, 'detail': str(exc)})
        try:
            live = self._live_edits(self._inst())
            if not live.cia_looked:
                live.cia_report = cia_evidence(live.cm, self.read_fn, live.inst.pid)
                live.cia_offset, live.cia_looked = live.cia_report['offset'], True
            full = live.cia_offset is not None
            first = live.cm.starts[0]
            try:                                   # harmless: identical bytes written back
                same = self.read_fn(live.inst.pid, live._entry_address(first), 8)
                live.write_table(live._entry_address(first), same)
                live.write_guest(first, self.read_fn(live.inst.pid, live.inst.base + first, 4))
                writes = f"writes OK (table: {live.methods['table']}, PS3 code: {live.methods['ps3']})"
            except Exception as exc:
                full, writes = False, str(exc)
            result['steps'].append({'step': 'Live code edits (experimental)', 'ok': full, 'detail': writes + '; ' + (
                'ready: ' + live.cia_report['detail'] if full else
                'partial: edits only take effect when the code is reached after a call returns or through a '
                'function pointer; ' + live.cia_report['detail'])})
        except Exception as exc:
            result['steps'].append({'step': 'Live code edits (experimental)', 'ok': False, 'detail': str(exc)})
        try:
            layout = self._layout(self._inst())
            detail = layout.detail()
            ok = layout.gpr is not None
            if self._tracer is None:
                try:
                    read = self._do_registers({})
                    ok, detail = True, f"{len(read['threads'])} PPU thread(s) read; " + layout.detail()
                except Exception as exc:          # probe reports, never fails
                    detail = f'{exc} · ' + detail
            result['steps'].append({'step': 'Registers', 'ok': ok, 'detail': detail})
        except Exception as exc:
            result['steps'].append({'step': 'Registers', 'ok': False, 'detail': str(exc)})
        return result

    # -------------------------------------------------------------- code view
    def _do_disassemble(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        count = max(1, min(int(args.get('count', 24)), 96))
        before = max(0, min(int(args.get('before', 0)), 48))
        start = max(0, address - before * 4)
        try:
            data = self.read_fn(inst.pid, inst.base + start, (count + before) * 4)
        except (OSError, DirectUnavailable) as exc:
            raise Rpcs3Error(f'0x{start:08X} is not mapped in this game right now') from exc
        return {'rows': decode_ppc(data, start), 'address': f'0x{address:08X}', 'region': region_name(address),
                'decoder': _capstone()[1] + ' · PowerPC 64 big-endian'}

    def _do_assemble(self, args):
        address = _parse_guest(args.get('address')) & ~3
        data = assemble_ppc(args.get('text'), address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': decode_ppc(data, address)}

    def _do_decode(self, args):
        """Preview typed opcode hex (whole 4-byte instructions) as PowerPC."""
        address = _parse_guest(args.get('address')) & ~3
        data = self._patch_bytes({'hex': args.get('hex')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': decode_ppc(data, address)}

    def _live_edits(self, inst):
        live = self._live
        if live is not None and (live.inst.pid, live.inst.base, live.inst.started) != (inst.pid, inst.base, inst.started):
            live = self._live = None            # RPCS3 restarted: the old process and its edits are gone
        if live is None:
            cm = self._code_map(inst)
            if cm.table is None or not cm.starts:
                raise LiveError(cm.error or 'RPCS3\'s compiled-code table was not found, so live edits are not possible '
                                            'here. Save the edit as an RPCS3 patch instead.')
            live = self._live = LiveEdits(inst, cm, self.read_fn)
        return live

    def _live_view(self):
        live = self._live
        return {'edits': live.listing() if live else [], 'methods': dict(live.methods) if live else {},
                'cia_offset': None if not live or live.cia_offset is None else f'0x{live.cia_offset:X}',
                'checked': bool(live and live.cia_looked)}

    def _do_live_apply(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        data = self._patch_bytes(args, address)
        expected = args.get('expected')
        before = self.read_fn(inst.pid, inst.base + address, len(data))
        live = self._live_edits(inst)
        already = any(e['address'] == f'0x{address:08X}' for e in live.listing())
        expected = re.sub(r'\s', '', str(expected or '')).upper()
        if expected and not already and not before.hex().upper().startswith(expected[:len(data) * 2]):
            raise Rpcs3DebugError('The code changed since you read it; refresh first')
        self._stop_watch()                      # the watch and the patcher both need ptrace
        result = live.apply(address, data)
        self._live_since = time.time()
        paired = []
        for at in range(address, address + len(data), 4):
            if data[at - address:at - address + 4] != NOP:
                continue
            for host, size in sorted(self._hit_stores.get(at, ())):
                if live.host_nop(at, host, size):
                    paired.append(f'0x{host:X}')
        result['compiled_nops'] = paired
        note = ('Live: the compiled store your watch caught is disabled too, so this NOP holds on every path. '
                'Undo live edit restores it.' if paired else
                'Live: this code now runs through RPCS3\'s interpreter with your edit; the rest of the game stays '
                'compiled. If the game was already inside this code, the edit applies the next time it is entered. '
                'Undo live edit restores it.' if result['full'] else
                'Live (partial): the edit takes effect when this code is reached after a call returns or through a '
                'function pointer. Direct jumps from other compiled code still run the old version, because RPCS3\'s '
                'current-address field could not be located in this build.')
        return {'address': f'0x{address:08X}', 'before': before.hex().upper(), 'after': data.hex().upper(),
                'note': note, 'live': self._live_view(), **result}

    def _do_live_undo(self, args):
        address = _parse_guest(args.get('address')) & ~3
        if self._live is None or not self._live.chunks:
            raise Rpcs3DebugError('No live edit is active')
        self._stop_watch()
        if not self._live.undo(address):
            raise Rpcs3DebugError('No live edit at this address')
        return {'live': self._live_view(), 'note': 'Live edit undone; the original compiled code runs again.'}

    def _do_live_undo_all(self, _args):
        self._stop_watch()
        count = self._live.undo_all() if self._live else 0
        return {'live': self._live_view(), 'note': f'{count} live edit(s) undone.'}

    def _do_live_list(self, _args):
        return {'live': self._live_view()}

    def _patch_bytes(self, args, address):
        if args.get('nop'):
            count = max(1, min(int(args.get('count', 1)), 16))
            return NOP * count
        if args.get('hex'):
            raw = re.sub(r'[\s:]', '', str(args['hex']))
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{8}){1,16}', raw):
                raise Rpcs3DebugError('Patch bytes must be whole 4-byte instructions in hex')
            return bytes.fromhex(raw)
        return assemble_ppc(args.get('text'), address)

    # -------------------------------------------------------------- saved patches
    def _patch_file(self, serial):
        if not self.patch_dir:
            raise Rpcs3DebugError('No settings folder for PS3 patches')
        if not re.fullmatch(r'[A-Z0-9_-]{4,16}', serial or ''):
            raise Rpcs3DebugError('This game has no PS3 serial to save patches under')
        return os.path.join(self.patch_dir, serial + '.json')

    def _load(self, serial):
        try:
            with open(self._patch_file(serial)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []

    def _store(self, serial, entries):
        _atomic_write(self._patch_file(serial), json.dumps(entries, indent=1))

    def _files(self, inst):
        conf = self.config_dir_fn(inst.pid)
        if not conf:
            raise Rpcs3DebugError('RPCS3\'s settings folder was not found, so the patch cannot be saved where RPCS3 '
                                  'reads it. Open the Probe to see where Malory looked.')
        if not inst.exe_hash:
            raise Rpcs3DebugError('RPCS3 has not reported this game\'s PPU hash yet (it is written to RPCS3.log '
                                  'during boot). Let the game reach gameplay, then save again.')
        return PatchFiles(conf)

    def _do_patch_list(self, args):
        serial = args.get('serial') or self._inst().serial
        return {'serial': serial, 'patches': self._load(serial)}

    def _do_patch_save(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address')) & ~3
        live = self._live if self._live is not None and self._live.inst.pid == inst.pid else None
        if args.get('live'):
            found = live.group(address) if live else None
            if found is None:
                raise Rpcs3DebugError('No live edit at this address to save')
            address, length = found
            while address >= 4 and live.group(address - 4):            # neighbouring live edits save together
                address -= 4; length += 4
            while live.group(address + length):
                length += 4
            data = self.read_fn(inst.pid, inst.base + address, length)
        else:
            data = self._patch_bytes(args, address)
        # The original is what the game's code holds: read from RPCS3, with any live edit taken out, for the
        # full length of the patch (a two-instruction edit needs both original words).
        try:
            before = (live.original(address, len(data)) if live
                      else self.read_fn(inst.pid, inst.base + address, len(data)))
        except (OSError, DirectUnavailable):
            original = re.sub(r'\s', '', str(args.get('before') or ''))
            before = bytes.fromhex(original) if re.fullmatch(r'(?:[0-9A-Fa-f]{2})+', original) else b''
        if len(before) != len(data):
            raise Rpcs3DebugError('Could not read the original code to save with the patch')
        if before == data:
            raise Rpcs3DebugError('This patch changes nothing')
        files = self._files(inst)
        entries = [e for e in self._load(inst.serial) if not (e.get('address') == f'0x{address:08X}'
                                                             and e.get('exe_hash') == inst.exe_hash)]
        entry = {'id': uuid.uuid4().hex, 'name': re.sub(r'[\r\n#"]', ' ', str(args.get('name') or '')).strip()[:48]
                 or f'Patch 0x{address:08X}', 'address': f'0x{address:08X}', 'before': before.hex().upper(),
                 'after': data.hex().upper(), 'exe_hash': inst.exe_hash, 'enabled': True, 'saved': int(time.time()),
                 'game': inst.title or inst.serial, 'game_version': inst.version or ''}
        entry['rpcs3_name'] = files.write(inst.exe_hash, entry, inst.title, inst.serial, inst.version)
        entries.append(entry)
        self._store(inst.serial, entries)
        live_note = self._live_saved(inst, entry, True) if args.get('apply_now', True) else ''
        return {'serial': inst.serial, 'patches': entries, 'patch': entry,
                'note': 'Saved to RPCS3 (imported_patch.yml, enabled in patch_config.yml): RPCS3 applies it every time '
                        'this game boots.' + live_note + ' If RPCS3\'s Patch Manager is open, close it without saving '
                        'first.'}

    def _live_saved(self, inst, entry, on):
        """Make a saved patch take effect in the running game now (RPCS3 itself only applies patches at boot), or
        take it back out. Only applied where the running game's original code is what the patch was saved from."""
        try:
            address = int(entry['address'], 16)
            after, before = bytes.fromhex(entry['after']), bytes.fromhex(entry['before'])
            live = self._live_edits(inst)
            current = self.read_fn(inst.pid, inst.base + address, len(after))
            if on:
                if current == after:
                    return ' It is already active in the running game.'
                if live.original(address, len(after)) != before:
                    return (' Not applied to the running game now: the code there is different from when the patch '
                            'was saved (another game version, or another live edit).')
                self._do_live_apply({'address': entry['address'], 'hex': entry['after']})
                return ' Applied to the running game now, as a live edit (no reboot needed).'
            if live.group(address):
                self._do_live_undo({'address': entry['address']})
                return ' Removed from the running game now.'
            if current == after:                   # RPCS3 applied it at boot: put the original code back, live
                self._do_live_apply({'address': entry['address'], 'hex': entry['before']})
                return ' Removed from the running game now (a live edit puts the original code back).'
            return ''
        except Exception as exc:                   # the saved patch stands either way
            return f' (Not changed in the running game now: {exc}. RPCS3 picks it up at the next boot.)'

    def _change(self, args, fn):
        inst = self._inst()
        entries = self._load(inst.serial)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise Rpcs3DebugError('Saved patch not found')
        files = self._files(inst) if entry.get('exe_hash') else None
        if files:
            files.remove(entry['exe_hash'], entry)
        was_on = bool(entry.get('enabled'))
        keep = fn(entries, entry)
        if keep and files:
            entry['rpcs3_name'] = files.write(entry['exe_hash'], entry, inst.title, inst.serial, inst.version)
        self._store(inst.serial, entries)
        now_on = keep and bool(entry.get('enabled'))
        live_note = self._live_saved(inst, entry, now_on) if was_on != now_on else ''
        return {'serial': inst.serial, 'patches': entries,
                'note': ('RPCS3 applies this from the next boot.' if now_on else 'RPCS3 no longer applies this.')
                        + live_note}

    def _do_patch_toggle(self, args):
        def fn(_entries, entry):
            entry['enabled'] = bool(args['enabled']) if 'enabled' in args else not entry.get('enabled')
            return True
        return self._change(args, fn)

    def _do_patch_rename(self, args):
        def fn(_entries, entry):
            entry['name'] = re.sub(r'[\r\n#"]', ' ', str(args.get('name') or '')).strip()[:48] or entry['name']
            return True
        return self._change(args, fn)

    def _do_patch_delete(self, args):
        def fn(entries, entry):
            entries.remove(entry)
            return False
        return self._change(args, fn)

    # -------------------------------------------------------------- watch
    def _capture(self, inst, host, length):
        def capture(tid):
            regs = (ctypes.c_uint64 * 27)()
            _libc.ptrace(PTRACE_GETREGS, tid, ctypes.c_void_p(0), ctypes.c_void_p(ctypes.addressof(regs)))
            rip = int(regs[RIP_INDEX])
            try:
                with open(f'/proc/{inst.pid}/task/{tid}/comm', encoding='utf-8', errors='replace') as stream:
                    thread = stream.read().strip()
            except OSError:
                thread = f'thread {tid}'
            try:
                value = self.read_fn(inst.pid, host, length)
            except (OSError, DirectUnavailable):
                value = b''
            try:
                code = self.read_fn(inst.pid, rip - 15, 15) if rip > 15 else b''
            except (OSError, DirectUnavailable):
                code = b''
            exact = exact_from_registers([int(regs[i]) for i in GPR_INDEXES], self.read_fn, inst.pid, inst.base,
                                         length)
            pointer, context = int(regs[RBP_INDEX]), b''
            if pointer > 0x10000:                  # the PPU thread object: PS3 registers (read while it is stopped)
                context = read_context(self.read_fn, inst.pid, pointer)
            return {'rip': rip, 'thread': thread, 'value': value, 'code': code, 'exact': exact, 'tid': tid,
                    'pointer': pointer, 'context': context}
        return capture

    def _record(self, event):
        watch = self._watch
        if watch is None:
            return 'continue'
        watch['hits'] += 1
        rip = event.get('rip', 0)
        value = event.get('value', b'')
        if value and len(value) != watch.get('length', len(value)):
            value = b''
        exact = event.get('exact')
        previous = self._last_value
        self._last_value = value or None
        if watch['hits'] >= WATCH_HIT_LIMIT:
            watch['ended'] = f'Stopped after {WATCH_HIT_LIMIT:,} hits (this value is touched constantly).'
        key = (rip, exact)
        site = self._sites.get(key)
        if site is None:
            if len(self._sites) >= KEEP_SITES:
                watch['dropped'] += 1
                return 'continue'
            site = self._sites[key] = {'rip': f'0x{rip:X}', 'thread': event.get('thread', ''), 'count': 0,
                                       'first': event.get('time'), 'code': event.get('code', b''),
                                       'changes': 0, 'exact': exact, 'id': f'{rip:X}-{exact or 0:X}'}
        site['count'] += 1
        site['last'] = event.get('time')
        site['thread'] = event.get('thread', site['thread'])
        if event.get('context'):
            site['context'], site['pointer'], site['tid'] = event['context'], event.get('pointer'), event.get('tid')
            site['regs_value'] = value
        else:
            for field in ('context', 'pointer', 'tid', 'regs_value'):
                site.pop(field, None)
        site['before'] = previous.hex().upper() if previous and value else None
        site['after'] = value.hex().upper() if value else None
        if previous and value and value != previous:
            site['changes'] += 1
        return 'continue'

    # -------------------------------------------------------------- registers
    def _layout(self, inst):
        cached = self._regs_layout
        if cached and cached[:2] == (inst.pid, inst.base):
            return cached[2]
        cm = self._code_map(inst)
        if not cm.hosts:
            raise Rpcs3DebugError(cm.error or 'RPCS3\'s compiled code was not found, so the register layout is unknown.')
        live = self._live
        cia = live.cia_offset if live is not None and live.cia_looked else cia_evidence(cm, self.read_fn, inst.pid)['offset']
        layout = Layout(register_evidence(cm, self.read_fn, inst.pid, cia), cia)
        self._regs_layout = (inst.pid, inst.base, layout)
        return layout

    def _hit_registers(self, site, watch):
        """{'registers', 'registers_note'} for a watch hit, read from the PPU thread stopped at that hit."""
        context = site.get('context')
        if not context:
            return {}
        try:
            inst = self._inst()
            layout = self._layout(inst)
        except (Rpcs3DebugError, Rpcs3Error, PineError, DirectUnavailable, OSError) as exc:
            return {'registers_note': f'Registers unavailable: {exc}'}
        if not layout.confirm([context]):
            return {'registers_note': 'Registers not shown: the PPU thread data did not check out at this hit '
                                      '(RPCS3 itself made this write, or this RPCS3 build lays its threads out '
                                      'differently). ' + layout.detail()}
        if site.get('tid'):
            self._ppu_pointers[(inst.pid, site['tid'])] = site.get('pointer')
        ps3 = site.get('_ps3') or {}
        cands = ps3.get('candidates') or []
        unique = ps3.get('kind') == 'exact' or (ps3.get('kind') == 'function' and len(cands) == 1
                                                 and ps3.get('single_match') is True)
        pc, fixes = None, {}
        if unique and cands:
            pc = int(cands[0]['address'], 16)
            if cands[0].get('store_bytes') == watch['length']:
                fixes = store_fixes(cands[0].get('text'), int(watch['address'], 16), site.get('regs_value') or b'')
        return {'registers': format_context(context, layout, pc=pc, fixes=fixes),
                'registers_note': ('Registers of the PPU thread at this hit, from RPCS3\'s thread snapshot. Inside '
                                   'compiled code RPCS3 may hold a few registers in the x86 CPU, so a register '
                                   'changed just before the store can show an older value. Only the bits marked '
                                   '"from the hit" / "stored value" are proven by the hit; "?" digits are unknown.')}

    def _do_registers(self, _args):
        """Registers of every PPU thread now: RPCS3 is paused for an instant (a few samples) and resumed."""
        if self._tracer is not None:
            raise Rpcs3DebugError('Stop the watch first (reading registers also pauses RPCS3\'s threads). '
                                  'A watch hit shows its own registers in its details.')
        inst = self._inst()
        layout = self._layout(inst)
        cm = self._code_map(inst)
        threads = {}
        for _round in range(12):
            with self.stopper(inst.pid) as stopped:
                for tid, regs in stopped.regs.items():
                    try:
                        with open(f'/proc/{inst.pid}/task/{tid}/comm', encoding='utf-8', errors='replace') as f:
                            name = f.read().strip()
                    except OSError:
                        continue
                    if not name.startswith('PPU'):
                        continue
                    if threads.get(tid, {}).get('state') == 'running compiled code':
                        continue                   # already have this thread from inside compiled code
                    running = in_code(cm, regs[16])
                    pointer = regs[RBP_INDEX] if running else self._ppu_pointers.get((inst.pid, tid))
                    if not pointer:
                        continue
                    context = read_context(self.read_fn, inst.pid, pointer)
                    if not context:
                        continue
                    threads[tid] = {'tid': tid, 'thread': name, 'pointer': pointer, 'context': context,
                                    'state': 'running compiled code' if running else 'waiting in RPCS3'}
            if threads and _round >= 2:            # a few samples catch the busy threads inside compiled code
                break
            time.sleep(0.01)
        if not threads:
            raise Rpcs3DebugError('No PPU thread could be read: none was running compiled PS3 code in the samples. '
                                  'Let the game run (not paused in a menu of RPCS3) and try again.')
        if not layout.confirm([t['context'] for t in threads.values()]):
            good = {}
            for tid, t in threads.items():                 # keep the threads that check out with some candidate
                if layout.confirm([t['context']]):
                    good[tid] = t
            if not good:
                raise Rpcs3DebugError('The PPU thread data did not check out (r1 is not a PS3 stack address). '
                                      + layout.detail())
            threads = good
        out = []
        for t in sorted(threads.values(), key=lambda t: t['thread']):
            self._ppu_pointers[(inst.pid, t['tid'])] = t['pointer']
            out.append({'thread': t['thread'], 'state': t['state'], 'registers': format_context(t['context'], layout)})
        return {'threads': out, 'layout': layout.detail(),
                'note': f'{len(out)} PPU thread(s) read with a brief pause. "running compiled code": a few registers '
                        'may lag (RPCS3 keeps them in the x86 CPU inside a block); "waiting in RPCS3": exact.'}

    # -------------------------------------------------------------- PS3 code behind a hit
    def _code_map(self, inst, rebuild=False):
        cm = self._codemap
        if cm is None or (cm.pid, cm.base) != (inst.pid, inst.base):
            cm = self._codemap = CodeMap(inst.pid, inst.base, self.read_fn, self.maps_fn)
            cm.build()
        elif rebuild and time.monotonic() - cm.built > 20 and not (self._live and self._live.chunks):
            cm.build()                      # never while live edits are active: their chunks left the table
        return cm

    def _row(self, address, word, note=''):
        row = decode_ppc(word.to_bytes(4, 'big'), address)[0]
        row['store_bytes'] = store_width(word)
        if note:
            row['note'] = note
        return row

    def _attribute(self, rip, exact, width, mode='write'):
        """What PS3 code a hit came from: exact instruction (interpreter) or function + store candidates (LLVM)."""
        try:
            inst = self._inst()
        except (Rpcs3Error, PineError, DirectUnavailable, OSError) as exc:
            return {'kind': 'none', 'note': str(exc)}
        if exact is not None:
            try:
                word = int.from_bytes(self.read_fn(inst.pid, inst.base + exact, 4), 'big')
            except (OSError, DirectUnavailable):
                word = 0
            return {'kind': 'exact', 'address': f'0x{exact:08X}', 'candidates': [self._row(exact, word)],
                    'note': 'Exact PS3 instruction (RPCS3 is running this game on the PPU Interpreter).'}
        cm = self._code_map(inst)
        start, host = cm.function_of(rip)
        if start is None and cm.hosts:
            cm = self._code_map(inst, rebuild=True)
            start, host = cm.function_of(rip)
        if start is None:
            return {'kind': 'none', 'note': cm.error or ('This access came from RPCS3 itself (a system call or '
                                                          'library), not from compiled PS3 game code.')}
        if mode != 'write':
            return {'kind': 'function', 'function': f'0x{start:08X}', 'candidates': [],
                    'note': f'Access in PS3 function 0x{start:08X}. Reads and writes are both enabled. '
                            'Use Writes to narrow down the store.'}
        end = cm.function_end(start)
        originals = {}
        if self._live is not None:                 # attribute by the ORIGINAL code under any live edit
            for e in self._live.listing():
                originals[int(e['address'], 16)] = bytes.fromhex(e['before'])

        def read_original(pid, address, length):
            data = bytearray(self.read_fn(pid, address, length))
            for guest, word in originals.items():
                at = inst.base + guest - address
                if 0 <= at <= length - 4:
                    data[at:at + 4] = word
            return bytes(data)
        stores = stores_in(read_original, inst.pid, inst.base, start, end, width)
        exact_size = [s for s in stores if s[2] == width]
        rows = [self._row(a, w) for a, w, _ in (exact_size or stores)][:24]
        for row in rows:
            if int(row['address'], 16) in originals:
                row['note'] = 'original shown; live edit active'
        return {'kind': 'function', 'function': f'0x{start:08X}', 'end': f'0x{end:08X}',
                'offset': f'+0x{rip - host:X}', 'candidates': rows, 'single_match': len(exact_size) == 1,
                'note': (f'Written by PS3 function 0x{start:08X}. ' +
                         ('It has one store of this size. This is a likely match, not a confirmed PC.' if len(exact_size) == 1 else
                          f'It has {len(exact_size)} stores of this size; one of them wrote the value.'
                          if exact_size else 'No store of exactly this size: showing its other stores.'))}

    def _remember_store(self, site, rip):
        """When the hit names ONE PS3 store, remember the compiled x86 store that performed it."""
        ps3 = site['_ps3']
        cands = ps3.get('candidates') or []
        unique = ps3.get('kind') == 'exact' or (ps3.get('kind') == 'function' and len(cands) == 1
                                                 and ps3.get('single_match') is True)
        size = host_store_size(site.get('code') or b'', rip) if unique and ps3.get('kind') == 'function' else None
        if size:
            guest = int(cands[0]['address'], 16)
            self._hit_stores.setdefault(guest, set()).add((rip - size, size))
            ps3['compiled_store'] = f'0x{rip - size:X}'

    def _flag_bypass(self, site):
        """A write still coming from compiled code at a store that has a live edit: the redirect was not used."""
        ps3 = site.get('_ps3') or {}
        if ps3.get('kind') != 'function' or not self._live:
            return
        live = {e['address'] for e in self._live.listing()}
        hit = [c['address'] for c in ps3.get('candidates') or [] if c['address'] in live]
        if hit and site.get('first', 0) >= self._live_since:
            ps3['bypassed'] = True
            ps3['note'] = ('Still written by RPCS3\'s compiled code after the live edit of ' + ', '.join(hit) +
                           ': this path does not go through the redirect. ' + ps3['note'].split(' Still written')[0])

    def _do_code_map(self, _args):
        inst = self._inst()
        cm = self._code_map(inst, rebuild=True)
        return {'found': cm.table is not None, 'functions': len(cm.starts),
                'table': f'0x{cm.table:X}' if cm.table else None, 'error': cm.error}

    def _do_watch_start(self, args):
        inst = self._inst()
        address = _parse_guest(args.get('address'))
        length = int(args.get('length', 4))
        if length not in (1, 2, 4, 8) or address % length:
            raise Rpcs3DebugError('Watch 1, 2, 4 or 8 bytes, aligned to their size')
        mode = args.get('mode', 'write')
        if mode not in ('write', 'access'):
            raise ValueError('Watch writes or all accesses')
        self._stop_watch()
        host = inst.base + address
        current = self.read_fn(inst.pid, host, length)
        points = [(host, length, RW_WRITE if mode == 'write' else RW_ACCESS)]
        sudo = inst.base + GUEST_SPAN + address        # RPCS3's second, always-writable view of guest memory
        try:
            if self.read_fn(inst.pid, sudo, length) == current:
                points.append((sudo, length, points[0][2]))
        except (OSError, DirectUnavailable):
            pass
        self._sites, self._last_value = {}, current
        self._watch = {'address': f'0x{address:08X}', 'length': length, 'mode': mode, 'hits': 0, 'dropped': 0,
                       'started': time.time(), 'views': len(points), 'ended': None, 'pid': inst.pid}
        tracer = self.tracer_factory(inst.pid, 0, read_fn=self.read_fn, decide=self._record,
                                     capture=self._capture(inst, host, length))
        try:
            tracer.set_points(points)
        except Exception:
            tracer.close()
            self._watch = None
            raise
        self._tracer = tracer
        return {'watch': self._watch_view()}

    def _stop_watch(self):
        tracer, self._tracer = self._tracer, None
        if tracer is not None:
            try:
                tracer.close()
            except Exception:
                pass
        if self._watch is not None and not self._watch.get('ended'):
            self._watch['ended'] = 'Stopped.'

    def _expire_watch(self):
        watch = self._watch
        if watch and self._tracer is not None and (watch.get('ended') or time.time() - watch['started'] > WATCH_SECONDS):
            if not watch.get('ended'):
                watch['ended'] = f'Stopped after {WATCH_SECONDS} s so the game is never slowed for long.'
            self._stop_watch()

    def _do_watch_stop(self, _args):
        self._stop_watch()
        return {'watch': self._watch_view()}

    def _do_watch_hits(self, _args):
        self._expire_watch()
        return {'watch': self._watch_view()}

    def _watch_view(self):
        watch = self._watch
        if watch is None:
            return None
        sites = []
        for site in sorted(list(self._sites.values()), key=lambda s: -s['count']):
            rip = int(site['rip'], 16)
            if '_ps3' not in site:
                site['_ps3'] = self._attribute(rip, site.get('exact'), watch['length'], watch['mode'])
                self._remember_store(site, rip)
                site['instruction'] = host_instruction(site['code'], rip) if site.get('code') else ''
                site['verified'] = site['_ps3'].get('kind') == 'exact'
            self._flag_bypass(site)
            # Hold a consistent reference to the capture during slow layout lookups.
            site = site.copy()
            sites.append({k: v for k, v in site.items() if k not in ('code', '_ps3', 'exact', 'context', 'pointer',
                                                                      'tid', 'regs_value')} |
                         {'ps3': site['_ps3'], **self._hit_registers(site, watch)})
        return {**watch, 'running': self._tracer is not None, 'sites': sites,
                'elapsed': round(time.time() - watch['started'], 1)}
