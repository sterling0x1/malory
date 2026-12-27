"""Wii U (Cemu) code tools: registers, assembler, live code edits and saved patches. GPL-3.0-or-later.

Nothing to set up in Cemu and nothing tied to one build:

* Registers: every Cemu thread is ptrace-stopped for an instant. A thread inside recompiled game code holds the
  Wii U memory base in R13 and the core's PPCInterpreter_t in RSP (Cemu REG_RESV_MEMBASE / REG_RESV_HCPU), so its
  Wii U registers are read from there (instructionPointer +0, gpr[32] +4, LR +0x2B8, CTR +0x2BC, XER +0x2C0,
  cr[32] bytes +0x28C). The recompiler keeps some registers in host registers inside a block, so a few may lag.
* Live edits: the new instruction is written into the game's code, then every jump-table entry of compiled code
  near it is reset to Cemu's "not compiled yet" stub. Compiled code reaches other functions only through that
  table, so the next call runs Cemu's interpreter on the edited code and Cemu recompiles it from there (the same
  thing PPCRecompiler_invalidateRange does inside Cemu). Code already running inside an old loop keeps the old
  version until it returns. Undo writes the original back the same way.
* Saved patches: written as a Cemu graphic pack (graphicPacks/Malory_<title id>/, rules.txt with default = 1 and
  patch_malory.asm). The group matches the game's main module by the checksum Cemu logs ("Loaded module 'x' with
  checksum 0x…"), so a different game version never gets them. Cemu loads graphic packs when it starts: a saved
  patch is also applied live straight away, and from the next Cemu start Cemu applies it itself.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time
import uuid

import malory_cemu as cemu
from malory_rpcs3_debug import assemble_ppc, Rpcs3DebugError
from malory_rpcs3_live import AllStopped, LiveError
from malory_userfiles import write_user_file, make_dirs

NOP = bytes.fromhex('60000000')
WINDOW = 0x10000                     # compiled entries within this many bytes of an edit are reset
HCPU_SIZE = 0x2C4
MODULE_RE = re.compile(r"Loaded module '([^']+)' with checksum 0x([0-9a-fA-F]{1,8})")
RUN_RE = re.compile(r'-+ Run title -+')
RSP, R13, R15, RIP = 19, 2, 0, 16    # struct user_regs_struct indexes


class CodeError(Exception):
    pass


def hcpu_registers(raw, pc=None):
    """[[name, value]] from a PPCInterpreter_t snapshot (see the module notes for the offsets)."""
    ip, = struct.unpack_from('<I', raw, 0)
    gpr = struct.unpack_from('<32I', raw, 4)
    lr, ctr, xer = struct.unpack_from('<3I', raw, 0x2B8)
    crbits = raw[0x28C:0x2AC]
    cr = 0
    for bit in crbits:
        cr = (cr << 1) | (bit & 1)
    fmt = lambda v: f'0x{v:08X} · {v if v < 0x80000000 else v - (1 << 32)}'
    out = [['pc', fmt(pc if pc is not None else ip)]]
    out += [[f'r{k}' if k != 1 else 'r1 (sp)', fmt(v)] for k, v in enumerate(gpr)]
    out += [['lr', fmt(lr)], ['ctr', fmt(ctr)], ['cr', f'0x{cr:08X}'], ['xer', f'0x{xer:08X}']]
    for k in range(32):
        fp0, fp1 = struct.unpack_from('<2d', raw, 0x88 + 16 * k)
        out.append([f'f{k}', f'{fp0:g}' + (f' · ps1 {fp1:g}' if fp1 else '')])
    return out


def main_module(log_text, rpx_name=''):
    """(module name, checksum) of the game's main module from the current session of Cemu's log."""
    found = MODULE_RE.findall(log_text)              # logged before "Run title"; the log restarts with Cemu
    if not found:
        return None
    if rpx_name:
        for name, crc in reversed(found):
            if name.lower() == rpx_name.lower():
                return name, int(crc, 16)
    return found[-1][0], int(found[-1][1], 16)


def rpx_name(pid):
    try:
        argv = open(f'/proc/{pid}/cmdline', 'rb').read().split(b'\0')
    except OSError:
        return ''
    for flag, value in zip(argv, argv[1:]):
        if flag in (b'-g', b'--game') and value.lower().endswith(b'.rpx'):
            return os.path.splitext(os.path.basename(value.decode('utf-8', 'replace')))[0]
    return ''


def pack_text(title_id, game, module, checksum, entries):
    rules = ('[Definition]\n'
             f'titleIds = {title_id}\n'
             'name = Malory patches\n'
             f'path = "Malory/{re.sub(r"[\"/]", " ", game or title_id).strip()}"\n'
             'description = Code patches saved by Malory. Turn them on or off in Malory (Debug > Patches).\n'
             'version = 7\n'
             'default = 1\n')
    lines = []
    for e in entries:
        if not e.get('enabled') or e.get('checksum') != f'0x{checksum:08X}':
            continue
        lines.append(f'[Malory_{e["id"][:8]}]')
        lines.append(f'moduleMatches = 0x{checksum:08X}')
        after = bytes.fromhex(e['after'])
        for i in range(0, len(after), 4):
            lines.append(f'0x{int(e["address"], 16) + i:08X} = .int 0x{after[i:i + 4].hex().upper()}')
        lines.append('')
    return rules, '\n'.join(lines)


class CemuCode:
    """Synchronous: called on a worker thread by CemuDebug (no watch may hold ptrace at the same time)."""

    def __init__(self, service, settings_dir=None, stopper=AllStopped):
        self.service = service
        self.patch_dir = os.path.join(settings_dir, 'cemu-patches') if settings_dir else None
        self.stopper = stopper
        self.live = {}                   # guest address -> (pid, original bytes, new bytes)
        self.live_pid = None
        self.jit = None

    # ------------------------------------------------------------------ helpers
    def _inst(self):
        return self.service.instance()

    def _read(self, inst, guest, n):
        return self.service.read_fn(inst.pid, inst.base + guest, n)

    def _write(self, inst, guest, data):
        for i in range(0, len(data), 4):             # direct writes take at most 8 bytes
            self.service.write_fn(inst.pid, inst.base + guest + i, data[i:i + 4])

    def _module(self, inst):
        text = cemu.read_log(inst.log) if inst.log else ''
        return main_module(text, rpx_name(inst.pid))

    def status(self):
        inst = self._inst()
        module = self._module(inst)
        return {'pid': inst.pid, 'serial': inst.serial, 'title': inst.title, 'version': inst.version,
                'exe_hash': f'0x{module[1]:08X}' if module else '', 'module': module[0] if module else '',
                'patch_folder': self._pack_dir(inst)}

    def _pack_dir(self, inst):
        return os.path.join(os.path.dirname(inst.log), 'graphicPacks', f'Malory_{inst.serial}') \
            if inst.log and inst.serial else None

    def _patch_bytes(self, args, address):
        if args.get('nop'):
            return NOP
        if args.get('hex'):
            raw = re.sub(r'[\s:]', '', str(args['hex']))
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{8}){1,16}', raw):
                raise CodeError('Patch bytes must be whole 4-byte instructions in hex')
            return bytes.fromhex(raw)
        try:
            return assemble_ppc(args.get('text'), address)
        except Rpcs3DebugError as exc:
            raise CodeError(str(exc)) from exc

    def _rows(self, data, address):
        from malory_cemu_debug import disassemble
        return [{'address': f'0x{pc:08X}', 'bytes': f'{w:08X}', 'text': t} for pc, w, t in disassemble(data, address)]

    def assemble(self, args):
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes({'text': args.get('text')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    def decode(self, args):
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes({'hex': args.get('hex')}, address)
        return {'address': f'0x{address:08X}', 'hex': data.hex().upper(), 'rows': self._rows(data, address)}

    # ------------------------------------------------------------------ registers
    def _hcpu_threads(self, inst, stopped, exec_spans):
        out = {}
        for tid, regs in stopped.regs.items():
            if regs[R13] != inst.base or not any(a <= regs[RIP] < b for a, b in exec_spans):
                continue
            try:
                raw = self.service.read_fn(inst.pid, regs[RSP], HCPU_SIZE)
                name = open(f'/proc/{inst.pid}/task/{tid}/comm', encoding='utf-8', errors='replace').read().strip()
            except (OSError, cemu.DirectUnavailable):
                continue
            out[tid] = (name, raw, regs)
        return out

    def registers(self, _args):
        inst = self._inst()
        spans = _exec_spans(inst.pid)
        threads = {}
        from malory_cemu_debug import core_threads
        cores = core_threads(inst.pid)
        deadline = time.monotonic() + 2.5
        _round = 0
        while time.monotonic() < deadline:
            _round += 1
            try:
                with (self.stopper(inst.pid, cores) if cores else self.stopper(inst.pid)) as stopped:
                    threads.update(self._hcpu_threads(inst, stopped, spans))
            except LiveError as exc:
                raise CodeError('Could not pause Cemu for an instant to read registers. Stop the watch first.') from exc
            if len(threads) >= max(1, len(cores)) or (threads and _round >= 50):
                break
            time.sleep(0.005)
        if not threads:
            raise CodeError('No Wii U core was running compiled game code in the samples. Let the game run '
                            '(not paused or in Cemu\'s menus) and try again.')
        out = [{'thread': f'{name} · {tid}', 'state': 'running compiled code', 'registers': hcpu_registers(raw)}
               for tid, (name, raw, _r) in sorted(threads.items())]
        return {'threads': out, 'note': f'{len(out)} Wii U core thread(s) read with a pause of a few milliseconds. '
                                        'Inside a compiled block a few registers may lag behind.'}

    # ------------------------------------------------------------------ live edits
    def _jit(self, inst):
        from malory_cemu_debug import JitMap
        jit = self.jit
        if jit is None or jit.pid != inst.pid or time.monotonic() - jit.loaded > 1.0:
            jit = jit if jit is not None and jit.pid == inst.pid else JitMap(inst.pid, self.service.read_fn)
            if not jit.load_from_threads(inst) and not jit.entries:
                raise CodeError('Cemu\'s compiled-code table was not found yet. Let the game run for a moment and '
                                'try again.')
            self.jit = jit
        return jit

    def _invalidate(self, inst, jit, lo, hi, stopped):
        """Reset compiled entries in [lo - WINDOW, hi + WINDOW) to Cemu's 'not compiled' stub."""
        stub = struct.pack('<Q', jit.unvisited)
        count = 0
        for host, ppc in jit.entries:
            if lo - WINDOW <= ppc < hi + WINDOW:
                slot = jit.table + ppc * 2
                current = self.service.read_fn(inst.pid, slot, 8)
                if struct.unpack('<Q', current)[0] == host:
                    self.service.write_fn(inst.pid, slot, stub)
                    count += 1
        return count

    def _change_code(self, inst, address, data):
        jit = self._jit(inst)
        try:
            with self.stopper(inst.pid) as stopped:
                self._write(inst, address, data)
                reset = self._invalidate(inst, jit, address, address + len(data), stopped)
        except LiveError as exc:
            raise CodeError('Could not pause Cemu for an instant to change its code. Stop the watch first.') from exc
        jit.entries = []                     # re-read next time: Cemu recompiles what was reset
        jit.loaded = 0.0
        return reset

    def _live_view(self, inst=None):
        pid = inst.pid if inst else self.live_pid
        if pid != self.live_pid:
            return {'edits': []}
        return {'edits': [{'address': f'0x{a:08X}', 'before': o.hex().upper(), 'after': n.hex().upper(), 'full': True}
                          for a, (o, n) in sorted(self.live.items())]}

    def _forget_other(self, inst):
        if self.live_pid != inst.pid:
            self.live, self.live_pid = {}, inst.pid

    def live_apply(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self.service._guest(args.get('address')) & ~3
        data = self._patch_bytes(args, address)
        current = self._read(inst, address, len(data))
        expected = re.sub(r'\s', '', str(args.get('expected') or '')).upper()
        if expected and address not in self.live and not current.hex().upper().startswith(expected[:len(data) * 2]):
            raise CodeError('The code changed since you read it; refresh first')
        original = self.live[address][0] if address in self.live else current
        if len(original) < len(data):
            original = original + self._read(inst, address + len(original), len(data) - len(original))
        reset = self._change_code(inst, address, data)
        self.live[address] = (original[:len(data)], data)
        return {'address': f'0x{address:08X}', 'before': original[:len(data)].hex().upper(), 'after': data.hex().upper(),
                'full': True, 'reset': reset, 'live': self._live_view(inst),
                'note': f'Live: written, and {reset} compiled block(s) around it sent back to Cemu to recompile with '
                        'your edit. If the game is inside a loop of this code right now, the edit applies once it '
                        'leaves it. Undo patch restores it; it is gone when the game restarts.'}

    def live_undo(self, args):
        inst = self._inst()
        self._forget_other(inst)
        address = self.service._guest(args.get('address')) & ~3
        if address not in self.live:
            raise CodeError('No live edit at this address')
        original, _new = self.live.pop(address)
        self._change_code(inst, address, original)
        return {'live': self._live_view(inst), 'note': 'Live edit undone; the original code runs again.'}

    def live_undo_all(self, _args):
        inst = self._inst()
        self._forget_other(inst)
        count = 0
        for address in sorted(self.live):
            original, _new = self.live[address]
            self._change_code(inst, address, original)
            count += 1
        self.live = {}
        return {'live': self._live_view(inst), 'note': f'{count} live edit(s) undone.'}

    def live_list(self, _args):
        try:
            inst = self._inst()
        except cemu.CemuError:
            return {'live': {'edits': []}}
        return {'live': self._live_view(inst)}

    def undo_everything(self):
        """Reset / close: put the original code back."""
        try:
            inst = self._inst()
        except Exception:
            self.live = {}
            return
        if self.live_pid == inst.pid:
            for address, (original, _n) in sorted(self.live.items()):
                try:
                    self._change_code(inst, address, original)
                except Exception:
                    pass
        self.live = {}

    # ------------------------------------------------------------------ saved patches
    def _file(self, serial):
        if not self.patch_dir or not re.fullmatch(r'[0-9A-F]{16}', serial or ''):
            raise CodeError('Saving needs the game\'s title id, which Cemu logs once the game has started')
        return os.path.join(self.patch_dir, serial + '.json')

    def _load(self, serial):
        try:
            with open(self._file(serial), encoding='utf-8') as stream:
                data = json.load(stream)
            return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _store(self, inst, entries):
        path = self._file(inst.serial)
        make_dirs(os.path.dirname(path))
        with open(path + '.tmp', 'w', encoding='utf-8') as stream:
            json.dump(entries, stream, indent=1)
        os.replace(path + '.tmp', path)
        self._write_pack(inst, entries)

    def _write_pack(self, inst, entries):
        folder = self._pack_dir(inst)
        module = self._module(inst)
        if not folder or not module:
            raise CodeError('Cemu has not logged the game\'s module checksum yet; let the game start first')
        rules, patches = pack_text(inst.serial, inst.title, module[0], module[1], entries)
        write_user_file(os.path.join(folder, 'rules.txt'), rules)
        write_user_file(os.path.join(folder, 'patch_malory.asm'), patches or '; no patch is on\n')

    def _view(self, inst, entries, note=''):
        module = self._module(inst)
        checksum = f'0x{module[1]:08X}' if module else ''
        for e in entries:
            e['other_version'] = bool(checksum and e.get('checksum') != checksum)
        return {'serial': inst.serial, 'exe_hash': checksum, 'patches': entries, 'note': note,
                'folder': self._pack_dir(inst)}

    def patch_list(self, _args):
        inst = self._inst()
        return self._view(inst, self._load(inst.serial))

    def patch_save(self, args):
        inst = self._inst()
        self._forget_other(inst)
        module = self._module(inst)
        if not module:
            raise CodeError('Cemu has not logged the game\'s module checksum yet; let the game start first')
        address = self.service._guest(args.get('address')) & ~3
        if args.get('live'):
            if address not in self.live:
                raise CodeError('No live edit at this address to save')
            before, data = self.live[address]
        else:
            data = self._patch_bytes(args, address)
            before = (self.live[address][0] if address in self.live else self._read(inst, address, len(data)))
            if len(before) != len(data):
                before = self._read(inst, address, len(data))
        if before == data:
            raise CodeError('This patch changes nothing')
        checksum = f'0x{module[1]:08X}'
        entries = [e for e in self._load(inst.serial)
                   if not (e.get('address') == f'0x{address:08X}' and e.get('checksum') == checksum)]
        entry = {'id': uuid.uuid4().hex, 'name': re.sub(r'[\r\n\[\];]', ' ', str(args.get('name') or '')).strip()[:48]
                 or f'Patch 0x{address:08X}', 'address': f'0x{address:08X}', 'before': before.hex().upper(),
                 'after': data.hex().upper(), 'checksum': checksum, 'module': module[0], 'enabled': True,
                 'saved': int(time.time()), 'game': inst.title or inst.serial, 'game_version': inst.version or '',
                 'exe_hash': checksum}
        entries.append(entry)
        self._store(inst, entries)
        if address not in self.live or self.live[address][1] != data:
            self.live_apply({'address': entry['address'], 'hex': entry['after']})
        return {**self._view(inst, entries, 'Saved as a Cemu patch (graphic pack "Malory patches", on by default) and '
                                            'active in the running game now. Cemu applies it itself from the next '
                                            'time it starts.'), 'patch': entry}

    def _change(self, args, fn, note):
        inst = self._inst()
        entries = self._load(inst.serial)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise CodeError('That patch is no longer saved')
        extra = fn(inst, entries, entry) or ''
        self._store(inst, entries)
        return self._view(inst, entries, note + extra)

    def patch_toggle(self, args):
        def fn(inst, _entries, entry):
            entry['enabled'] = not entry.get('enabled')
            return self._live_saved(inst, entry, entry['enabled'])
        return self._change(args, fn, 'Saved for Cemu\'s next start.')

    def patch_rename(self, args):
        name = re.sub(r'[\r\n\[\];]', ' ', str(args.get('name') or '')).strip()[:48]
        if not name:
            raise CodeError('Type a name')

        def fn(_inst, _entries, entry):
            entry['name'] = name
        return self._change(args, fn, 'Renamed.')

    def patch_delete(self, args):
        def fn(inst, entries, entry):
            entries.remove(entry)
            return self._live_saved(inst, entry, False)
        return self._change(args, fn, 'Removed from Cemu\'s patches.')

    def _live_saved(self, inst, entry, on):
        """Make a saved patch's ON / OFF true in the running game too."""
        module = self._module(inst)
        if not module or entry.get('checksum') != f'0x{module[1]:08X}':
            return ' (another game version: the running game is unchanged)'
        address = int(entry['address'], 16)
        try:
            if on:
                self.live_apply({'address': entry['address'], 'hex': entry['after']})
                return ' Active in the running game now.'
            if address in self.live:
                self.live_undo({'address': entry['address']})
            elif self._read(inst, address, len(entry['after']) // 2).hex().upper() == entry['after']:
                self._change_code(inst, address, bytes.fromhex(entry['before']))
            return ' Off in the running game now.'
        except (CodeError, OSError, cemu.CemuError) as exc:
            return f' The running game was not changed ({exc}).'


def _exec_spans(pid):
    """Anonymous executable memory: Cemu's recompiled code (its own binary also keeps the base in R13 at times)."""
    spans = []
    with open(f'/proc/{pid}/maps') as stream:
        for line in stream:
            parts = line.split()
            if len(parts) >= 2 and 'x' in parts[1] and (len(parts) < 6 or parts[5].startswith('[anon')):
                a, b = (int(x, 16) for x in parts[0].split('-'))
                spans.append((a, b))
    return spans
