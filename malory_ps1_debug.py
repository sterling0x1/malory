"""PlayStation debugger backend: DuckStation's built-in GDB server (MIPS R3000A).

Subclass of the GBA/RSP client: transport, stop handling, the watch loop and the patch bookkeeping are shared;
everything architecture specific (registers, breakpoints, access attribution, disassembly, assembling) is MIPS.

Written from DuckStation's src/core/gdb_server.cpp (0.1-12614). Not yet run against a real DuckStation: the
tests use a protocol model of that source. Malory only speaks GDB to DuckStation; it never copies or patches
DuckStation code (CC BY-NC-ND 4.0).

Behaviour that matters (from the source):
  * connecting pauses the system; DuckStation resumes it on disconnect when it was running before
  * there is no 'D' (detach) packet: Malory clears its z-packets and closes the socket
  * any breakpoint/watchpoint forces the interpreter, so hits are exact (the CPU never runs ahead)
  * the PC reported at a watch hit is the NEXT instruction, so the store is normally at pc-4
  * 'M' writes invalidate the instruction cache and the code cache, so code patches take effect
"""
import base64
import ctypes
import os
import re
import socket
import struct
import threading
import time
import weakref

from malory_azahar_gdb import GAME_REPLACED_NOTE
from malory_gba_debug import (GbaDebugError, GbaDebugger, PROFILES, WATCH_TYPES, _le32,  # noqa: F401
                                  gba_stub_owned_by)
from malory_mips import (ABI, assemble_mips, decode_mips, effective_address, find_access, mem_access,
                             touched_range)
from malory_azahar_gdb import _capstone
from malory_game_identity import same_ps1_game
from malory_patch_library import PatchLibraryError
import malory_ps1_skip as skip
import uuid
from malory_session import process_start

RAM_MASK_SIZE = 0x200000
NOP = bytes(4)

PROFILE = {
    'label': 'DuckStation', 'port': 2345, 'interrupt': True, 'read_chunk': 1024, 'write_chunk': 512,
    'watch_width': True, 'rom_writes': False, 'mode_locked_breaks': False,
    'enable': 'In DuckStation open Settings > Advanced > Debugging, tick "Enable GDB Server" (port 2345), '
              'then connect. Connecting pauses the game; Malory resumes it.',
}
PROFILES['duckstation'] = PROFILE
KEEP_INTERVAL = 0.016                 # about one frame; each tick is one 4-byte read per kept patch
KEEP_IDLE = 0.25

SPECIAL = ('sr', 'lo', 'hi', 'badvaddr', 'cause', 'pc')
_ADDRESS = re.compile(r'0x[0-9a-fA-F]{1,8}')
_MODES = {'watch': 'write', 'rwatch': 'read', 'awatch': 'access'}


def parse_mips_registers(packet):
    """Decode DuckStation's 'g' reply (73 x 8 hex digits; only the first 38 are real) into r0..r31/sr/lo/hi/..."""
    if not re.fullmatch(r'[0-9a-fA-F]+', packet or '') and not re.fullmatch(r'(?:[0-9a-fA-Fx]{8})+', packet or ''):
        raise GbaDebugError('Unexpected register packet from DuckStation')
    if len(packet) < 38 * 8:
        raise GbaDebugError(f'Unrecognised register packet ({len(packet)} hex digits)')
    values = [_le32(packet[i * 8:i * 8 + 8]) for i in range(38)]
    regs = {f'r{i}': values[i] for i in range(32)}
    regs.update(dict(zip(SPECIAL, values[32:38])))
    return regs


def format_mips_registers(regs):
    out = []
    for i in range(32):
        value = regs[f'r{i}']
        signed = value - (1 << 32) if value >= 1 << 31 else value
        out.append([f'{ABI[i]} (r{i})', f'0x{value:08X} · {value}' + (f' ({signed})' if signed < 0 else '')])
    for name in SPECIAL:
        value = regs[name]
        signed = value - (1 << 32) if value >= 1 << 31 else value
        out.append([name, f'0x{value:08X} · {value}' + (f' ({signed})' if signed < 0 else '')])
    return out


def ps1_address(raw, what='PlayStation address'):
    if not isinstance(raw, str) or not _ADDRESS.fullmatch(raw):
        raise ValueError(f'Enter a {what} (0x…)')
    return int(raw, 16)


def ram_offset(address):
    """Offset in the 2 MiB main RAM for KUSEG/KSEG0/KSEG1 addresses (and their mirrors), else None."""
    if address >> 29 not in (0, 4, 5):
        return None
    physical = address & 0x1FFFFFFF
    return physical % RAM_MASK_SIZE if physical < 0x800000 else None


def gameshark_codes(address, patched):
    """GameShark 16-bit write codes (80xxxxxx yyyy) for a 4-byte patch at a RAM address."""
    offset = ram_offset(address)
    if offset is None or len(patched) % 2:
        raise GbaDebugError('Only main-RAM patches can become GameShark codes')
    base = 0x80000000 | offset
    return [f'{base + i:08X} {int.from_bytes(patched[i:i + 2], "little"):04X}' for i in range(0, len(patched), 2)]


_NATIVE = None
TRANSFERS_MAX = 4096


def _native():
    """bin/azahar-scan.so's az_mips_transfers (the search over main RAM is native: Python is too slow for it)."""
    global _NATIVE
    if _NATIVE is None:
        try:
            lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'azahar-scan.so'))
            fn = lib.az_mips_transfers
            fn.restype = ctypes.c_int64
            fn.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
                           ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_int,
                           ctypes.POINTER(ctypes.c_uint32), ctypes.c_int64]
            blocks = lib.az_mips_writer_blocks
            blocks.restype = ctypes.c_int64
            blocks.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
                               ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_int, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int64,
                               ctypes.POINTER(ctypes.c_uint32), ctypes.c_int64, ctypes.POINTER(ctypes.c_int64)]
            fn.blocks = blocks
            _NATIVE = fn
        except (OSError, AttributeError):
            _NATIVE = False
    return _NATIVE or None


def transfers_to(ram, base, target, regs, want, check_cond=True):
    """Addresses B in ``ram`` (guest ``base``) of jumps / branches that reach ``target`` with these registers and
    have a load (want 1) / store (2) / either (0) in their delay slot (native, see az_mips_transfers)."""
    fn = _native()
    if fn is None:
        raise GbaDebugError("Malory's native search (bin/azahar-scan.so) did not load. Reinstall the plugin.")
    values = (ctypes.c_uint32 * 32)(*[regs.get(f'r{i}', 0) & 0xFFFFFFFF for i in range(32)])
    out = (ctypes.c_uint32 * TRANSFERS_MAX)()
    found = fn(bytes(ram), len(ram), base & 0xFFFFFFFF, target & 0xFFFFFFFF, values, want, int(check_cond), out,
               TRANSFERS_MAX)
    return [out[i] for i in range(min(found, TRANSFERS_MAX))]


def writer_blocks(ram, base, target, regs, want, lo, hi, check_cond=True):
    """Native az_mips_writer_blocks: ([(transfer or 0, access address)], [transfer addresses], (found, direct))."""
    fn = _native()
    if fn is None:
        raise GbaDebugError("Malory's native search (bin/azahar-scan.so) did not load. Reinstall the plugin.")
    values = (ctypes.c_uint32 * 32)(*[regs.get(f'r{i}', 0) & 0xFFFFFFFF for i in range(32)])
    out = (ctypes.c_uint32 * (2 * TRANSFERS_MAX))()
    xfers = (ctypes.c_uint32 * TRANSFERS_MAX)()
    counts = (ctypes.c_int64 * 2)()
    found = fn.blocks(bytes(ram), len(ram), base & 0xFFFFFFFF, target & 0xFFFFFFFF, values, want, int(check_cond),
                      lo & 0xFFFFFFFF, hi & 0xFFFFFFFF, out, TRANSFERS_MAX, xfers, TRANSFERS_MAX, counts)
    pairs = [(out[2 * i], out[2 * i + 1]) for i in range(min(found, TRANSFERS_MAX))]
    shown = min(counts[0], TRANSFERS_MAX)
    return pairs, [xfers[i] for i in range(shown)], (counts[0], counts[1])


def _word_at(ram, base, address):
    at = (address - base) & 0xFFFFFFFF
    if at + 4 > len(ram):
        return None
    return int.from_bytes(ram[at:at + 4], 'little')


def _stored_value_matches(ram, base, word, ea, regs):
    """After the stop the store has completed, so RAM at its address holds the low bytes of its value register.
    True / False for sb / sh / sw; None when it cannot be checked (partial stores, GTE stores, outside this RAM)."""
    info = mem_access(word)
    if not info or info['kind'] != 'store' or info['partial'] or info['op'] not in (0x28, 0x29, 0x2B):
        return None
    offset = ram_offset(ea)
    if offset is None or offset + info['width'] > len(ram):
        return None
    value = regs.get(f'r{(word >> 16) & 31}', 0) & ((1 << (8 * info['width'])) - 1)
    return int.from_bytes(ram[offset:offset + info['width']], 'little') == value


def watched_part(word, regs, ea, lo, hi):
    """What a store put into the watched bytes [lo, hi]: 'byte 0x800AD8FD = 0x09 (9)'. A word store holds the
    watched byte at (address - ea) bytes into the register (little-endian), so v1 = 0x900 writes 9 into ea+1."""
    info = mem_access(word)
    if not info or info['kind'] != 'store' or info['partial'] or info['op'] not in (0x28, 0x29, 0x2B) or ea is None:
        return None
    width = info['width']
    first, last = max(lo, ea), min(hi, ea + width - 1)
    if first > last:
        return None
    value = regs.get(f'r{(word >> 16) & 31}', 0) & ((1 << (8 * width)) - 1)
    data = value.to_bytes(width, 'little')[first - ea:last - ea + 1]
    number = int.from_bytes(data, 'little')
    what = {1: 'byte', 2: 'halfword', 4: 'word'}.get(len(data), f'{len(data)} bytes')
    shift = f' (register >> {8 * (first - ea)})' if first > ea else ''
    return f'{what} 0x{first:08X} = 0x{number:0{2 * len(data)}X} ({number}){shift}'


def attribute_stop(ram, pc, regs, mode, lo, hi, data_address=None):
    """Which instruction made the access DuckStation stopped on (0.9.4-alpha.60)?

    DuckStation stops after the accessing instruction and reports the NEXT one's PC. Straight-line code: the access
    is at pc-4. In a branch delay slot the next PC is the branch target, so pc-4 is unrelated code (a load in a
    script loop, a function's first instruction...). Then every jump / branch in RAM that reaches pc with the stop's
    registers and has a matching access in its delay slot is a candidate; its effective address (registers at the
    stop = registers at the access: the access was the last instruction) must hit the address DuckStation reported,
    and for sb / sh / sw RAM must now hold the stored register's value.

    ``ram`` is main RAM (2 MiB, guest 0x80000000). ``lo``/``hi`` the requested bytes. Returns
    {'access': dict | None, 'candidates': [dict], 'relevant': bool | None} (relevant False = the proven access only
    touched neighbouring bytes of the widened word)."""
    base = 0x80000000
    want = {'write': 'store', 'read': 'load'}.get(mode)
    hit_lo, hit_hi = lo & ~3, (hi & ~3) + 3                 # the aligned words Malory armed

    def check(word, address):
        info = mem_access(word)
        if not info or (want and info['kind'] != want):
            return None
        ea = effective_address(word, regs)
        span = touched_range(word, ea) if ea is not None else None
        if not span or not (span[0] <= hit_hi and hit_lo <= span[1]):
            return None
        stored = _stored_value_matches(ram, base, word, ea, regs) if mode == 'write' else None
        raw = word.to_bytes(4, 'little')
        stored_reg = None
        if info['kind'] == 'store' and info['op'] in (0x28, 0x29, 0x2A, 0x2B, 0x2E):
            rt = (word >> 16) & 31
            value = regs.get(f'r{rt}', 0)
            if not info['partial']:
                value &= (1 << (8 * info['width'])) - 1
            stored_reg = f"{ABI[rt]} = 0x{value:0{2 * info['width']}X} ({value})"
        return {'address': f'0x{address:08X}', 'text': decode_mips(raw, address)[0]['text'], 'bytes': raw.hex().upper(),
                'stored': stored_reg, 'watched': watched_part(word, regs, ea, lo, hi),
                'kind': info['kind'], 'effective_address': f'0x{ea:08X}', 'confirmed': True, 'skid': 0,
                'relevant': span[0] <= hi and lo <= span[1], 'value_checked': stored is True, '_stored': stored,
                'at_reported': data_address is None or span[0] <= data_address <= span[1]}

    prev = _word_at(ram, base, pc - 4) if ram_offset(pc - 4) is not None else None
    before = _word_at(ram, base, pc - 8) if ram_offset(pc - 8) is not None else None
    if prev is not None:
        found = check(prev, (pc - 4) & 0xFFFFFFFF)
        if found:
            found['note'] = 'the instruction just before the reported PC (DuckStation reports the next instruction)'
            relevant = found.pop('relevant')
            found.pop('_stored', None)
            return {'access': found, 'candidates': [], 'relevant': relevant}
    if ram_offset(pc) is None:
        return {'access': None, 'candidates': [], 'relevant': None}
    kind = {'store': 2, 'load': 1}.get(want, 0)
    candidates = []
    pairs, xfers, (n_xfers, n_direct) = writer_blocks(ram, base, pc, regs, kind, hit_lo, hit_hi,
                                                      check_cond=mode != 'read')
    search = {'transfers': n_xfers, 'direct': n_direct, 'sample': []}
    for branch in xfers[:4]:
        w, d = _word_at(ram, base, branch), _word_at(ram, base, branch + 4)
        search['sample'].append(f"0x{branch:08X} {decode_mips(w.to_bytes(4, 'little'), branch)[0]['text']} / "
                                f"{decode_mips(d.to_bytes(4, 'little'), branch + 4)[0]['text']}")
    seen = set()
    for branch, address in pairs:
        if address in seen:
            continue
        seen.add(address)
        found = check(_word_at(ram, base, address), address)
        if not found:
            continue
        if branch and address == branch + 4:
            exact = True
            braw = _word_at(ram, base, branch).to_bytes(4, 'little')
            found['branch'] = f'0x{branch:08X}'
            found['branch_text'] = decode_mips(braw, branch)[0]['text']
            found['note'] = (f"in the delay slot of {found['branch_text']} at 0x{branch:08X}, which jumped to the "
                             f'reported PC 0x{pc:08X}')
        elif branch:
            exact = False
            braw = _word_at(ram, base, branch).to_bytes(4, 'little')
            found['branch'] = f'0x{branch:08X}'
            found['branch_text'] = decode_mips(braw, branch)[0]['text']
            found['_stored'] = None                    # its value register may have changed since
            found['value_checked'] = False
            found['note'] = (f"earlier in the block that ends with {found['branch_text']} at 0x{branch:08X} "
                             f'(which jumped to the reported PC 0x{pc:08X}); its address register still points '
                             f'at the watched bytes')
        else:
            exact = False
            found['branch_text'] = ''
            found['_stored'] = None
            found['value_checked'] = False
            found['note'] = (f'earlier in the straight-line code before the reported PC 0x{pc:08X}; its address '
                             f'register still points at the watched bytes')
        found['skid'] = 1
        found['_exact'] = exact
        candidates.append(found)
    if not candidates:
        return {'access': None, 'candidates': [], 'relevant': None, 'search': search}
    callee = None
    if before is not None and before >> 26 == 3:                        # pc follows a jal: returns come from its callee
        callee = ((pc - 8 + 4) & 0xF0000000) | ((before & 0x03FFFFFF) << 2)

    def rank(c):
        at = int(c['address'], 16)
        direct = not c['branch_text'].startswith('jr')
        inside = callee is not None and 0 <= at - callee < 0x10000
        return (not c['_exact'], not c['at_reported'], not direct, not inside,
                abs(at - callee) if inside else abs(at - pc), at)

    # Narrow only relative to each other: the address DuckStation reported, then the value now in RAM (the store
    # has completed at the stop). A filter that removes every candidate is not applied.
    candidates = [c for c in candidates if c['_exact']] or candidates      # a delay-slot access explains the stop
    candidates = [c for c in candidates if c['at_reported']] or candidates
    candidates = [c for c in candidates if c['_stored'] is not False] or candidates
    candidates.sort(key=rank)
    relevant = candidates[0]['relevant'] if len(candidates) == 1 else any(c['relevant'] for c in candidates)
    exact = candidates[0]['_exact']
    for c in candidates:
        c.pop('relevant', None)
        c.pop('_stored', None)
        c['confirmed'] = c.pop('_exact') and len(candidates) == 1
    best = dict(candidates[0])
    if len(candidates) > 1:
        best['note'] += f' (one of {len(candidates)} instructions that fit; all listed)'
    elif not exact:
        best['note'] += ' (likely, not proven: it is not right before the stop)'
    # an unproven candidate never makes Malory skip a hit as a neighbouring byte
    return {'access': best, 'candidates': candidates[:8], 'relevant': relevant if exact else None, 'search': search}


def _keep_loop(ref):
    while True:
        debugger = ref()
        if debugger is None:
            return
        interval, active = debugger.keep_interval, False
        try:
            active = debugger._keep_once()
        except Exception:                      # the keeper must never die; the next tick tries again
            pass
        del debugger
        time.sleep(interval if active else max(interval, KEEP_IDLE))


class Ps1Debugger(GbaDebugger):
    """One serialized RSP connection to DuckStation's GDB server."""

    LOOKBACK = 6

    MIPS_CPU = 'r3000'                  # instruction legality for the assembler (alpha.46)

    def __init__(self, service=None, port=None, host='127.0.0.1', patch_dir=None, peek=None, keep_interval=KEEP_INTERVAL):
        super().__init__('mgba', service=service, port=port or PROFILE['port'], host=host, patch_dir=patch_dir)
        self.emulator = 'duckstation'
        self.profile = PROFILE
        self.peek = peek                    # peek(address, length) -> bytes | None: reads guest RAM without pausing
        self.keep_interval = keep_interval
        self._keeper = None
        self._owner = None
        self._values = {}                   # 0.9.4-alpha.61: kept values {address: {'patched', 'id', ...}}
        self._confirm = None                # 0.9.4-alpha.64: Confirm writer (tagged jumps, see _do_trace_confirm)

    # ------------------------------------------------------------- status
    def _capabilities(self):
        return {'interrupt': True, 'rom_writes': False, 'watch_width': True, 'mode_locked_breaks': False,
                'architecture': 'MIPS R3000A (MIPS-I, little-endian) + GTE', 'address_space': 'PlayStation CPU',
                'exact_hits': True}

    def _status(self):
        status = super()._status()
        status['kept'] = {f'0x{a:08X}': {'keep': bool(p.get('keep')), 'reapplied': p.get('reapplied', 0),
                                         'direct': p.get('direct', 0), 'paused': p.get('paused', 0),
                                         'last': p.get('last_reapply'), 'error': p.get('keep_error')}
                          for a, p in self._patches.items()}
        status['confirm'] = self._confirm_view()
        values = getattr(self, '_values', {})
        status['patches'] = status['patches'] + [f'0x{a:08X}' for a in values if a not in self._patches]
        status['values'] = {f'0x{a:08X}': {'value': v.get('value'), 'type': v.get('value_type'),
                                           'rewritten': v.get('rewritten', 0), 'error': v.get('error')}
                            for a, v in values.items()}
        status['note'] = ('Breakpoints and watchpoints make DuckStation use its interpreter, so a hit is exact. The '
                          'reported PC is the NEXT instruction: the store/load is normally the one just before it '
                          '(a branch delay slot is the exception and is shown unconfirmed).')
        return status

    # ----------------------------------------------------------- registers
    def _do_registers(self, _args):
        self._require()
        if self._state != 'stopped':
            raise GbaDebugError('Pause the game to read registers')
        regs = self._read_registers()
        return {'registers': format_mips_registers(regs), 'pc': f"0x{regs['pc']:08X}", 'thumb': False}

    # ------------------------------------------------------------- memory
    def _gdb_read(self, address, length):
        try:
            return super()._gdb_read(address, length)
        except GbaDebugError as exc:
            raise GbaDebugError(str(exc).replace('GBA memory', 'PlayStation memory')) from exc

    def _do_memory_read(self, args):
        address = ps1_address(args.get('address'))
        length = min(max(int(args.get('length', 64)), 1), 4096)
        data = self._read_code(address, length)
        return {'address': args['address'], 'length': len(data), 'bytes': list(data)}

    # ---------------------------------------------------------------- tracing
    def _watch_points(self, address, length):
        # DuckStation's GDB software-watchpoint implementation varies by
        # release in how it handles sub-word / unaligned starts. On real Deck
        # hardware, a lives byte at 0x800AD901 missed Z2(0x800AD901,1/2/4)
        # but fired when watching the containing word at 0x800AD900,4.
        # Monitor *whole aligned words* covering the requested guest bytes.
        # Keep the original address/width in the trace for attribution and
        # prominently disclose that neighbouring bytes are also watched.
        # Non-main-RAM regions retain their original precise RSP request.
        if ram_offset(address) is None or ram_offset(address + length - 1) is None:
            return [(address, length)]
        first = address & ~3
        last = (address + length - 1) & ~3
        return [(word, 4) for word in range(first, last + 1, 4)]

    def _do_trace_start(self, args):
        ps1_address(args.get('address'))
        super()._do_trace_start(args)
        points = self._trace.get('point', {}).get('points', [])
        requested = int(self._trace['address'], 16)
        length = self._trace['length']
        if points != [(requested, length)]:
            first, final = points[0][0], points[-1][0] + points[-1][1] - 1
            self._trace['covers'] = (f'0x{first:08X}–0x{final:08X} ({len(points)} aligned '
                                    f'word(s); requested 0x{requested:08X} + {length} B; '
                                    'neighbouring bytes may also hit)')
            self._trace['alignment_note'] = ('PS1 byte/unaligned watch widened to 4-byte word boundaries; '
                                             'check the decoded MIPS access against the originally requested bytes.')
        return self._status()

    def _find_access(self, pc, regs, thumb, mode, data_address):
        """Straight-line access at pc-4 only (kept for the PCSX2 subclass; DuckStation uses _attribute)."""
        length = int(self._trace.get('length') or 4)
        mode = _MODES.get(mode, mode)
        try:
            start = (pc - self.LOOKBACK * 4) & 0xFFFFFFFF
            data = self._gdb_read(start, self.LOOKBACK * 4)
            entries = [((start + i * 4) & 0xFFFFFFFF, int.from_bytes(data[i * 4:i * 4 + 4], 'little'))
                       for i in range(len(data) // 4)]
            found = find_access(entries, pc, regs, mode, data_address, length)
            if not found or found['skid'] != 0 or not found['confirmed']:
                return None
            raw = found['word'].to_bytes(4, 'little')
            row = decode_mips(raw, found['address'])[0]
            return {'address': f"0x{found['address']:08X}", 'text': row['text'], 'bytes': raw.hex().upper(),
                    'kind': found['kind'], 'confirmed': True, 'skid': 0,
                    'effective_address': f"0x{found['ea']:08X}" if found['ea'] is not None else None,
                    'note': 'instruction just before the reported PC'}
        except Exception:  # best effort: never lose the hit over the hint
            return None

    PEEK_CHUNK = 0x100000          # DuckStation reads go through process_vm_readv capped at 1 MiB per call

    def _peek_ram(self):
        """All 2 MiB of main RAM, read directly in 1 MiB pieces (one 2 MiB read is refused by the reader)."""
        parts = []
        for at in range(0, RAM_MASK_SIZE, self.PEEK_CHUNK):
            try:
                part = self.peek(0x80000000 + at, self.PEEK_CHUNK)
            except Exception:
                return None
            if part is None or len(part) != self.PEEK_CHUNK:
                return None
            parts.append(bytes(part))
        return b''.join(parts)

    def _ram_image(self, pc, around=()):
        """Main RAM (2 MiB) at this stop, read straight from DuckStation's memory (milliseconds). Without that
        direct read only small GDB windows are filled in (pc-0x100..pc+8 and ``around``), so delay-slot writers
        elsewhere cannot be found; ``self._ram_partial`` says so."""
        data = self._peek_ram() if self.peek else None
        if data is not None and len(data) == RAM_MASK_SIZE:
            self._ram_partial = False
            return data
        self._ram_partial = True
        image = bytearray(RAM_MASK_SIZE)
        for start, size in [((pc - 0x100) & ~3, 0x108)] + [(a & ~3, 8) for a in around]:
            offset = ram_offset(start)
            if offset is None or offset + size > RAM_MASK_SIZE:
                continue
            try:
                image[offset:offset + size] = self._gdb_read(start, size)[:size]
            except GbaDebugError:
                pass
        return bytes(image)

    def _attribute(self, pc, regs, mode, data_address):
        """attribute_stop for the current watch; never raises (the hit is kept even if attribution fails)."""
        try:
            tagged = self._tagged_access(pc, regs) if self._confirm else None
            if tagged:
                return tagged
            requested = int(self._trace['address'], 16)
            width = int(self._trace.get('length') or 4)
            started = time.monotonic()
            around = [a for a in (data_address, requested) if a is not None]
            out = attribute_stop(self._ram_image(pc, around), pc, regs, _MODES.get(mode, mode), requested,
                                 requested + width - 1, data_address)
            out['ms'] = round((time.monotonic() - started) * 1000, 1)
            if out.get('search') is not None:
                out['search']['ram'] = 'GDB windows only' if self._ram_partial else 'direct'
                out['search']['ms'] = out['ms']
            if self._ram_partial and not out.get('access'):
                out['error'] = 'RAM could not be read directly, so branch delay slots were not searched'
            return out
        except Exception as exc:  # noqa: BLE001 - best effort
            return {'access': None, 'candidates': [], 'relevant': None, 'error': str(exc)[:200]}

    def _service_trace(self):
        if self.emulator != 'duckstation':
            return self._service_trace_ps2()
        if self._trace.get('state') == 'armed':
            hit = self._pending.pop(0) if self._pending else self._poll()
            if hit is not None:
                # A trap/interrupt/execute breakpoint is not a memory watch hit.
                expected = {'write': ('watch',), 'read': ('rwatch',),
                            'access': ('watch', 'rwatch', 'awatch')}
                mode = _MODES.get(self._trace.get('mode'), self._trace.get('mode'))
                if hit.get('reason') != 'watch' or hit.get('mode') not in expected.get(mode, ()):
                    self._clear_watch()
                    self._trace['state'] = 'stopped'
                    self._trace['note'] = ('DuckStation stopped without a matching memory-watch reply; '
                                           'this stop is not counted as a watch hit. Stop: ' + str(self._stop_reason))
                    return
                if '_attr' not in hit:
                    regs = self._regs if self._regs and self._stop_pc is not None else self._read_registers()
                    hit['_regs'] = regs
                    hit['_attr'] = self._attribute(regs['pc'], regs, _MODES.get(hit.get('mode'), mode),
                                                   hit.get('address'))
                if hit['_attr'].get('relevant') is False:
                    # proven: the access only touched neighbouring bytes of the aligned word Malory had to arm
                    self._trace['skipped'] = self._trace.get('skipped', 0) + 1
                    self._continue()
                    self._check_trace_timeout()
                    return
                self._pending.insert(0, hit)
        GbaDebugger._service_trace(self)

    def _service_trace_ps2(self):
        # Word widening is a transport workaround, not the user's watch range.
        # Discard only a decoded immediate access proven to miss that range.
        if self._trace.get('state') == 'armed':
            hit = self._pending.pop(0) if self._pending else self._poll()
            if hit is not None:
                expected = {'write': ('watch',), 'read': ('rwatch',),
                            'access': ('watch', 'rwatch', 'awatch')}
                mode = _MODES.get(self._trace.get('mode'), self._trace.get('mode'))
                if hit.get('reason') != 'watch' or hit.get('mode') not in expected.get(mode, ()):
                    self._clear_watch()
                    self._trace['state'] = 'stopped'
                    self._trace['note'] = ('The emulator stopped without a matching memory-watch reply; '
                                           'this stop is not counted as a watch hit. Stop: ' + str(self._stop_reason))
                    return
                regs = self._regs if self._regs and self._stop_pc is not None else self._read_registers()
                pc = regs['pc']
                try:
                    word = int.from_bytes(self._gdb_read((pc - 4) & 0xFFFFFFFF, 4), 'little')
                    info = mem_access(word)
                    ea = effective_address(word, regs) if info else None
                    span = touched_range(word, ea) if ea is not None else None
                    requested = int(self._trace['address'], 16)
                    width = int(self._trace['length'])
                    kind = {'write': 'store', 'read': 'load'}.get(mode)
                    if span and (kind is None or info['kind'] == kind) and not (
                            span[0] <= requested + width - 1 and requested <= span[1]):
                        self._trace['skipped'] = self._trace.get('skipped', 0) + 1
                        self._continue()
                        self._check_trace_timeout()
                        return
                except Exception:
                    pass
                self._pending.insert(0, hit)
        GbaDebugger._service_trace(self)

    def _hit_record(self, hit):
        regs = hit.get('_regs') or (self._regs if self._regs and self._stop_pc is not None else self._read_registers())
        pc = regs['pc']
        mode = _MODES.get(hit.get('mode')) or self._trace.get('mode')
        record = {'mode': mode,
                  'data_address': f"0x{hit['address']:08X}" if hit.get('address') is not None else self._trace.get('address'),
                  'requested_address': self._trace.get('address'),
                  'pc': f'0x{pc:08X}', 'stop_pc': f'0x{pc:08X}', 'lr': f"0x{regs['r31']:08X}", 'thumb': False,
                  'registers': format_mips_registers(regs), 'time': time.strftime('%H:%M:%S')}
        if self.emulator != 'duckstation':
            # GDB reports the stop address, which can be the aligned start rather than the byte selected in Find:
            # validate against the requested bytes, never the widened word.
            requested = int(self._trace['address'], 16) if self._trace.get('address') else hit.get('address')
            record['access'] = self._find_access(pc, regs, False, mode, requested) if requested is not None else None
            return record
        attr = hit.get('_attr') or self._attribute(pc, regs, mode, hit.get('address'))
        record['access'] = attr.get('access')
        if len(attr.get('candidates') or []) > 1:
            record['candidates'] = attr['candidates']
        if attr.get('error'):
            record['attribution_error'] = attr['error']
        if attr.get('search') is not None:
            record['search'] = attr['search']
        access = record['access']
        if access and access.get('confirmed'):
            record['pc'] = access['address']          # group "Instructions accessing this address" by the writer
            if access.get('skid'):
                record['registers_note'] = (f'Registers at the stop, right after this {access["kind"]} '
                                            f'(the branch delay slot); DuckStation then stood at 0x{pc:08X}.')
        return record

    # ------------------------------------------------------------ breakpoints
    def _do_break_set(self, args):
        self._require()
        address = ps1_address(args.get('address'), 'PlayStation code address') & ~3
        self._ensure_stopped('Set a breakpoint')
        if self._send(f'Z0,{address:x},4') != 'OK':
            raise GbaDebugError('DuckStation refused the breakpoint')
        self._breaks[address] = {'thumb': False}
        return self._status()

    def _do_break_clear(self, args):
        self._require()
        address = ps1_address(args.get('address'), 'breakpoint address')
        if address not in self._breaks:
            raise GbaDebugError('No Malory breakpoint at this address')
        self._ensure_stopped('Clear a breakpoint')
        self._send(f'z0,{address:x},4')
        del self._breaks[address]
        return self._status()

    def _clear_breaks(self):
        for address in list(self._breaks):
            try:
                self._send(f'z0,{address:x},4')
            except GbaDebugError:
                pass
        self._breaks = {}

    # ----------------------------------------------------------- disconnect
    def _do_disconnect(self, _args):
        """DuckStation has no 'D' packet: remove our points, leave the game running, close the socket."""
        if self._socket is None:
            return self._status()
        try:
            if self._state == 'running':
                self._pause()
            if self._state == 'stopped':
                self._clear_watch()
                self._clear_breaks()
                self._continue()
        except (GbaDebugError, OSError):
            pass
        self._close()
        return self._status()

    # ------------------------------------------------------------ disassembly
    def _do_disassemble(self, args):
        raw = args.get('address')
        if raw in (None, '', 'PC'):
            if self._stop_pc is None:
                raise GbaDebugError('Pause the game or catch a watchpoint hit to use the current PC')
            address = self._stop_pc
        else:
            address = ps1_address(raw, 'PlayStation code address')
        address &= ~3
        count = min(max(int(args.get('count', 10)), 1), 40)
        before = min(max(int(args.get('before', 0)), 0), 40)
        start = max(address - before * 4, 0)
        before = (address - start) // 4
        data = self._read_code(start, (before + count) * 4)
        rows = decode_mips(data, start)
        for row in rows:
            at = int(row['address'], 16)
            row['thumb'] = False
            if at in self._breaks:
                row['breakpoint'] = True
            if at in self._patches:
                row['patched'] = True
                row['original_hex'] = self._patches[at]['original'].hex().upper()
                row['kept'] = bool(self._patches[at].get('keep'))
                row['reapplied'] = self._patches[at].get('reapplied', 0)
                row['reapplied_direct'] = self._patches[at].get('direct', 0)
        return {'address': f'0x{address:08X}', 'start': f'0x{start:08X}', 'thumb': False,
                'rows': rows[:before + count], 'decoder': _capstone()[1]}

    # ---------------------------------------------------------------- patches
    def _patch_bytes(self, args):
        address = ps1_address(args.get('address'), 'instruction address')
        text = str(args.get('text', '')).strip()
        if not text and not args.get('nop'):
            raise ValueError('Enter an instruction or opcode')
        if address % 4:
            raise GbaDebugError('MIPS instructions must be 4-byte aligned')
        if args.get('nop') or (args.get('mode') != 'hex' and re.fullmatch(r'nop', text, re.I)):
            new = NOP                                           # sll zero, zero, 0
        elif args.get('mode') == 'hex':
            digits = re.sub(r'\s+', '', text)
            if not re.fullmatch(r'[0-9a-fA-F]{8}', digits):
                raise ValueError('Enter the instruction word as 8 hex digits, e.g. 3C080013')
            new = int(digits, 16).to_bytes(4, 'little')
        else:
            new = assemble_mips(text, address, cpu=self.MIPS_CPU)
        return address, False, new

    def _writable(self, address, size):
        offset = ram_offset(address)
        if offset is None:
            raise GbaDebugError('Code patches are limited to PlayStation main RAM (0x80000000-0x801FFFFF); the BIOS is read-only')
        if offset + size > RAM_MASK_SIZE:
            raise GbaDebugError('The patch runs past the end of main RAM')
        return 'ram'

    def _decode_one(self, data, address):
        try:
            return decode_mips(data, address)[0]['text']
        except Exception:
            return data.hex().upper()

    def _do_patch_preview(self, args):
        address, _, new = self._patch_bytes(args)
        self._writable(address, len(new))
        old = self._patches.get(address, {}).get('original') or self._read_code(address, len(new))
        return {'address': f'0x{address:08X}', 'thumb': False, 'before_hex': old.hex().upper(),
                'after_hex': new.hex().upper(), 'before': self._decode_one(old, address),
                'after': self._decode_one(new, address), 'region': 'ram'}

    def forget_patches(self):
        with self._lock:
            self._patches = {}
            self._values = {}
            self._owner = None
            if hasattr(self.peek, 'reset'):
                self.peek.reset()

    def set_owner(self, pid, started, identity):
        with self._lock:
            owner = (pid, str(started), tuple(identity))
            if self._owner and (self._owner[:2] != owner[:2] or
                                not same_ps1_game(owner[2], self._owner[2])):
                self._close()
                self.forget_patches()
            self._owner = owner

    def _keep_owner_current(self):
        if self.service is None:
            return True                 # standalone protocol clients have no scanner binding
        if not self._owner:
            return False
        pid, started, game = self._owner
        selected = self.service.selected
        if (not selected or selected[0] != pid or str(selected[1]) != started or
                str(process_start(pid)) != started):
            self.forget_patches()
            return False
        reply = self.service.request('status', {})
        state = reply.get('result') if reply.get('ok') else None
        if not isinstance(state, dict) or not state.get('game'):
            return False               # temporary identity loss never authorizes an automatic write
        if not same_ps1_game((state['game'], state.get('code', '')), game):
            self.forget_patches()
            return False
        return True

    def _do_patch_restore(self, args):
        """Put the original instruction back, but never over code the game has rewritten since the patch.
        A kept value is simply released: the game owns the value again (nothing is written back)."""
        raw = ps1_address(args.get('address'), 'patched address')
        group = (self._patches.get(raw & ~3) or {}).get('group')
        if group:
            return self._restore_group(group)
        if raw in self._values:
            del self._values[raw]
            return {'address': f'0x{raw:08X}', 'restored': True, 'released': True, **self._status()}
        self._require()
        address = ps1_address(args.get('address'), 'patched instruction address') & ~3
        patch = self._patches.get(address)
        if not patch:
            raise GbaDebugError('No Malory patch at this address')
        was_running = self._ensure_stopped('Restore a patch')
        try:
            now = self._gdb_read(address, len(patch['original']))
            if now == patch['original']:
                del self._patches[address]
                return {'address': f'0x{address:08X}', 'restored': True, 'note': 'The original was already in place.',
                        **self._status()}
            if now != patch['patched']:
                del self._patches[address]
                return {'address': f'0x{address:08X}', 'restored': False, **self._status(), 'note': GAME_REPLACED_NOTE}
            self._gdb_write(address, patch['original'])
            if self._gdb_read(address, len(patch['original'])) != patch['original']:
                raise GbaDebugError('Restore did not verify')
            del self._patches[address]
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return {'address': f'0x{address:08X}', 'restored': True, **self._status()}

    # ------------------------------------------------------- keep patched
    # A patch written into RAM is lost when the game reloads that code from disc (an overlay). The keeper watches
    # each kept patch with a plain RAM read (no pause) and writes it again through GDB (the emulator's own bus, so it
    # can flush what it translated) whenever the word is back to the original. Code the game replaced with
    # something else is never overwritten.
    def _do_patch_apply(self, args):
        out = super()._do_patch_apply(args)
        address = ps1_address(args.get('address'), 'instruction address') & ~3
        patch = self._patches.get(address)
        if patch is not None:
            patch['keep'] = args.get('keep') is not False
            patch.setdefault('reapplied', 0)
            patch.pop('keep_error', None)
            if patch['keep']:
                self._start_keeper()
        out['kept'] = bool(patch and patch.get('keep'))
        return out

    def _peek_code(self, address, length):
        """Library checks read RAM directly (no pause); fall back to GDB when that is not possible."""
        if self.peek is not None:
            try:
                now = self.peek(address, length)
            except Exception:
                now = None
            if now is not None:
                return bytes(now)
        return super()._peek_code(address, length)

    def _start_keeper(self):
        if self._keeper is not None and self._keeper.is_alive():
            return
        self._keeper = threading.Thread(target=_keep_loop, args=(weakref.ref(self),), name='ps1-keeper', daemon=True)
        self._keeper.start()

    def _keep_once(self):
        """One keeper tick. Returns True while something is being kept (the loop then polls at frame rate)."""
        active = self._keep_values()
        if self._socket is None or self.peek is None or not self._patches:
            return active
        for address, patch in list(self._patches.items()):
            if not patch.get('keep'):
                continue
            active = True
            try:
                now = self.peek(address, len(patch['patched']))
            except Exception:
                continue
            if now is None or now == patch['patched'] or now != patch['original']:
                continue                      # still patched, unreadable, or replaced by other code: leave it alone
            with self._lock:
                if self._socket is None or self._patches.get(address) is not patch:
                    continue
                if not self._keep_owner_current():
                    continue
                self._reapply(address, patch)
        return active

    # ------------------------------------------------- kept values (0.9.4-alpha.61)
    # "Add to patches" on a Find result: the value is saved in the game's PS1 patch library and, while ON, written
    # back whenever the game changes it (like a GameShark 30/80 code, but from Malory, no cheat file). Data is
    # written straight into DuckStation's RAM (no pause, no GDB connection needed); GDB is the fallback.
    def _keep_values(self):
        if not self._values or self.peek is None:
            return bool(self._values)
        for address, item in list(self._values.items()):
            try:
                now = self.peek(address, len(item['patched']))
            except Exception:
                continue
            if now is None or now == item['patched']:
                continue
            with self._lock:
                if self._values.get(address) is not item or not self._keep_owner_current():
                    continue
                if self._write_value(address, item['patched']):
                    item['rewritten'] = item.get('rewritten', 0) + 1
                    item.pop('error', None)
                else:
                    item['error'] = 'Could not write it (connect the debugger in Debug as a fallback)'
        return True

    def _write_value(self, address, data):
        poke = getattr(self.peek, 'poke', None)
        try:
            if poke is not None and poke(address, data) and self.peek(address, len(data)) == data:
                return True
        except Exception:
            pass
        if self._socket is None:
            return False
        was_running = self._ensure_stopped('Write a kept value')
        try:
            self._gdb_write(address, data)
            return self._gdb_read(address, len(data)) == data
        except GbaDebugError:
            return False
        finally:
            if was_running and self._state == 'stopped':
                self._continue()

    def _activate_value(self, entry):
        address = int(entry['address'], 16)
        data = bytes.fromhex(entry['patched_hex'])
        self._values[address] = {'patched': data, 'id': entry.get('id'), 'value': entry.get('value'),
                                 'value_type': entry.get('value_type'), 'rewritten': 0}
        written = self._write_value(address, data)
        self._start_keeper()
        return written

    @staticmethod
    def value_bytes(value, value_type):
        text = str(value).strip()
        kind = str(value_type or 'u8').lower()
        size = {'u8': 1, 's8': 1, 'u16': 2, 's16': 2, 'u32': 4, 's32': 4, 'f32': 4}.get(kind)
        if size is None:
            raise ValueError('Only 8, 16 and 32-bit values can be kept on PS1')
        if kind == 'f32':
            return struct.pack('<f', float(text))
        from malory_values import parse_int
        number = parse_int(text)
        if not -(1 << (8 * size - 1)) <= number < (1 << (8 * size)):
            raise ValueError(f'{text} does not fit in {kind}')
        return (number & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')

    def _do_library_value_save(self, args):
        """Add a value to the game's patch library and keep it (ON)."""
        address = ps1_address(args.get('address'), 'address')
        data = self.value_bytes(args.get('value'), args.get('value_type'))
        if ram_offset(address) is None or ram_offset(address) + len(data) > RAM_MASK_SIZE:
            raise GbaDebugError('Values can only be kept in PlayStation main RAM (0x80000000-0x801FFFFF)')
        if not self._keep_owner_current():
            raise GbaDebugError('The game could not be verified. Bind it again in Find.')
        platform, key = self._library_where(args)
        current = None
        try:
            current = self.peek(address, len(data)) if self.peek else None
        except Exception:
            current = None
        original = bytes(current) if current is not None else data
        name = ' '.join(str(args.get('name') or '').split()) or f"{args.get('value_type') or 'u8'} {address:08X} = {args.get('value')}"
        entry = {'name': name, 'address': f'0x{address:08X}', 'kind': 'value',
                 'value_type': str(args.get('value_type') or 'u8'), 'value': str(args.get('value')).strip(),
                 'original_hex': original.hex(), 'patched_hex': data.hex(), 'keep': True}
        try:
            saved = self._library().save(platform, key, args.get('game'), [entry])
        except (PatchLibraryError, OSError) as exc:
            raise GbaDebugError(str(exc)) from exc
        stored = next((p for p in saved['patches'] if p['address'] == entry['address']), entry)
        written = self._activate_value(stored)
        return {**self._library_view(saved), 'saved': 1, 'written': written, 'state': self._status()}

    def _do_library_apply(self, args):
        """Kept values switch on without the debugger; code patches go through the GDB path as before."""
        platform, key = self._library_where(args)
        try:
            data = self._library().load(platform, key)
        except PatchLibraryError as exc:
            raise GbaDebugError(str(exc)) from exc
        wanted = args.get('id')
        values = [p for p in data['patches'] if p.get('kind') == 'value' and (not wanted or p['id'] == wanted)]
        code = [p for p in data['patches'] if p.get('kind', 'code') == 'code' and (not wanted or p['id'] == wanted)]
        group_ids = {p['group'] for p in code if p.get('group')}
        code = [p for p in code if not p.get('group')]
        group_results = []
        for gid in group_ids:
            parts = [p for p in data['patches'] if p.get('group') == gid]
            try:
                self._apply_group(gid, parts)
                group_results.append({'id': parts[0]['id'], 'address': parts[0]['address'], 'status': 'applied'})
            except (GbaDebugError, ValueError) as exc:
                group_results.append({'id': parts[0]['id'], 'address': parts[0]['address'], 'status': 'failed',
                                      'message': str(exc)})
        if not values and not code and not group_ids:
            raise GbaDebugError('No saved patches to apply')
        if values and not self._keep_owner_current():
            raise GbaDebugError('The game could not be verified. Bind it again in Find.')
        results = []
        for entry in values:
            ok = self._activate_value(entry)
            results.append({'id': entry['id'], 'address': entry['address'],
                            'status': 'applied' if ok else 'failed',
                            **({} if ok else {'message': 'Could not write the value yet; Malory keeps trying'})})
        results += group_results
        out = {**self._library_view(data), 'results': results, 'applied': sum(r['status'] == 'applied' for r in results),
               'staged': 0, 'state': self._status()}
        if code and (self._socket is not None or not values):
            more = self._apply_plain(args, code)
            out['results'] += more['results']
            out['applied'] += more['applied']
            out['staged'] = more.get('staged', 0)
            out['state'] = more.get('state', out['state'])
        return out

    def _library_view(self, data):
        view = super()._library_view(data)
        groups = {}
        for row in view['patches']:
            if row.get('group'):
                groups.setdefault(row['group'], []).append(row)
        for parts in groups.values():                   # one row per conditional patch: its hook (order 0)
            parts.sort(key=lambda r: r.get('order', 0))
            on = all(r['applied'] for r in parts)
            for r in parts[1:]:
                r['hidden'] = True
            parts[0]['applied'] = on
        view['patches'] = [r for r in view['patches'] if not r.get('hidden')]
        for row in view['patches']:
            if row.get('kind') == 'value':
                kept = self._values.get(int(row['address'], 16))
                row['applied'] = bool(kept and kept['patched'].hex().upper() == row['patched_hex'].upper())
                row['text'] = f"keep {row.get('value_type') or ''} = {row.get('value')}".replace('  ', ' ')
        return view

    def _do_library_delete(self, args):
        try:
            platform, key = self._library_where(args)
            entry = next((p for p in self._library().load(platform, key)['patches'] if p['id'] == args.get('id')), None)
        except (PatchLibraryError, GbaDebugError):
            entry = None
        if entry and entry.get('kind') == 'value':
            self._values.pop(int(entry['address'], 16), None)
        return super()._do_library_delete(args)

    # ------------------------------------------------- Confirm writer (0.9.4-alpha.64, tagged jumps)
    # Several stores can fit a watch hit exactly (Crash: nine script handlers end with `b 0x8003a06c` + `sw v1,(v0)`
    # in its delay slot). alpha.63 used breakpoints on the candidates; they stop on every run of a shared handler and
    # made the game unplayable. Now each candidate's unconditional jump back (B: `b target`) is pointed at its own
    # 8-byte trampoline T in unused RAM (`j target; nop`): the game does the same thing with one extra jump, and the
    # normal watch stays armed, so it only stops on a real write. The store still runs in the delay slot of B, and
    # DuckStation reports the NEXT PC, which is now T, so the stop PC names the handler exactly. The originals go back
    # when the watch ends.
    CONFIRM_MAX = 8
    TRAMP_FLOOR = 0x80010000           # above the BIOS kernel area
    TRAMP_CEIL = 0x801F0000            # below the stack at the top of RAM

    @staticmethod
    def _unconditional(word, at):
        """Target of an always-taken MIPS jump/branch at `at` (j, b = beq x,x, bgez zero), else None."""
        op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
        rel = (at + 4 + (((word & 0xFFFF) ^ 0x8000) - 0x8000) * 4) & 0xFFFFFFFF
        if op == 2:
            return ((at + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        if op == 4 and rs == rt:
            return rel
        if op == 1 and rs == 0 and rt == 1:
            return rel
        return None

    def _free_run(self, size):
        """A zero run of `size` bytes (8-aligned) in RAM that stays zero for a moment; None if there is none."""
        image = self._peek_ram() if self.peek else None
        if image is None:
            raise GbaDebugError('Confirm writer needs to read DuckStation RAM directly; it could not')
        hi, lo = self.TRAMP_CEIL - 0x80000000, self.TRAMP_FLOOR - 0x80000000
        zero = bytes(size + 64)                     # 32 bytes of zero margin on each side
        at = image.rfind(zero, lo, hi)
        while at >= lo:
            start = 0x80000000 + ((at + 32 + 7) & ~7)
            time.sleep(0.25)
            again = self.peek(start - 32, size + 64)
            if again is not None and not any(again):
                return start
            at = image.rfind(zero, lo, at)
        return None

    def _confirm_view(self):
        job = self._confirm
        if not job:
            return None
        return {'state': job['state'], 'note': job.get('note', ''), 'writer': job.get('writer'),
                'address': f"0x{job['lo']:08X}", 'length': job['hi'] - job['lo'] + 1,
                'counts': [{'address': f"0x{t['store']:08X}", 'text': t['text'], 'count': t['count'],
                            'value': t.get('value')} for t in job['tags'].values()],
                'skipped': job.get('skipped', [])}

    def _do_trace_confirm(self, args):
        self._require()
        address = args.get('address') or self._trace.get('address')
        length = int(args.get('length') or self._trace.get('length') or 1)
        lo = ps1_address(address, 'watched address')
        raw = [c for c in (args.get('candidates') or []) if isinstance(c, dict)][:self.CONFIRM_MAX]
        if not raw:
            raise GbaDebugError('No candidate instructions to confirm')
        if self._trace.get('state') in ('armed', 'stopping'):
            self._stop_trace('stopped')
        self._untag()
        self._ensure_stopped('Confirm writer')
        chosen, skipped = [], []
        for c in raw:
            try:
                store = ps1_address(c.get('address'), 'candidate') & ~3
                branch = ps1_address(c.get('branch'), 'candidate jump') & ~3
            except ValueError:
                skipped.append({'address': str(c.get('address')), 'why': 'not reached through a jump'})
                continue
            if store != branch + 4:
                skipped.append({'address': f'0x{store:08X}', 'why': 'not in a jump delay slot'})
                continue
            word = int.from_bytes(self._gdb_read(branch, 4), 'little')
            target = self._unconditional(word, branch)
            if target is None:
                skipped.append({'address': f'0x{store:08X}', 'why': 'its jump is conditional or through a register'})
                continue
            chosen.append((store, branch, word, target))
        if not chosen:
            raise GbaDebugError('None of the candidates can be tagged: ' +
                                '; '.join(f"{x['address']} {x['why']}" for x in skipped))
        base = self._free_run(8 * len(chosen))
        if base is None:
            raise GbaDebugError('No unused RAM was found for the tags')
        tags, done = {}, []
        try:
            for n, (store, branch, word, target) in enumerate(chosen):
                tramp = base + 8 * n
                code = (2 << 26) | ((target >> 2) & 0x03FFFFFF)            # j target ; nop
                self._gdb_write(tramp, code.to_bytes(4, 'little') + bytes(4))
                hook = (2 << 26) | ((tramp >> 2) & 0x03FFFFFF)             # j tramp (same delay slot)
                self._gdb_write(branch, hook.to_bytes(4, 'little'))
                if self._gdb_read(branch, 4) != hook.to_bytes(4, 'little'):
                    raise GbaDebugError('A tag did not verify')
                done.append(branch)
                tags[tramp] = {'store': store, 'branch': branch, 'original': word, 'hook': hook, 'target': target,
                               'text': self._decode_one(self._gdb_read(store, 4), store), 'count': 0}
        except Exception:
            self._confirm = {'tags': tags, 'lo': lo, 'hi': lo + length - 1, 'state': 'cancelled', 'base': base}
            self._untag()
            raise
        self._confirm = {'state': 'counting', 'tags': tags, 'lo': lo, 'hi': lo + length - 1, 'base': base,
                         'size': 8 * len(chosen), 'skipped': skipped}
        mode = {'store': 'write', 'load': 'read'}.get(args.get('kind'), 'write')
        self._do_trace_start({'address': f'0x{lo:08X}', 'length': length, 'mode': mode,
                              'seconds': int(args.get('seconds') or 60), 'after_hit': 'continue'})
        return self._status()

    def _do_trace_confirm_stop(self, _args):
        if self._trace.get('state') in ('armed', 'stopping'):
            self._stop_trace('stopped')
        self._untag()
        self._resume_after_confirm()
        return self._status()

    def _resume_after_confirm(self):
        """Never leave the game paused (a watch stop can be pending at a trampoline when Stop is pressed)."""
        if self._socket is not None and self._state == 'stopped' and self._trace.get('state') not in ('hit',):
            self._pending = []
            self._continue()

    def _stop_trace(self, final):
        # Put the jumps back while the watch still keeps DuckStation in its interpreter, then remove the watch.
        if self._confirm and self._confirm.get('state') == 'counting' and self._socket is not None:
            self._untag()
        super()._stop_trace(final)

    def _untag(self):
        """Put every tagged jump back (only where it still holds our hook).

        The trampolines are deliberately LEFT in place (`j target; nop`, 8 bytes each in RAM that was unused): the CPU
        may be stopped at one right now (the next PC after a tagged store), or code translated while tagged may
        still jump there. A wiped trampoline is what froze Crash in alpha.64; a kept one just jumps on, as the
        original branch did."""
        job = self._confirm
        if not job or not job.get('tags') or job.get('untagged') or self._socket is None:
            return
        was_running = self._ensure_stopped('Remove the Confirm writer tags')
        try:
            for tramp, tag in job['tags'].items():
                try:
                    if self._gdb_read(tag['branch'], 4) == tag['hook'].to_bytes(4, 'little'):
                        self._gdb_write(tag['branch'], tag['original'].to_bytes(4, 'little'))
                except GbaDebugError as exc:
                    job['note'] = f'Could not restore 0x{tag["branch"]:08X}: {exc}'
            job['untagged'] = True
            if job['state'] == 'counting':
                job['state'] = 'done'
        finally:
            if was_running and self._state == 'stopped':
                self._continue()

    def _end_trace(self, state):
        super()._end_trace(state)
        if self._confirm and self._confirm.get('state') == 'counting':
            self._untag()

    def _tagged_access(self, pc, regs):
        """The stop PC is one of our trampolines: the store in its jump's delay slot made the access."""
        job = self._confirm
        tag = job and job.get('tags', {}).get(pc)
        if not tag:
            return None
        word = int.from_bytes(self._gdb_read(tag['store'], 4), 'little')
        info = mem_access(word)
        ea = effective_address(word, regs) if info else None
        span = touched_range(word, ea) if ea is not None else None
        stored = None
        if info and info['kind'] == 'store' and not info['partial']:
            rt = (word >> 16) & 31
            value = regs.get(f'r{rt}', 0) & ((1 << (8 * info['width'])) - 1)
            stored = f"{ABI[rt]} = 0x{value:0{2 * info['width']}X} ({value})"
        tag['count'] += 1
        tag['value'] = stored
        job['writer'] = f"0x{tag['store']:08X}"
        relevant = None if not span else (span[0] <= job['hi'] and job['lo'] <= span[1])
        braw = tag['original'].to_bytes(4, 'little')
        return {'access': {'address': f"0x{tag['store']:08X}", 'text': tag['text'], 'kind': info['kind'] if info else '',
                           'bytes': word.to_bytes(4, 'little').hex().upper(), 'confirmed': True, 'skid': 1,
                           'effective_address': f'0x{ea:08X}' if ea is not None else None, 'stored': stored,
                           'value_checked': False, 'branch': f"0x{tag['branch']:08X}",
                           'watched': watched_part(word, regs, ea, job['lo'], job['hi']),
                           'branch_text': self._decode_one(braw, tag['branch']),
                           'note': (f"confirmed: it ran in the delay slot of {self._decode_one(braw, tag['branch'])} at "
                                    f"0x{tag['branch']:08X}, whose jump Malory had tagged (DuckStation stopped at "
                                    f"the tag 0x{pc:08X})")},
                'candidates': [], 'relevant': relevant}

    def _close(self):
        # A patch lives in the game's RAM, not in the GDB connection. Keep the originals across disconnects so
        # Restore still works after a reconnect; main.py calls forget_patches() when the game really changes.
        # Confirm writer tags are removed first while the connection still works.
        job = self._confirm
        if job and job.get('state') == 'counting' and self._socket is not None:
            try:
                self._untag()
            except Exception:
                pass
        self._confirm = None
        kept = dict(self._patches)
        super()._close()
        self._patches = kept

    def _apply_plain(self, args, entries):
        """The inherited per-instruction library apply, limited to `entries` (no groups)."""
        ids = {p['id'] for p in entries}
        if args.get('id'):
            return GbaDebugger._do_library_apply(self, args)
        results, applied, staged, state = [], 0, 0, None
        for pid in ids:
            more = GbaDebugger._do_library_apply(self, {**args, 'id': pid})
            results += more['results']
            applied += more['applied']
            staged += more.get('staged', 0)
            state = more.get('state', state)
        return {'results': results, 'applied': applied, 'staged': staged, 'state': state or self._status()}

    # ------------------------------------------- conditional patch for a shared store (0.9.4-alpha.67)
    def _do_patch_conditional(self, args):
        """Change a confirmed delay-slot store only when it writes the watched address (see malory_ps1_skip).
        Applied at once (the game is paused for the few writes) and saved in the game's Patches as one entry."""
        self._require()
        store = ps1_address(args.get('store'), 'store address') & ~3
        branch = ps1_address(args.get('branch'), 'jump address') & ~3
        ea = ps1_address(args.get('ea'), 'store target address')
        watched = ps1_address(args.get('address'), 'watched address')
        length = int(args.get('length') or 1)
        mode = str(args.get('mode') or 'skip')
        value = __import__('malory_values').parse_int(args.get('value') or '0') if mode == 'set' else 0
        if store != branch + 4:
            raise GbaDebugError('This store is not in a jump delay slot')
        if self._trace.get('state') in ('armed', 'stopping'):
            self._stop_trace('stopped')
        was_running = self._ensure_stopped('Apply a conditional patch')
        try:
            jword = int.from_bytes(self._gdb_read(branch, 4), 'little')
            sword = int.from_bytes(self._gdb_read(store, 4), 'little')
            target = self._unconditional(jword, branch)
            if target is None:
                raise GbaDebugError('The jump before this store is conditional or through a register')
            image = self._peek_ram() if self.peek else None

            def read_word(at):
                o = ram_offset(at)
                if o is None or o + 4 > RAM_MASK_SIZE:
                    return None
                if image is not None:
                    return int.from_bytes(image[o:o + 4], 'little')
                return int.from_bytes(self._gdb_read(at, 4), 'little')
            exclude = {(sword >> 21) & 31, (sword >> 16) & 31}
            scratch = skip.scratch_register(read_word, target, exclude)
            if scratch is None:
                raise GbaDebugError('No free register at the jump target; this store cannot be patched safely')
            try:
                words = skip.plan(sword, ea, watched, length, mode, value, target, scratch)
            except ValueError as exc:
                raise GbaDebugError(str(exc)) from exc
            stub = self._free_run(4 * len(words))
            if stub is None:
                raise GbaDebugError('No unused RAM was found for the patch')
            body = b''.join(w.to_bytes(4, 'little') for w in words)
            gid = uuid.uuid4().hex[:16]
            what = (f'skip writes to 0x{watched:08X}' if mode == 'skip'
                    else f'keep 0x{watched:08X} = {value}')
            parts = [  # order: stub first, then the hook (its delay slot still S), then the nop - each step is safe
                {'address': stub, 'original': bytes(len(body)), 'patched': body, 'order': 2},
                {'address': branch, 'original': jword.to_bytes(4, 'little'),
                 'patched': skip.j(stub).to_bytes(4, 'little'), 'order': 0},
                {'address': store, 'original': sword.to_bytes(4, 'little'), 'patched': bytes(4), 'order': 1},
            ]
            for part in sorted(parts, key=lambda p: (p['order'] != 2, p['order'])):
                self._gdb_write(part['address'], part['patched'])
                if self._gdb_read(part['address'], len(part['patched'])) != part['patched']:
                    raise GbaDebugError('A patch write did not verify')
                self._patches[part['address']] = {'original': part['original'], 'patched': part['patched'],
                                                  'thumb': False, 'region': 'ram', 'keep': True, 'reapplied': 0,
                                                  'group': gid}
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        self._start_keeper()
        text = f"{self._decode_one(sword.to_bytes(4, 'little'), store)}: {what} (scratch {ABI[scratch]})"
        name = ' '.join(str(args.get('name') or '').split()) or what
        entries = [{'name': name, 'address': f"0x{p['address']:08X}", 'thumb': False,
                    'original_hex': p['original'].hex(), 'patched_hex': p['patched'].hex(), 'keep': True,
                    'group': gid, 'order': p['order'], 'text': text} for p in parts]
        try:
            platform, key = self._library_where(args)
            saved = self._library().save(platform, key, args.get('game'), entries)
            view = self._library_view(saved)
        except (PatchLibraryError, GbaDebugError, OSError) as exc:
            view = {'save_error': str(exc)}
        return {**view, 'applied': True, 'group': gid, 'text': text, 'stub': f'0x{stub:08X}', 'state': self._status()}

    def _apply_group(self, gid, entries):
        """Re-apply a saved conditional patch: every part must still hold its original (or already its patch)."""
        self._require()
        parts = sorted(entries, key=lambda p: (p.get('order') != 2, p.get('order', 0)))
        was_running = self._ensure_stopped('Apply a conditional patch')
        try:
            for p in parts:
                address = int(p['address'], 16)
                original, patched = bytes.fromhex(p['original_hex']), bytes.fromhex(p['patched_hex'])
                now = self._gdb_read(address, len(patched))
                if now not in (original, patched):
                    raise GbaDebugError(f"Code at {p['address']} differs from when the patch was saved")
            for p in parts:
                address = int(p['address'], 16)
                patched = bytes.fromhex(p['patched_hex'])
                self._gdb_write(address, patched)
                self._patches[address] = {'original': bytes.fromhex(p['original_hex']), 'patched': patched,
                                          'thumb': False, 'region': 'ram', 'keep': True, 'reapplied': 0, 'group': gid}
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        self._start_keeper()

    def _restore_group(self, gid):
        """Switch a conditional patch off: the store back first, then the jump; the stub is left (harmless)."""
        self._require()
        def step(item):                                  # store slot (patched to nop) first, then the jump, stub last
            patched = item[1]['patched']
            return 0 if patched == bytes(4) else 1 if len(patched) == 4 else 2
        order = sorted(((a, p) for a, p in self._patches.items() if p.get('group') == gid), key=step)
        was_running = self._ensure_stopped('Switch a conditional patch off')
        try:
            for address, patch in order:
                if len(patch['patched']) > 4:
                    del self._patches[address]          # the stub stays: something may still be running in it
                    continue
                now = self._gdb_read(address, 4)
                if now == patch['patched']:
                    self._gdb_write(address, patch['original'])
                del self._patches[address]
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return {'restored': True, 'group': gid, **self._status()}

    def _quiet(self):
        """No watch or breakpoint is active, so DuckStation runs its recompiler and nothing waits on a stop."""
        return self._trace.get('state') not in ('armed', 'stopping') and not self._breaks

    def _reapply(self, address, patch):
        try:
            if self._reapply_direct(address, patch):
                patch['direct'] = patch.get('direct', 0) + 1
            elif self._reapply_paused(address, patch):
                patch['paused'] = patch.get('paused', 0) + 1
            else:
                return
            patch['reapplied'] = patch.get('reapplied', 0) + 1
            patch['last_reapply'] = time.strftime('%H:%M:%S')
            patch.pop('keep_error', None)
        except GbaDebugError as exc:
            patch['keep_error'] = str(exc)

    def _reapply_direct(self, address, patch):
        """Pause-free re-apply through DuckStation's memory map, used only while the recompiler is quiet.

        Guarded: the bytes are re-read right before the write and must still be the original, the write must not
        touch compiled code, and the result is read back. A game rewriting that word in the same instant could
        still win the race; the paused path avoids that at the cost of a short hitch, so it is the fallback."""
        translated = getattr(self.peek, 'translated', None)
        poke = getattr(self.peek, 'poke', None)
        if translated is None or poke is None or not self._quiet():
            return False
        size = len(patch['patched'])
        try:
            if translated(address) is not False:
                return False
            if self.peek(address, size) != patch['original']:
                return False
            if not poke(address, patch['patched']):
                return False
            if translated(address) is not False:
                return False
            return self.peek(address, size) == patch['patched']
        except Exception:
            return False

    def _reapply_paused(self, address, patch):
        """Short GDB write: interrupt, write, resume. No register read; the result is checked by a direct read."""
        quick = self._quiet()
        was_running = False
        self._skip_stop_registers = quick
        try:
            was_running = self._ensure_stopped('Re-apply a patch')
        finally:
            self._skip_stop_registers = False
        try:
            if not self._keep_owner_current():
                return False
            current = self._gdb_read(address, len(patch['patched']))
            if current not in (patch['original'], patch['patched']):
                return False        # the game wrote something else meanwhile: leave it alone
            # (already patched = a direct write just landed; the GDB write below makes DuckStation drop old code)
            self._gdb_write(address, patch['patched'])
            if self._gdb_read(address, len(patch['patched'])) != patch['patched']:
                raise GbaDebugError('Re-applied code did not verify')
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return True

    def _read_registers(self):
        if getattr(self, '_skip_stop_registers', False):
            return None
        self._regs = parse_mips_registers(self._send('g'))
        return self._regs

    def _do_patch_check(self, args):
        """Is an applied patch still in memory, and (optionally) does the CPU run it as patched?

        memory: in_place | original | changed  - 'original'/'changed' means the game rewrote that code
        (an overlay reload, for example) after Malory patched it.
        With wait > 0 the game is resumed with a temporary breakpoint on the patched address; if it is reached
        the instruction is stepped once. For a NOP patch, `ran_as_patched` is True only when no register except
        pc changed - a stale cached copy of the old instruction would change one.
        """
        self._require()
        address = ps1_address(args.get('address'), 'patched instruction address') & ~3
        patch = self._patches.get(address)
        if not patch:
            raise GbaDebugError('No applied patch at this address')
        wait = min(max(float(args.get('wait') or 0), 0.0), 60.0)
        was_running = self._ensure_stopped('Check a patch')
        out = {'kept': bool(patch.get('keep')), 'reapplied': patch.get('reapplied', 0),
               'address': f'0x{address:08X}', 'patched_hex': patch['patched'].hex().upper(),
               'original_hex': patch['original'].hex().upper()}
        try:
            now = self._gdb_read(address, len(patch['patched']))
            out['now_hex'] = now.hex().upper()
            out['memory'] = ('in_place' if now == patch['patched'] else
                             'original' if now == patch['original'] else 'changed')
            out['reached'] = None
            out['ran_as_patched'] = None
            if wait and out['memory'] == 'in_place':
                out.update(self._run_to_patch(address, patch, wait))
        finally:
            if was_running and self._state == 'stopped':
                self._continue()
        return {**out, **self._status()}

    def _run_to_patch(self, address, patch, wait):
        added = address not in self._breaks
        if added and self._send(f'Z0,{address:x},4') != 'OK':
            raise GbaDebugError('DuckStation refused the temporary breakpoint')
        result = {'reached': False, 'ran_as_patched': None, 'stopped_at': None}
        try:
            self._continue()
            try:
                self._wait_stop(wait)
            except (socket.timeout, TimeoutError):
                self._pause()
            pc = self._regs['pc'] if self._regs else None
            result['stopped_at'] = None if pc is None else f'0x{pc:08X}'
            if pc != address:
                return result
            result['reached'] = True
            result['now_hex'] = self._gdb_read(address, len(patch['patched'])).hex().upper()
            before = dict(self._regs)
            self._do_step({})
            after = self._regs or {}
            changed = sorted(k for k in before if k != 'pc' and k in after and before[k] != after[k])
            result['changed_registers'] = changed
            result['next_pc'] = None if 'pc' not in after else f"0x{after['pc']:08X}"
            if patch['patched'] == NOP:
                result['ran_as_patched'] = not changed and after.get('pc') == address + 4
        finally:
            if added and self._socket is not None:
                if self._state != 'stopped':
                    try:
                        self._pause()
                    except (GbaDebugError, OSError):
                        pass
                if self._state == 'stopped':
                    self._send(f'z0,{address:x},4')
        return result

    def _do_patch_cheat(self, args):
        """GameShark 16-bit write codes for applied patches (pasted into DuckStation's cheat editor)."""
        wanted = args.get('address')
        if wanted:
            address = int(wanted, 16) if isinstance(wanted, str) else int(wanted)
            if address not in self._patches:
                raise GbaDebugError('Apply the patch first, then save it')
            chosen = [address]
        else:
            chosen = sorted(self._patches)
        if not chosen:
            raise GbaDebugError('No applied patches to save')
        codes, notes = [], []
        for address in chosen:
            item = self._patches[address]
            codes += gameshark_codes(address, item['patched'])
            notes.append(f"0x{address:08X}: {self._decode_one(item['original'], address)} -> "
                         f"{self._decode_one(item['patched'], address)}")
        name = f'Patch 0x{chosen[0]:08X}' if len(chosen) == 1 else f'{len(chosen)} code patches'
        return {'code': '\n'.join(codes), 'name': name, 'notes': '\n'.join(notes),
                'addresses': [f'0x{a:08X}' for a in chosen], 'ram_patches': [],
                'warnings': ['GameShark codes rewrite the instruction every frame. Whether DuckStation flushes its '
                             'recompiler cache for cheat writes is not verified; test with the patch applied before '
                             'the code first runs.']}

    def _do_patch_export(self, args):
        """Save the codes as a text file for copy/paste. Never overwrites, never claims DuckStation loaded it."""
        import os
        if not self.patch_dir:
            raise GbaDebugError('Export is unavailable outside the installed plugin')
        contents = self._do_patch_cheat(args)
        code = re.sub(r'[^A-Z0-9_-]', '', str(args.get('game_code') or 'PS1').upper())[:16] or 'PS1'
        folder = os.path.join(self.patch_dir, self.emulator)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        filename = f'{code}-{time.time_ns()}.txt'
        path = os.path.join(folder, filename)
        with open(path, 'x', encoding='ascii') as target:
            target.write(f"# {contents['name']}\n# {contents['notes'].replace(chr(10), chr(10) + '# ')}\n{contents['code']}\n")
        return {'path': path, 'size': os.path.getsize(path), 'name': filename,
                'hint': 'Open DuckStation > Settings/Tools > Cheats, add a GameShark cheat and paste the codes.'}
