"""RetroArch Debug (0.9.5-alpha.42): watchpoints with the verified writer, code view, live edits and patches.

One core per system (the most used, stable one). Each core has a profile that knows where that core build keeps the
guest CPU registers and how it maps guest addresses to its memory. Profiles are keyed by the core file's SHA-256:
a different build is refused with a clear message (Find, Freeze, Library and Inspect keep working), never guessed.

Watch: a RegLatch hardware watchpoint on the host byte that holds the guest RAM byte; at the hit RegLatch captures
the value and the core's register struct while the emulation thread is stopped. The writer is the instruction just
before the captured PC, accepted only when its decoded effective address covers the watched address.
Edits: live (verified readback), saved per game as patches (original bytes checked before applying).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import random
import secrets
import time
from pathlib import Path

import malory_retroarch as ra
import malory_retro_isa as isa

WATCH_SECONDS = 60
MAX_HITS = 16
CODE_BYTES = 64


class DebugError(ValueError):
    pass


def _arm_family(cpu):
    """'v4t' for the GBA's ARM/Thumb, 'v5te' for the DS ARM9's, None otherwise."""
    return {'arm': 'v4t', 'thumb': 'v4t', 'arm9': 'v5te', 'thumb9': 'v5te'}.get(cpu)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------------------------------------------------------
# core profiles

class Profile:
    core = ''
    system = ''
    cpu = ''
    builds: dict = {}

    def __init__(self, binding, memory, build):
        self.binding, self.build = binding, build

    # guest code access ------------------------------------------------------------------------------------------
    def host_of(self, memory, address):
        raise NotImplementedError

    def read_code(self, memory, address, length):
        out = bytearray()
        for i in range(length):
            host = self.host_of(memory, address + i)
            if host is None:
                break
            out += memory.read(host, 1)
        return bytes(out)

    def fmt(self, address):
        return f'0x{address:X}'

    def parse(self, text):
        return int(str(text), 16)

    # registers --------------------------------------------------------------------------------------------------
    def captures(self):
        """[(host, length)] read by RegLatch at a watchpoint hit (after the watched value itself)."""
        raise NotImplementedError

    def registers(self, raw):
        """(registers dict, pc after the access, decode flags) from the captured bytes."""
        raise NotImplementedError

    def live_registers(self, memory):
        return self.registers([memory.read(h, n) for h, n in self.captures()])

    def unlock_calls(self, memory, address, size):
        """[(host function, [args])] RegLatch calls inside the core (paused) before code in [address, +size) is
        written, so a recompiler drops what it compiled from there. Most cores need none."""
        return []

    jit = False                      # True: the core recompiles; register captures are not the guest's
    no_edits = False                 # True: registers are live, but the core runs a cached copy of the code

    def code_written(self, memory, address, size):
        """Called (paused) after code in [address, +size) changed: drop what the core cached from it."""

    def watch_options(self):
        """Extra RegLatch watch_set arguments for this core."""
        return {}

    def event_writer(self, memory, event, watched, width):
        """Writer from the whole RegLatch event (recompiler cores), or NotImplemented to use the captures."""
        return NotImplemented

    def fetch_address(self, pc, flags):
        """The next byte the CPU will fetch, from the PC field (most cores keep exactly that)."""
        return pc

    candidates: list = []

    def writer(self, memory, regs, pc, flags, watched, width):
        """(start, size, text, True) of the one instruction that wrote `watched`, else None (see decide)."""
        raise NotImplementedError


def _hex_bytes(text, what):
    """Hex bytes typed by the user ('EA 00', 'ea00', '0xEA 0x00')."""
    raw = re.sub(r'0x', '', str(text or ''), flags=re.I)
    raw = re.sub(r'[\s,]', '', raw)
    if not raw:
        raise DebugError(f'Enter {what} as hex bytes, for example EA 00')
    if re.search(r'[^0-9a-fA-F]', raw):
        bad = re.search(r'[^0-9a-fA-F]', raw).group()
        raise DebugError(f'"{bad}" is not a hex digit; enter {what} as hex bytes (0-9, A-F), for example EA 00')
    if len(raw) % 2:
        raise DebugError(f'{what.capitalize()} need two hex digits per byte (got {len(raw)} digits)')
    return bytes.fromhex(raw)


def watch_pieces(host, length):
    """Split [host, host+length) into naturally aligned 1/2/4/8-byte hardware windows (alpha.55). An odd
    address no longer has to be watched one byte at a time: 4 bytes at 0x…53 become 0x…53/1, 0x…54/2,
    0x…56/1, each an exact slot, so no neighbouring byte can trigger a hit."""
    pieces, at, end = [], host, host + length
    while at < end:
        size = 8
        while size > 1 and (at % size or at + size > end):
            size //= 2
        pieces.append((at, size))
        at += size
    return pieces


def decide(profile, matches):
    """One match (one start address) is the verified writer. Several mean variable-length code read backwards
    decoded from inside an operand, or two stores fit: nothing is claimed, and the candidates are kept on the
    profile for the hit view (alpha.45, QA finding 1). None fit: None."""
    starts = {}
    for m in matches:
        starts.setdefault(m[0], m)
    profile.candidates = list(starts.values()) if len(starts) > 1 else []
    return next(iter(starts.values())) if len(starts) == 1 else None


class Snes9x(Profile):
    core, system, cpu = 'snes9x', 'SNES', '65816'
    # SRegisters (DB, P, A, D, S, X, Y, PC.W, PB) — offset of the global from the core's load base, per build.
    builds = {'9b2b6ea9d88f96c156590443ddd05ee56aaf4e495329a889c979921942717a31': {'registers': 0x62D750}}

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.regs_host = binding.core.start + build['registers']
        self.map_base = self._find_map(memory)

    def _find_map(self, memory):
        """CMemory::Map[0x1000]: one pointer per 4 KiB page; banks $7E/$7F point at WRAM (the libretro block)."""
        wram = self.binding.layout.regions[0].host
        spans = ra._core_rw_spans(ra._maps(self.binding.pid), self.binding.core)
        for at in ra._find_qwords(memory, spans, wram):
            base = at - 0x7E0 * 8
            if all(memory.u64(at + 8 * k) == wram for k in range(16)) and \
                    all(memory.u64(base + (0x7F0 + k) * 8) == wram + 0x10000 for k in range(16)):
                return base
        raise DebugError('Cannot find Snes9x\'s memory map')

    def host_of(self, memory, address):
        address &= 0xFFFFFF
        page = memory.u64(self.map_base + (address >> 12) * 8)
        if page < 0x10000:                                   # MAP_PPU, MAP_CPU, MAP_NONE, ...: not memory
            return None
        host = page + (address & 0xFFFF)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFF:06X}'

    def captures(self):
        return [(self.regs_host, 20)]

    def registers(self, raw):
        r = raw[0]
        u16 = lambda at: int.from_bytes(r[at:at + 2], 'little')
        regs = {'A': u16(4), 'X': u16(10), 'Y': u16(12), 'S': u16(8), 'D': u16(6), 'DB': r[0], 'P': r[2],
                'PB': r[18], 'PC': u16(16)}
        emulation = bool(r[3] & 0x01)
        flags = {'m16': not emulation and not regs['P'] & 0x20, 'x16': not emulation and not regs['P'] & 0x10}
        return regs, (regs['PB'] << 16) | regs['PC'], flags

    # 65816 effective addresses of the writing modes, from the captured registers
    def _ea(self, memory, mode, operand, regs, flags):
        x = regs['X'] if flags['x16'] else regs['X'] & 0xFF
        y = regs['Y'] if flags['x16'] else regs['Y'] & 0xFF
        db, d = regs['DB'] << 16, regs['D']
        read16 = lambda a: int.from_bytes(self.read_code(memory, a & 0xFFFFFF, 2), 'little')
        read24 = lambda a: int.from_bytes(self.read_code(memory, a & 0xFFFFFF, 3), 'little')
        return {
            'a': lambda: db + operand, 'aX': lambda: db + operand + x, 'aY': lambda: db + operand + y,
            'd': lambda: (d + operand) & 0xFFFF, 'dX': lambda: (d + operand + x) & 0xFFFF,
            'dY': lambda: (d + operand + y) & 0xFFFF, 'al': lambda: operand, 'alX': lambda: operand + x,
            '(d)': lambda: db + read16(d + operand), 'dy': lambda: db + read16(d + operand) + y,
            'dx': lambda: db + read16((d + operand + x) & 0xFFFF), '[d]': lambda: read24(d + operand),
            '[d]y': lambda: read24(d + operand) + y, 'ds': lambda: (regs['S'] + operand) & 0xFFFF,
            'dsy': lambda: db + read16((regs['S'] + operand) & 0xFFFF) + y,
        }.get(mode, lambda: None)()

    WRITES_A = {'STA', 'STZ', 'INC', 'DEC', 'ASL', 'LSR', 'ROL', 'ROR', 'TSB', 'TRB'}
    WRITES_X = {'STX', 'STY'}

    def writer(self, memory, regs, pc, flags, watched, width):
        matches = []
        for size in (2, 3, 4):
            start = (pc & 0xFF0000) | ((pc - size) & 0xFFFF)
            code = self.read_code(memory, start, size)
            if len(code) != size:
                continue
            got = isa.decode('65816', code + bytes(4), start, flags)
            if not got or got[0] != size:
                continue
            name, mode = isa._816_NAMES[code[0]], isa._816_MODES[code[0]]
            if name not in self.WRITES_A | self.WRITES_X:
                continue
            ea = self._ea(memory, mode, int.from_bytes(code[1:size], 'little'), regs, flags)
            if ea is None:
                continue
            wide = flags['x16'] if name in self.WRITES_X else flags['m16']
            span = 2 if wide else 1
            if ea <= self._canonical(watched) < ea + span or ea <= watched < ea + span:
                matches.append((start, size, got[1], True))
        return decide(self, matches)

    @staticmethod
    def _canonical(address):
        """$7E:0000-1FFF and $00-$3F:0000-1FFF are the same WRAM bytes (the low-RAM mirror)."""
        return address & 0x1FFF if (address >> 16) == 0x7E and address & 0xFFFF < 0x2000 else address


class GenesisPlusGx(Profile):
    """Genesis Plus GX, Mega Drive mode: Musashi 68000 (dar[16], pc) and m68k.memory_map[256] (64 KiB banks,
    {base, read8, read16, write8, write16}; byte a of a bank is at base[(a & 0xFFFF) ^ 1] on little-endian hosts)."""
    core, system, cpu = 'genesis_plus_gx', 'MD', '68000'
    builds = {'ca43fe7e4252d21d0cc230fe1f3a1b82d54781f5d72d194ff66e257db6943044': {'registers': 0x312FFB8}}
    STRIDE = 40

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.regs_host = binding.core.start + build['registers']
        self.map_base = self._find_map(memory)

    def _find_map(self, memory):
        ram = self.binding.layout.regions[0].host
        hits = list(ra._find_qwords(memory, ra._core_rw_spans(ra._maps(self.binding.pid), self.binding.core), ram))
        for i in range(len(hits) - 31):
            last = hits[i + 31]
            if all(hits[i + k + 1] - hits[i + k] == self.STRIDE for k in range(31)) and \
                    (i + 32 == len(hits) or hits[i + 32] - last != self.STRIDE):
                return last - 0xFF * self.STRIDE                     # the run of RAM banks ends at bank $FF
        raise DebugError('Cannot find Genesis Plus GX\'s 68000 memory map')

    def host_of(self, memory, address):
        address &= 0xFFFFFF
        base = memory.u64(self.map_base + (address >> 16) * self.STRIDE)
        if base < 0x10000:
            return None
        host = base + ((address & 0xFFFF) ^ 1)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFF:06X}'

    def captures(self):
        return [(self.regs_host, 0x44)]

    def registers(self, raw):
        r = raw[0]
        values = [int.from_bytes(r[4 * i:4 * i + 4], 'little') for i in range(17)]
        regs = {**{f'D{i}': values[i] for i in range(8)}, **{f'A{i}': values[8 + i] for i in range(8)},
                'PC': values[16] & 0xFFFFFF}
        return regs, values[16] & 0xFFFFFF, {}

    _EA = re.compile(r'^(?:(-?\$[0-9a-f]+)\.([wl])|\((a[0-7])\)(\+)?|-\((a[0-7])\)|(-?\$[0-9a-f]+)?\((a[0-7]),?\s*([ad][0-7])?\.?([wl])?\))$', re.I)

    def _targets(self, operand, regs, size):
        """Candidate effective addresses of a destination operand (the captured A registers may already be
        post-incremented / pre-decremented)."""
        m = self._EA.match(operand.strip())
        if not m:
            return []
        number = lambda t: (-1 if t.startswith('-') else 1) * int(t.lstrip('-')[1:], 16)
        absolute, abs_size, ind, post, pre, disp, base, index, index_size = m.groups()
        if absolute:
            return [number(absolute)]
        if ind:
            a = regs[ind.upper()]
            return [a, a - size] if post else [a]
        if pre:
            return [regs[pre.upper()], regs[pre.upper()] + size]
        a = regs[base.upper()] + (number(disp) if disp else 0)
        if index:
            x = regs[index.upper()]
            if (index_size or 'w').lower() == 'w':
                x = (x & 0xFFFF) - (0x10000 if x & 0x8000 else 0)
            a += x
        return [a]

    NO_WRITE = ('tst', 'cmp', 'btst', 'chk', 'lea', 'pea', 'jmp', 'jsr', 'bra', 'bsr', 'b', 'db', 'movem.l (', 'movem.w (')

    def writer(self, memory, regs, pc, flags, watched, width):
        matches = []
        for size in range(2, 12, 2):
            start = (pc - size) & 0xFFFFFF
            code = self.read_code(memory, start, size)
            if len(code) != size:
                continue
            got = isa.decode('68000', code + bytes(8), start)
            if not got or got[0] != size:
                continue
            text = got[1]
            mnemonic, _, operands = text.partition(' ')
            if mnemonic.startswith(('tst', 'cmp', 'btst', 'chk', 'lea', 'pea', 'jmp', 'jsr', 'bra', 'bsr', 'db', 'b')) \
                    and not mnemonic.startswith(('bset', 'bclr', 'bchg')):
                continue
            dest = re.split(r',\s*(?![^()]*\))', operands)[-1]
            bytes_ = {'b': 1, 'w': 2, 'l': 4}.get(mnemonic.rpartition('.')[2], 2)
            for ea in self._targets(dest, regs, bytes_):
                ea &= 0xFFFFFF
                if ea <= watched < ea + bytes_ or ea <= watched + width - 1 < ea + bytes_:
                    matches.append((start, size, text, True))
        return decide(self, matches)


class GenesisPlusGxSms(Profile):
    """Genesis Plus GX, Master System / Game Gear mode: Z80 (Z80_Regs: pc, sp, af, bc, de, hl, ix, iy as 32-bit
    PAIRs) and z80_readmap[64] (1 KiB pages; RAM $C000-$DFFF is pages 48-55)."""
    core, system, cpu = 'genesis_plus_gx', 'SMS', 'z80'
    builds = {GenesisPlusGx.builds and next(iter(GenesisPlusGx.builds)): {'registers': 0x312D2E0}}

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.regs_host = binding.core.start + build['registers']
        ram = binding.layout.regions[0].host
        spans = ra._core_rw_spans(ra._maps(binding.pid), binding.core)
        # z80_readmap and z80_writemap both list the RAM pages; only the read map has a distinct page for each
        # 1 KiB of ROM (the write map points every ROM page at one dummy buffer)
        self.map_base = next((at - 48 * 8 for at in ra._find_qwords(memory, spans, ram)
                              if all(memory.u64(at + 8 * k) == ram + 0x400 * k for k in range(8)) and
                              len({memory.u64(at - 48 * 8 + 8 * k) for k in range(16)}) == 16), None)
        if self.map_base is None:
            raise DebugError('Cannot find Genesis Plus GX\'s Z80 memory map')

    def host_of(self, memory, address):
        address &= 0xFFFF
        page = memory.u64(self.map_base + (address >> 10) * 8)
        if page < 0x10000:
            return None
        host = page + (address & 0x3FF)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFF:04X}'

    def captures(self):
        return [(self.regs_host, 32)]

    def registers(self, raw):
        r = raw[0]
        names = ('PC', 'SP', 'AF', 'BC', 'DE', 'HL', 'IX', 'IY')
        regs = {n: int.from_bytes(r[4 * i:4 * i + 2], 'little') for i, n in enumerate(names)}
        return regs, regs['PC'], {}

    def writer(self, memory, regs, pc, flags, watched, width):
        matches = []
        for size in range(1, 5):
            start = (pc - size) & 0xFFFF
            code = self.read_code(memory, start, size)
            if len(code) != size:
                continue
            got = isa.decode('z80', code + bytes(4), start)
            if not got or got[0] != size:
                continue
            text = got[1]
            for ea, n in z80_writes(text, regs):
                if ea <= watched < ea + n:
                    matches.append((start, size, text, True))
        return decide(self, matches)


def z80_writes(text, regs):
    """(address, bytes) that a Z80 / SM83 instruction writes, from its text and the registers at the access."""
    mnemonic, _, operands = text.partition(' ')
    parts = operands.split(',') if operands else []
    out = []
    if mnemonic in ('PUSH', 'CALL', 'RST') or (mnemonic == 'CALL'):
        out.append(((regs.get('SP', 0)) & 0xFFFF, 2))       # SP already decremented
    if not parts:
        return out
    dest = parts[0]
    if mnemonic in ('LD', 'LDH') and len(parts) == 2:
        width = 2 if parts[1] in ('HL', 'SP', 'BC', 'DE', 'IX', 'IY') and dest.startswith('(') and \
            dest not in ('(HL)', '(BC)', '(DE)', '(HL+)', '(HL-)') else 1
    elif mnemonic in ('INC', 'DEC', 'RLC', 'RRC', 'RL', 'RR', 'SLA', 'SRA', 'SLL', 'SRL', 'SWAP', 'RES', 'SET'):
        dest = parts[-1]
        width = 1
    elif mnemonic in ('LDI', 'LDD', 'LDIR', 'LDDR'):
        return [(regs.get('DE', 0) & 0xFFFF, 1), ((regs.get('DE', 0) - 1) & 0xFFFF, 1), ((regs.get('DE', 0) + 1) & 0xFFFF, 1)]
    elif mnemonic == 'EX' and dest == '(SP)':
        return [(regs.get('SP', 0) & 0xFFFF, 2)]
    else:
        return out
    m = re.fullmatch(r'\((HL|BC|DE|HL\+|HL-|IX|IY)(?:([+-])\$([0-9A-F]+))?\)', dest)
    if m:
        reg, sign, disp = m.groups()
        base = regs.get(reg.rstrip('+-'), 0)
        if reg in ('HL+', 'HL-'):
            out += [(base & 0xFFFF, 1), ((base - 1) & 0xFFFF, 1), ((base + 1) & 0xFFFF, 1)]
            return out
        value = int(disp, 16) if disp else 0
        out.append(((base + (-value if sign == '-' else value)) & 0xFFFF, width))
        return out
    m = re.fullmatch(r'\(\$([0-9A-F]+)\)', dest)
    if m:
        out.append((int(m.group(1), 16), width))
    return out



class Mgba(Profile):
    """mGBA, GBA mode: struct ARMCore (gprs[16], cpsr, spsr) reached through libretro.c's static `core`
    (mCore.cpu is its first field), and struct GBAMemory {bios, wram, iwram, rom, ...} found by the
    EWRAM / IWRAM pair Find already uses. During an instruction PC reads 8 (ARM) / 4 (Thumb) ahead."""
    core, system, cpu = 'mgba', 'GBA', 'arm'
    builds = {'c840f305825d07c9bec7a6ec18841073c4b539fd234f73623474f97c507f1cdc': {'core_pointer': 0x52A2D0}}
    REG_NAMES = [f'r{i}' for i in range(13)] + ['sp', 'lr', 'pc']
    ALIASES = {'sb': 'r9', 'sl': 'r10', 'fp': 'r11', 'ip': 'r12', 'r13': 'sp', 'r14': 'lr', 'r15': 'pc'}

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.gprs = memory.u64(memory.u64(binding.core.start + build['core_pointer']))
        wram, iwram = binding.layout.regions[0].host, binding.layout.regions[1].host
        self.bios = self.rom = None
        pair = wram.to_bytes(8, 'little') + iwram.to_bytes(8, 'little')
        for m in memory.rows:
            if not m.mode.startswith('rw') or m.end - m.start > 512 << 20 or m.path.startswith(('/usr', '/lib')):
                continue
            try:
                data = os.pread(memory.fd, m.end - m.start, m.start)
            except OSError:
                continue
            at = data.find(pair)
            if at >= 8 and at % 8 == 0:
                self.bios = int.from_bytes(data[at - 8:at], 'little')
                self.rom = int.from_bytes(data[at + 16:at + 24], 'little')
                break
        if not self.rom:
            raise DebugError('Cannot find mGBA\'s memory regions')
        self.rom_size = self._rom_size(binding) or 0x2000000
        self.regions = {0x00: (self.bios, 0x4000), 0x02: (wram, 0x40000), 0x03: (iwram, 0x8000)}

    @staticmethod
    def _rom_size(binding):
        path = ra.content_path(binding.pid)
        if not path:
            return None
        outside = Path(f'/proc/{binding.pid}/root') / str(path).lstrip('/')
        try:
            if path.suffix.lower() == '.zip':
                import zipfile
                with zipfile.ZipFile(outside) as z:
                    return max(i.file_size for i in z.infolist())
            return outside.stat().st_size
        except (OSError, ValueError):
            return None

    def host_of(self, memory, address):
        address &= 0xFFFFFFFF
        top = address >> 24
        if 0x08 <= top <= 0x0D:
            offset = address & 0x1FFFFFF
            host = self.rom + offset if offset < self.rom_size else None
        elif top in self.regions:
            base, size = self.regions[top]
            host = base + (address & (size - 1)) if top else (base + address if address < size else None)
        else:
            host = None
        return host if host is not None and memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFFFF:08X}'

    def captures(self):
        return [(self.gprs, 72)]

    def registers(self, raw):
        words = [int.from_bytes(raw[0][4 * i:4 * i + 4], 'little') for i in range(18)]
        regs = {name: words[i] for i, name in enumerate(self.REG_NAMES)}
        regs['cpsr'], regs['PC'] = words[16], words[15]
        thumb = bool(words[16] & 0x20)
        return regs, words[15], {'cpu': 'thumb' if thumb else 'arm'}

    def fetch_address(self, pc, flags):
        return pc - (4 if flags.get('cpu') in ('arm', 'arm9') else 2)      # PC reads two instructions ahead

    def _reg(self, regs, name):
        name = self.ALIASES.get(name.lower(), name.lower())
        return regs.get(name)

    _MEM = re.compile(r'\[(\w+)(?:,\s*(#-?0x[0-9a-f]+|#-?\d+|-?\w+)(?:,\s*lsl\s*#(\d+))?)?\](!?)(?:,\s*(#-?0x[0-9a-f]+|#-?\d+|-?\w+))?$', re.I)

    def _value(self, regs, token):
        token = token.strip()
        negative = token.startswith(('-', '#-'))
        token = token.lstrip('#').lstrip('-')
        value = int(token, 0) if token[:1].isdigit() else self._reg(regs, token)
        return None if value is None else (-value if negative else value)

    def writer(self, memory, regs, pc, flags, watched, width):
        cpu = flags.get('cpu', 'arm')
        arm = cpu in ('arm', 'arm9')
        step = 4 if arm else 2
        matches = []
        for back in ((8, 4, 12) if arm else (4, 2, 6)):
            start = (pc - back) & 0xFFFFFFFF
            code = self.read_code(memory, start, step * 2)
            got = isa.decode(cpu, code, start)
            if not got:
                continue
            text = got[1]
            mnemonic, _, operands = text.partition(' ')
            name = mnemonic.lower()
            if name.startswith(('str', 'stm', 'push')):
                if name.startswith('str'):
                    size = 1 if name.startswith('strb') else 2 if name.startswith('strh') else 4
                    mem = self._MEM.search(operands)
                    if not mem:
                        continue
                    base = self._reg(regs, mem.group(1))
                    if base is None:
                        continue
                    pre = self._value(regs, mem.group(2)) if mem.group(2) else 0
                    if pre is not None and mem.group(3):
                        pre <<= int(mem.group(3))
                    post = self._value(regs, mem.group(5)) if mem.group(5) else 0
                    eas = {base + (pre or 0), base, base - (pre or 0), base - (post or 0)}
                else:
                    count = operands.count(',') + 1 if '{' in operands else 1
                    base = regs.get('sp') if name.startswith('push') else self._reg(regs, operands.split(',')[0].rstrip('!'))
                    if base is None:
                        continue
                    size = 4
                    eas = set(range(base - 4 * count, base + 4 * count, 4))
                if any(ea & 0xFFFFFFFF <= watched < (ea & 0xFFFFFFFF) + size for ea in eas):
                    matches.append((start, got[0], text, True))
        return decide(self, matches)


class SameBoy(Profile):
    """SameBoy (Game Boy / Color). Debug uses SameBoy rather than Gambatte: Gambatte keeps the live registers in
    locals while it runs, so its struct is stale at a watchpoint. GB_gameboy_t is a static global: registers[]
    {AF, BC, DE, HL, SP, PC}, mbc_rom_bank / mbc_rom0_bank, hram[], and the rom / ram pointers."""
    core, system, cpu = 'sameboy', 'GB', 'sm83'
    builds = {'5f3cbc610d1de2c04d41319b6678bece8c5bc78b1067436e1f6d9d440b89b56e': {'registers': 0x2D37C8, 'rom_bank': 0x2D3878, 'hram': 0x2D38D8, 'rom': 0x2DBC18,
                       'ram': 0x2DBC40}}

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        at = lambda key: binding.core.start + build[key]
        self.regs_host, self.bank_host, self.hram = at('registers'), at('rom_bank'), at('hram')
        self.rom, self.ram = memory.u64(at('rom')), memory.u64(at('ram'))
        if self.ram != binding.layout.regions[0].host:
            raise DebugError("SameBoy's memory layout does not match this build")

    def host_of(self, memory, address):
        address &= 0xFFFF
        if address < 0x8000:
            bank0, bank = memory.u32(self.bank_host) >> 16 & 0xFFFF, memory.u32(self.bank_host) & 0xFFFF
            host = self.rom + (bank0 * 0x4000 + address if address < 0x4000 else bank * 0x4000 + address - 0x4000)
        elif 0xC000 <= address < 0xFE00:
            inner = (address - 0xC000) & 0x1FFF                  # E000-FDFF echoes C000-DDFF; D000 = bank 1
            host = self.ram + inner
        elif 0xFF80 <= address < 0xFFFF:
            host = self.hram + address - 0xFF80
        else:
            return None
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFF:04X}'

    def captures(self):
        return [(self.regs_host, 12)]

    def registers(self, raw):
        af, bc, de, hl, sp, pc = (int.from_bytes(raw[0][2 * i:2 * i + 2], 'little') for i in range(6))
        return {'AF': af, 'BC': bc, 'DE': de, 'HL': hl, 'SP': sp, 'PC': pc}, pc, {}

    def writer(self, memory, regs, pc, flags, watched, width):
        canon = lambda a: a - 0x2000 if 0xE000 <= a < 0xFE00 else a
        matches = []
        for size in (1, 2, 3):
            start = (pc - size) & 0xFFFF
            code = self.read_code(memory, start, size)
            if len(code) != size:
                continue
            got = isa.decode('sm83', code + bytes(4), start)
            if not got or got[0] != size:
                continue
            extra = [((0xFF00 + (regs['BC'] & 0xFF)), 1)] if got[1] == 'LD ($FF00+C),A' else []
            for ea, n in z80_writes(got[1], regs) + extra:
                if canon(ea) <= canon(watched) < canon(ea) + n:
                    matches.append((start, size, got[1], True))
        return decide(self, matches)


class Mesen(Profile):
    """Mesen (NES). The CPU object is found by its vtable (one heap scan when Debug starts); CPUState {PC, SP, A,
    X, Y, PS} sits at a fixed offset inside it. Cartridge space is BaseMapper::_prgPages[0x100] (one pointer per
    256-byte page), reached CPU -> MemoryManager -> mapper; it is a BaseMapper member, so every mapper has it at the
    same offset. Edits there are what the CPU fetches."""
    core, system, cpu = 'mesen', 'NES', '6502'
    builds = {'552f8ab6ac1fd08bd555f589eb999be73a469c79ccfa929f884adb2cf3366b43': {'cpu_vtable': 0x51B6D0, 'state': 0x1460, 'memory_manager': 0x1490, 'mapper': 0x48,
                       'prg_pages': 0x20460}}
    WRITES = {'STA', 'STX', 'STY', 'INC', 'DEC', 'ASL', 'LSR', 'ROL', 'ROR'}

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        vtable = (binding.core.start + build['cpu_vtable']).to_bytes(8, 'little')
        objects = []
        for m in memory.rows:
            if not m.mode.startswith('rw') or m.end - m.start > 512 << 20 or m.path.startswith(('/usr', '/lib')):
                continue
            try:
                data = os.pread(memory.fd, m.end - m.start, m.start)
            except OSError:
                continue
            at = data.find(vtable)
            while at >= 0:
                if at % 8 == 0:
                    objects.append(m.start + at)
                at = data.find(vtable, at + 1)
        if len(objects) != 1:
            raise DebugError(f'Expected one Mesen CPU, found {len(objects)}')
        cpu = objects[0]
        self.state = cpu + build['state']
        self.table = memory.u64(memory.u64(cpu + build['memory_manager']) + build['mapper']) + build['prg_pages']
        self.ram = binding.layout.regions[0].host
        if any(memory.u64(self.table + 8 * page) < 0x10000 for page in (0x80, 0xC0, 0xFF)):
            raise DebugError("Mesen's cartridge map does not match this build")

    def host_of(self, memory, address):
        address &= 0xFFFF
        if address < 0x2000:
            host = self.ram + (address & 0x7FF)
        else:
            page = memory.u64(self.table + 8 * (address >> 8))
            if page < 0x10000:
                return None
            host = page + (address & 0xFF)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFF:04X}'

    def captures(self):
        return [(self.state, 7)]

    def registers(self, raw):
        r = raw[0]
        regs = {'PC': int.from_bytes(r[0:2], 'little'), 'SP': r[2], 'A': r[3], 'X': r[4], 'Y': r[5], 'PS': r[6]}
        return regs, regs['PC'], {}

    def writer(self, memory, regs, pc, flags, watched, width):
        import malory_nes_asm as nes
        zp16 = lambda a: int.from_bytes(bytes([self.read_code(memory, a & 0xFF, 1)[0],
                                               self.read_code(memory, (a + 1) & 0xFF, 1)[0]]), 'little')
        matches = []
        for size in (1, 2, 3):
            start = (pc - size) & 0xFFFF
            code = self.read_code(memory, start, size)
            if len(code) != size:
                continue
            got = isa.decode('6502', code + bytes(4), start)
            if not got or got[0] != size:
                continue
            name, mode = nes._NAMES[code[0]], nes._MODES[code[0]]
            operand = int.from_bytes(code[1:], 'little')
            if name in ('PHA', 'PHP'):
                eas = [0x100 + ((regs['SP'] + 1) & 0xFF)]
            elif name in ('JSR', 'BRK'):
                eas = [0x100 + ((regs['SP'] + k) & 0xFF) for k in (1, 2, 3)]
            elif name in self.WRITES and mode not in ('Imp', 'Acc', 'Imm', 'Rel'):
                x, y = regs['X'], regs['Y']
                eas = [{'Zero': operand, 'ZeroX': (operand + x) & 0xFF, 'ZeroY': (operand + y) & 0xFF,
                        'Abs': operand, 'AbsX': operand + x, 'AbsXW': operand + x, 'AbsY': operand + y,
                        'AbsYW': operand + y, 'IndX': zp16(operand + x), 'IndY': zp16(operand) + y,
                        'IndYW': zp16(operand) + y}.get(mode, -1)]
            else:
                continue
            canon = lambda a: a & 0x7FF if a < 0x2000 else a
            if any(canon(ea & 0xFFFF) == canon(watched) for ea in eas):
                matches.append((start, size, got[1], True))
        return decide(self, matches)


class Mupen64PlusNext(Profile):
    """Mupen64Plus-Next (N64), stock "CPU Core: Pure Interpreter" (Quick Menu > Core Options). The register file
    (r0..r31, hi, lo as int64) and the interpreter PC (next instruction) are statics. The recompiler and the cached
    interpreter do not keep them live, so Debug asks for the interpreter. RDRAM is host-order 32-bit words."""
    core, system, cpu = 'mupen64plus_next', 'N64', 'mips'
    builds = {'beb4598e0999e022fac0ff206bf9728d3210adfdaa93468bcaa8e81ad64fdc72': {'registers': 0x925C148, 'pc': 0x675B048}}
    NAMES = ('zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
             's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra')
    NEEDS_INTERPRETER = ("N64 Debug works with Mupen64Plus-Next's 'CPU Core' set to 'Dynamic Recompiler' (the "
                         "default) or 'Pure Interpreter', not 'Cached Interpreter' (RetroArch: Quick Menu > Core "
                         'Options > CPU Core), then restart the game. Find, Freeze, Library and Inspect work in every '
                         'CPU mode.')
    JIT_HINT = ("In the Dynamic Recompiler a write is named when it comes from compiled N64 code in RDRAM. Writes "
                "through I/O or uncached (0xA0…) addresses, and DMA, are not; 'Pure Interpreter' names every one.")
    JIT_EDITS = ("Live edits need Mupen64Plus-Next's 'CPU Core' set to 'Pure Interpreter' (Quick Menu > Core Options; "
                 "restart the game): the Dynamic Recompiler keeps running its compiled copy of the code, so a change "
                 "in RAM would not run. Watch and Code work in both.")

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.regs_host = binding.core.start + build['registers']
        self.pc_host = binding.core.start + build['pc']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        if self.host_of(memory, memory.u32(self.pc_host)) is None:
            # alpha.45: the Dynamic Recompiler (default) is supported through RegLatch's stock-block attribution,
            # as for standalone RMG. Its translation cache is a big anonymous rwx mapping; the cached interpreter
            # has none (and keeps no live PC), so it stays unsupported.
            if not any(m.mode.startswith('rwx') and not m.path and m.end - m.start >= 8 << 20 for m in memory.rows):
                raise DebugError(self.NEEDS_INTERPRETER)
            self.jit = True
            self.NEEDS_INTERPRETER = self.JIT_HINT

    def watch_options(self):
        return {'n64_ram': f'0x{self.ram:X}', 'n64_ram_size': self.size} if self.jit else {}

    def event_writer(self, memory, event, watched, width):
        """Recompiler hit: RegLatch names the compiled block (its N64 start and source words, checked against RDRAM)
        and the x86 store that hit. The x86 store gives the exact N64 bytes and size written; the N64 store in the
        block with that size is the writer when it is the only one, or the only one whose base register value is
        in a host register at the hit. Otherwise the fitting stores are listed, never more than the block's own.
        (Same tiers as standalone RMG, 0.9.4-alpha.47/52.)"""
        if not self.jit:
            return NotImplemented
        import struct
        import malory_n64_jit as jit
        from malory_host_watch import written_range
        from malory_mips import mem_access
        self.candidates = []
        block, host_regs = event.get('n64_block'), event.get('registers')
        if not block or not host_regs:
            return None
        regs = {str(k).lower(): v for k, v in host_regs.items()}
        try:
            writer, rip = block['writer'], int(str(event['rip']), 16)
            if int(str(writer['address']), 16) + int(writer['size']) != rip:
                return None
            span = written_range(writer, regs, rip)
            if not isinstance(span, tuple):
                return None
            at, size = span
            offset = at - self.ram
            if size not in (1, 2, 4, 8) or offset % size or not 0 <= offset <= self.size - size:
                return None
            n64 = offset ^ 3 if size == 1 else offset ^ 2 if size == 2 else offset
            lo = watched & 0x1FFFFFFF
            if not (n64 < lo + width and lo < n64 + size):
                return None
            source, start = bytes.fromhex(block['words']), int(block['start']) & 0xFFFFFFFF
            if not source or len(source) % 4:
                return None
            words = [(start + i, w) for i, (w,) in zip(range(0, len(source), 4), struct.iter_unpack('<I', source))]
        except (KeyError, ValueError, TypeError, struct.error):
            return None
        guest_pc = int(block.get('guest_pc') or 0)
        if start <= guest_pc < start + len(source):
            word = dict(words)[guest_pc]
            info = mem_access(word)
            if info and info['kind'] == 'store' and info['width'] == size:
                return guest_pc, 4, isa.decode('mips', word.to_bytes(4, 'big'), guest_pc)[1], True
        found = jit.candidates(words, start, n64, n64 + size, 'write', regs, stop_at_exit=False)
        sized = [c for c in found if (mem_access(c['word']) or {}).get('width') == size]
        matched = [c for c in sized if c['matched']]
        pick = matched if len(matched) == 1 else sized if len(sized) == 1 else []
        if pick:
            c = pick[0]
            return c['pc'], 4, c['text'], True
        self.candidates = [(c['pc'], 4, c['text'], False) for c in (matched or sized)[:8]]
        return None

    def host_of(self, memory, address):
        address &= 0xFFFFFFFF
        if not 0x80000000 <= address < 0xC0000000:
            return None
        offset = address & 0x1FFFFFFF
        if offset >= self.size:
            return None
        host = self.ram + (offset ^ 3)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFFFF:08X}'

    def captures(self):
        return [(self.regs_host, 34 * 8), (self.pc_host, 4)]

    def registers(self, raw):
        values = [int.from_bytes(raw[0][8 * i:8 * i + 8], 'little') for i in range(34)]
        regs = {name: values[i] & 0xFFFFFFFFFFFFFFFF for i, name in enumerate(self.NAMES)}
        regs['hi'], regs['lo'] = values[32], values[33]
        pc = int.from_bytes(raw[1][:4], 'little')
        regs['PC'] = pc
        return regs, pc, {}

    def writer(self, memory, regs, pc, flags, watched, width):
        import malory_mips
        by_number = {f'r{i}': regs[name] for i, name in enumerate(self.NAMES)}
        matches = []
        for back in (4, 8):                                    # the store, or a store in a branch delay slot
            start = (pc - back) & 0xFFFFFFFF
            code = self.read_code(memory, start, 4)
            if len(code) != 4:
                continue
            word = int.from_bytes(code, 'big')
            info = malory_mips.mem_access(word)
            if not info or info['kind'] != 'store':
                continue
            ea = malory_mips.effective_address(word, by_number)
            if ea is None:
                continue
            lo, n = ea & 0x1FFFFFFF, info['width']
            if info['partial']:                                # swl/swr/sdl/sdr touch part of the aligned word
                lo, n = lo & ~(n - 1), n
            target = watched & 0x1FFFFFFF
            if lo <= target < lo + n:
                matches.append((start, 4, isa.decode('mips', code, start)[1], True))
        return decide(self, matches)


class Desmume(Mgba):
    """DeSmuME (DS), stock "CPU Mode: Interpreter" (the JIT keeps only block starts). NDS_ARM9 (armcpu_t) is a
    static: {proc_ID, instruction, instruct_adr, next_instruction, R[16], CPSR}; instruct_adr is the executing
    instruction itself. Code view and edits cover main RAM (0x02000000, mirrored), where DS code runs."""
    core, system, cpu = 'desmume', 'DS', 'arm9'
    builds = {'9d6fce21af1835f5fe9f577ef8904bb491577deb21aa2f9243086b4d335084bd': {'arm9': 0x6CE020}}
    NEEDS_INTERPRETER = ("DS Debug needs DeSmuME's 'CPU Mode' set to 'Interpreter' (RetroArch: Quick Menu > Core "
                         "Options), then restart the game. Find, Freeze, Library and Inspect work in every mode.")

    def __init__(self, binding, memory, build):
        Profile.__init__(self, binding, memory, build)
        self.cpu_host = binding.core.start + build['arm9']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        head = memory.read(self.cpu_host, 16)
        if int.from_bytes(head[8:12], 'little') != int.from_bytes(head[12:16], 'little') -                 (4 if not memory.u32(self.cpu_host + 80) & 0x20 else 2):
            raise DebugError(self.NEEDS_INTERPRETER)

    def host_of(self, memory, address):
        address &= 0xFFFFFFFF
        if address >> 24 != 0x02:
            return None
        host = self.ram + (address & (self.size - 1))
        return host if memory.readable(host, 1) else None

    def captures(self):
        return [(self.cpu_host, 84)]

    def registers(self, raw):
        words = [int.from_bytes(raw[0][4 * i:4 * i + 4], 'little') for i in range(21)]
        regs = {name: words[4 + i] for i, name in enumerate(self.REG_NAMES)}
        regs['cpsr'] = words[20]
        thumb = bool(words[20] & 0x20)
        regs['PC'] = words[2]                                   # instruct_adr: the executing instruction
        return regs, words[2] + (4 if thumb else 8), {'cpu': 'thumb9' if thumb else 'arm9'}


class Ppsspp(Mupen64PlusNext):
    """PPSSPP (PSP), stock "CPU Core: Interpreter". MIPSState is a static: r[32] (u32) and, at +0x3C4, the PC of
    the executing instruction (the JIT and IR JIT keep only block starts there). User RAM is little-endian."""
    core, system, cpu = 'ppsspp', 'PSP', 'allegrex'
    builds = {'5d6f8c9684007bde0c2e019240dc31c1b198e231441839d1a06ba1c032db4321': {'registers': 0x171B180, 'pc': 0x3C4}}
    NEEDS_INTERPRETER = ("PSP Debug names the writer only with PPSSPP's 'CPU Core' set to 'Interpreter' (RetroArch: "
                         "Quick Menu > Core Options), then restart the game. Find, Freeze, Library and Inspect work "
                         "in every mode.")

    def __init__(self, binding, memory, build):
        Profile.__init__(self, binding, memory, build)
        self.regs_host = binding.core.start + build['registers']
        self.pc_host = self.regs_host + build['pc']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        if self.host_of(memory, memory.u32(self.pc_host)) is None:
            raise DebugError(self.NEEDS_INTERPRETER)

    def host_of(self, memory, address):
        offset = (address & 0x3FFFFFFF) - 0x08000000           # KSEG mirrors of user RAM
        if not 0 <= offset < self.size:
            return None
        host = self.ram + offset
        return host if memory.readable(host, 1) else None

    def captures(self):
        return [(self.regs_host, 32 * 4), (self.pc_host, 4)]

    def registers(self, raw):
        values = [int.from_bytes(raw[0][4 * i:4 * i + 4], 'little') for i in range(32)]
        regs = {name: values[i] for i, name in enumerate(self.NAMES)}
        pc = int.from_bytes(raw[1][:4], 'little')
        regs['PC'] = pc
        return regs, pc + 4, {}                                 # writer() looks one instruction back

    def writer(self, memory, regs, pc, flags, watched, width):
        import malory_mips
        by_number = {f'r{i}': regs[name] for i, name in enumerate(self.NAMES)}
        matches = []
        for back in (4, 8):
            start = (pc - back) & 0xFFFFFFFF
            code = self.read_code(memory, start, 4)
            if len(code) != 4:
                continue
            word = int.from_bytes(code, 'little')
            info = malory_mips.mem_access(word)
            if not info or info['kind'] != 'store':
                continue
            ea = malory_mips.effective_address(word, by_number)
            if ea is None:
                continue
            lo, n = ea & 0x3FFFFFFF, info['width']
            if info['partial']:
                lo &= ~(n - 1)
            if lo <= (watched & 0x3FFFFFFF) < lo + n:
                matches.append((start, 4, isa.decode('allegrex', code, start)[1], True))
        return decide(self, matches)


class Flycast(Profile):
    """Flycast (Dreamcast). Flycast always recompiles SH-4 code. Its context (r0..r15, reached through a core
    global) is live at a memory write, but the PC field holds the start of the compiled block. The writer is
    found by walking that block to its closing branch and accepting the one store whose address, computed from
    the live registers, covers the watched address. Flycast write-protects RAM pages that hold compiled code and
    relies on its own fault handler to drop the stale code, so edits there are refused (they would not run)."""
    core, system, cpu = 'flycast', 'DC', 'sh4'
    builds = {'0e85508fbc63920ea7a4c9f5ce16e779b236f115a1580e178a6d3c9bfd9512a0': {'context_pointer': 0x8D3300, 'pc': 0x88,
                                                                                'ram_write_access': 0x8C4910}}
    DELAYED = ('bra', 'braf', 'bsr', 'bsrf', 'jmp', 'jsr', 'rts', 'rte', 'bt/s', 'bf/s')   # one delay slot follows
    UNDELAYED = ('bt', 'bf')         # no delay slot: when taken, the next instruction is skipped (QA finding 5)

    def __init__(self, binding, memory, build):
        super().__init__(binding, memory, build)
        self.regs_host = memory.u64(binding.core.start + build['context_pointer'])
        self.pc_host = self.regs_host + build['pc']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        if self.host_of(memory, memory.u32(self.pc_host)) is None:
            raise DebugError("Flycast's CPU state does not match this build")

    def host_of(self, memory, address):
        address &= 0x1FFFFFFF                                    # P0-P3 views of the physical address
        if address >> 26 != 3:                                   # area 3: system RAM (mirrored)
            return None
        host = self.ram + (address & (self.size - 1))
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFFFF:08X}'

    def unlock_calls(self, memory, address, size):
        # Flycast's own write-fault path: bm_RamWriteAccess(u32 address) drops every block compiled from that 4 KiB
        # page, unprotects it and keeps it unprotected (blocks compiled from it later check their code), so the
        # edit runs and later edits on that page need no call.
        calls = []
        for page in sorted({(address + i) & ~0xFFF for i in range(size)}):
            host = self.host_of(memory, page)
            if host is not None and not memory.readable(host, 1, write=True):
                calls.append((self.binding.core.start + self.build['ram_write_access'], [page & 0xFFFFFFFF]))
        return calls

    def captures(self):
        return [(self.regs_host, 64), (self.pc_host, 4)]

    def registers(self, raw):
        regs = {f'r{i}': int.from_bytes(raw[0][4 * i:4 * i + 4], 'little') for i in range(16)}
        regs['PC'] = int.from_bytes(raw[1][:4], 'little')        # start of the compiled block
        return regs, regs['PC'], {}

    _STORE = re.compile(r'^(r\d+),(?:@(-?)(r\d+)|@\((-?\d+|0x[0-9a-f]+),(r\d+)\)|@\(r0,(r\d+)\))$', re.I)

    def _store(self, text, regs):
        mnemonic, _, ops = text.partition(' ')
        size = {'mov.b': 1, 'mov.w': 2, 'mov.l': 4}.get(mnemonic)
        m = self._STORE.match(ops.replace(' ', '')) if size else None
        if not m:
            return None
        _src, pre, rn, disp, rd, ri = m.groups()
        if rn:
            base = regs[rn.lower()]
            return [(base, size), (base - size, size)] if pre else [(base, size)]   # @-Rn: before or after
        if rd:
            return [(regs[rd.lower()] + int(disp, 0), size)]
        return [(regs[ri.lower()] + regs['r0'], size)]

    def writer(self, memory, regs, pc, flags, watched, width):
        canon = lambda a: a & 0x00FFFFFF
        found, at, after_branch = [], pc, None
        for _ in range(96):
            code = self.read_code(memory, at, 2)
            if len(code) != 2:
                break
            text = isa.decode('sh4', code, at)[1]
            for ea, n in self._store(text, regs) or ():
                if (ea & 0x1FFFFFFF) >> 26 == 3 and canon(ea) <= canon(watched) < canon(ea) + n:
                    found.append((at, text))
            if after_branch is not None:
                break                                             # the delay slot closes the block
            mnemonic = text.split(' ')[0]
            if mnemonic in self.UNDELAYED:
                break                     # the path beyond a plain bt/bf depends on T, which the capture lacks
            if mnemonic in self.DELAYED:
                after_branch = at
            at += 2
        return decide(self, [(a, 2, t, True) for a, t in found])


class Ps1Profile(Profile):
    """PS1 (alpha.56): R3000A, little-endian. Main RAM (2 MiB) is mirrored through the first 8 MiB of KUSEG/KSEG0/
    KSEG1. A writer is accepted only when the instruction is a store whose address, computed from the captured
    guest registers, covers the watched byte."""
    system, cpu = 'PS1', 'r3000'
    NAMES = Mupen64PlusNext.NAMES

    def host_of(self, memory, address):
        offset = address & 0x1FFFFFFF
        if offset >= 0x800000:
            return None
        host = self.ram + (offset & (self.size - 1))
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFFFF:08X}'

    def _gprs(self, raw):
        values = [int.from_bytes(raw[4 * i:4 * i + 4], 'little') for i in range(32)]
        return {name: values[i] for i, name in enumerate(self.NAMES)}

    def _store_at(self, memory, at, regs, watched):
        """(start, 4, text, True) when the instruction at `at` stores over the watched byte."""
        import malory_mips
        code = self.read_code(memory, at, 4)
        if len(code) != 4 or at & 3:
            return None
        word = int.from_bytes(code, 'little')
        info = malory_mips.mem_access(word)
        if not info or info['kind'] != 'store':
            return None
        ea = malory_mips.effective_address(word, {f'r{i}': regs[name] for i, name in enumerate(self.NAMES)})
        if ea is None:
            return None
        lo, n = ea & 0x1FFFFFFF, info['width']
        if info['partial']:
            lo &= ~(n - 1)
        target = watched & 0x1FFFFFFF
        if lo <= target < lo + n:
            return at & 0xFFFFFFFF, 4, isa.decode('r3000', code, at)[1], True
        return None


class SwanStation(Ps1Profile):
    """SwanStation (DuckStation's libretro core). CPU::State is a static: r[32], hi, lo, pc, npc, then the executing
    instruction word (+0xC0) and its address (+0xC4). With 'CPU Execution Mode: Interpreter' that address is the
    writer itself. The recompilers leave the registers in host registers and keep only the block start in pc, so the
    writer is the one store in that block that fits; registers are not shown and live edits are refused (the
    compiled copy keeps running)."""
    core = 'swanstation'
    # cpu_mode: g_settings.cpu_execution_mode (0 Interpreter, 1 Cached Interpreter, 2 Recompiler), lab-confirmed
    builds = {'affbd1cffc388b47a1a5e0d78ee8604ba8b0f9d72d1ce41138bd4aaa70556b55': {'state': 0x66F50C,
                                                                                'cpu_mode': 0x72E345}}
    NEEDS_INTERPRETER = ("PS1 Debug names every writer with SwanStation's 'CPU Execution Mode' set to 'Interpreter' "
                         "(RetroArch: Quick Menu > Core Options > CPU), then restart the game. Find, Freeze, Library "
                         "and Inspect work in every mode.")
    JIT_EDITS = ("Live edits need SwanStation's 'CPU Execution Mode' set to 'Interpreter' (Quick Menu > Core "
                 "Options > CPU; restart the game): the recompiler and the cached interpreter keep running their own "
                 "copy of the code. Watch and Code work in every mode.")

    def __init__(self, binding, memory, build):
        Profile.__init__(self, binding, memory, build)
        self.state = binding.core.start + build['state']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        if self.host_of(memory, memory.u32(self.state + 0x88)) is None:
            raise DebugError("SwanStation's CPU state does not match this build")
        mode = memory.read(binding.core.start + build['cpu_mode'], 1)[0]
        if mode > 3:
            raise DebugError("SwanStation's settings do not match this build")
        self.jit = mode >= 2                 # recompiler: guest registers live in host registers
        self.no_edits = mode == 1            # cached interpreter: live registers, but runs its block cache

    def captures(self):
        return [(self.state, 0xC8)]

    def code_written(self, memory, address, size):
        # The interpreter emulates the R3000's 4 KiB instruction cache (KUSEG/KSEG0 code): icache_tags[256] at
        # +0x5EC, one per 16-byte line, low 4 bits = words not yet fetched. Mark the edited lines' words invalid
        # so they are fetched from RAM again.
        if address & 0x20000000:                            # KSEG1 is uncached
            return
        for line in sorted({((address + i) >> 4) & 0xFF for i in range(size)}):
            at = self.state + 0x5EC + 4 * line
            tag = memory.u32(at)
            os.pwrite(memory.fd, (tag | 0xF).to_bytes(4, 'little'), at)

    def registers(self, raw):
        regs = self._gprs(raw[0])
        regs['hi'], regs['lo'] = (int.from_bytes(raw[0][k:k + 4], 'little') for k in (0x80, 0x84))
        cip = int.from_bytes(raw[0][0xC4:0xC8], 'little')
        block = int.from_bytes(raw[0][0x88:0x8C], 'little')
        regs['PC'] = cip
        return regs, cip + 4, {'cip': cip, 'ciw': raw[0][0xC0:0xC4].hex(), 'block': block}

    def writer(self, memory, regs, pc, flags, watched, width):
        cip = flags.get('cip', pc - 4)
        host = self.host_of(memory, cip)
        if host is not None and memory.read(host, 4).hex() == flags.get('ciw'):
            hit = self._store_at(memory, cip, regs, watched)
            if hit:
                return decide(self, [hit])
        # recompiler: walk the block from its start to the closing branch + delay slot
        found, at, closing = [], flags.get('block', pc), None
        for _ in range(256):
            code = self.read_code(memory, at, 4)
            if len(code) != 4:
                break
            hit = self._store_at(memory, at, regs, watched)
            if hit:
                found.append(hit)
            if closing is not None:
                break
            mnemonic = isa.decode('r3000', code, at)[1].split(' ')[0]
            if mnemonic in ('j', 'jal', 'jr', 'jalr') or (mnemonic.startswith('b') and mnemonic != 'break'):
                closing = at
            at += 4
        return decide(self, found)


class BeetlePsx(Ps1Profile):
    """Beetle PSX (mednafen_psx), stock interpreter (Dynarec: disabled, the default). PS_CPU's GPR[] array is a live
    member, but the interpreter keeps the PC in a local: at a watch hit it is in a host register. The writer is
    the store at a host-register value whose address (from the live GPRs) covers the watched byte, accepted when
    exactly one fits. Beetle emulates the R3000 instruction cache, so an edit also drops the cached lines it covers
    (writes the cache tags invalid), as the real CPU's cache isolation would."""
    core = 'mednafen_psx'
    builds = {'8ded780f634bc2eba18b8e43cbfc01876540c8d3b1f01b600eb624140eb39fbf': {'gpr': 0xD125E0}}
    NEEDS_INTERPRETER = ("PS1 Debug needs Beetle PSX's 'Dynamic Recompiler' set to 'Disabled' (the default; RetroArch: "
                         "Quick Menu > Core Options), then restart the game. Find, Freeze, Library and Inspect work "
                         "in every mode.")
    HOST = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')

    def __init__(self, binding, memory, build):
        Profile.__init__(self, binding, memory, build)
        self.gpr = binding.core.start + build['gpr']
        self.ram, self.size = binding.layout.regions[0].host, binding.layout.regions[0].size
        if memory.u32(self.gpr) != 0:
            raise DebugError("Beetle PSX's CPU state does not match this build")

    def captures(self):
        return [(self.gpr, 32 * 4)]

    def code_written(self, memory, address, size):
        # ICache[1024] {TV, Data} at GPR + 0xF0, one entry per word ((PC & 0xFFC) >> 2); TV is the word's address
        # when valid. 0x2 never matches an aligned PC, which is how Beetle itself marks an entry invalid.
        if address & 0x20000000:
            return
        for word in sorted({((address + i) & 0xFFC) >> 2 for i in range(size)}):
            os.pwrite(memory.fd, (2).to_bytes(4, 'little'), self.gpr + 0xF0 + 8 * word)

    def registers(self, raw):
        return self._gprs(raw[0]), 0, {}                 # the PC is not in memory; the writer search finds it

    def live_registers(self, memory):
        return self.registers([memory.read(self.gpr, 128)])

    WINDOW = 0x100                   # how far from a code address held in a host register the writer is looked for

    def event_writer(self, memory, event, watched, width):
        """The interpreter keeps the executing instruction word and new_PC (the next PC, or a branch target in a
        delay slot) in host registers, but not reliably the PC itself. So: the store words held in host registers
        whose address (from the live GPRs) covers the watched byte, found in code near a code address held in a
        host register. Exactly one place = the writer; more are listed as candidates."""
        import malory_mips
        try:
            regs = self._gprs(bytes.fromhex(event['captures'][1]))
            host = [int(str(v), 16) & 0xFFFFFFFF for k, v in (event.get('registers') or {}).items()
                    if str(k).lower() in self.HOST]
        except (KeyError, IndexError, ValueError, TypeError):
            return None
        numbered = {f'r{i}': regs[name] for i, name in enumerate(self.NAMES)}
        words = set()
        for value in host:
            info = malory_mips.mem_access(value)
            ea = malory_mips.effective_address(value, numbered) if info and info['kind'] == 'store' else None
            if ea is not None:
                lo = ea & 0x1FFFFFFF & ~((info['width'] - 1) if info['partial'] else 0)
                if lo <= (watched & 0x1FFFFFFF) < lo + info['width']:
                    words.add(value)
        anchors = {v for v in host if not v & 3 and self.host_of(memory, v) is not None}
        found = []
        for anchor in sorted(anchors):
            for at in range(anchor - self.WINDOW, anchor + self.WINDOW + 4, 4):
                code = self.read_code(memory, at, 4)
                if len(code) == 4 and (not words or int.from_bytes(code, 'little') in words) and \
                        (words or at in (anchor, anchor - 4)):
                    hit = self._store_at(memory, at, regs, watched)
                    if hit:
                        found.append(hit)
        return decide(self, found)

    def writer(self, memory, regs, pc, flags, watched, width):
        return None


class BeetlePsxHw(BeetlePsx):
    """Beetle PSX HW: the same CPU code and layout as Beetle PSX, in its own binary."""
    core = 'mednafen_psx_hw'
    builds = {'f6ece51b6335dc162be199bde53bcc8bf2ae79c55036d5e7f4d546ddd88a480f': {'gpr': 0x140B160}}


class BeetleSaturn(Profile):
    """Beetle Saturn (mednafen_saturn), master SH-2 (alpha.56). CPU[0] is a static SH7095 object: R[16], then the
    PC, which the pipelined interpreter keeps 4 bytes past the executing instruction (2 past a branch target in a
    delay slot). Work RAM holds big-endian 16-bit words in host order (byte A of the guest sits at host A ^ 1).
    The writer is the store just before the PC, or else the store word the interpreter holds in a host register,
    found next to the PC; accepted only when its address, from the live registers, covers the watched byte.
    Writes by the slave SH-2 or by DMA are not named."""
    core, system, cpu = 'mednafen_saturn', 'SATURN', 'sh2'
    builds = {'032ff37d75c4e1a5cab3c85f22241e1cc6afb99a4a4feea485a52832f3b8d2dc': {'cpu': 0xBE3160}}
    HOST = BeetlePsx.HOST
    WINDOW = 0x100
    _STORE = Flycast._STORE
    _store = Flycast._store

    def __init__(self, binding, memory, build):
        Profile.__init__(self, binding, memory, build)
        self.cpu_host = binding.core.start + build['cpu']
        self.regions = {r.name: r for r in binding.layout.regions}
        if self.host_of(memory, memory.u32(self.cpu_host + 0x40) - 4) is None and \
                not 0 <= memory.u32(self.cpu_host + 0x40) < 0x80000:          # BIOS ROM while booting
            raise DebugError("Beetle Saturn's CPU state does not match this build")

    def host_of(self, memory, address):
        a = address & 0x07FFFFFF                                 # cache / cache-through views
        if 0x06000000 <= a < 0x08000000:
            region = self.regions['High WRAM']
        elif 0x00200000 <= a < 0x00400000:
            region = self.regions['Low WRAM']
        else:
            return None
        host = region.host + ((a & 0xFFFFF) ^ 1)
        return host if memory.readable(host, 1) else None

    def fmt(self, address):
        return f'0x{address & 0xFFFFFFFF:08X}'

    def captures(self):
        return [(self.cpu_host, 0x44)]

    def registers(self, raw):
        regs = {f'r{i}': int.from_bytes(raw[0][4 * i:4 * i + 4], 'little') for i in range(16)}
        pc = int.from_bytes(raw[0][0x40:0x44], 'little')
        regs['PC'] = (pc - 4) & 0xFFFFFFFF
        return regs, pc, {}

    def fetch_address(self, pc, flags):
        return pc - 4

    def _store_at(self, memory, at, regs, watched):
        code = self.read_code(memory, at, 2)
        if len(code) != 2:
            return None
        text = isa.decode('sh2', code, at)[1]
        canon = lambda a: a & 0x07FFFFFF
        for ea, n in self._store(text, regs) or ():
            if canon(ea) <= canon(watched) < canon(ea) + n:
                return at & 0xFFFFFFFF, 2, text, True
        return None

    def event_writer(self, memory, event, watched, width):
        try:
            raw = bytes.fromhex(event['captures'][1])
            host = [int(str(v), 16) & 0xFFFF for k, v in (event.get('registers') or {}).items()
                    if str(k).lower() in self.HOST]
        except (KeyError, IndexError, ValueError, TypeError):
            return None
        regs, pc, _ = self.registers([raw])
        hit = self._store_at(memory, pc - 4, regs, watched)
        if hit:
            return decide(self, [hit])
        words = set()
        for value in host:                                       # store words held by the interpreter
            text = isa.decode('sh2', value.to_bytes(2, 'big'), 0)[1]
            if self._store(text, regs):
                words.add(value)
        found = []
        for at in range(pc - self.WINDOW, pc + self.WINDOW, 2):
            code = self.read_code(memory, at, 2)
            if len(code) == 2 and int.from_bytes(code, 'big') in words:
                hit = self._store_at(memory, at, regs, watched)
                if hit:
                    found.append(hit)
        return decide(self, found)

    def writer(self, memory, regs, pc, flags, watched, width):
        return None


PROFILES = {(cls.core, cls.system): cls for cls in (Snes9x, GenesisPlusGx, GenesisPlusGxSms, Mgba, SameBoy, Mesen,
                                                           Mupen64PlusNext, Desmume, Ppsspp, Flycast, SwanStation,
                                                           BeetlePsx, BeetlePsxHw, BeetleSaturn)}
SYSTEM_CORES = {'NES': 'Mesen', 'SNES': 'Snes9x', 'GB': 'SameBoy', 'GBA': 'mGBA', 'MD': 'Genesis Plus GX',
                'SMS': 'Genesis Plus GX', 'N64': 'Mupen64Plus-Next', 'DS': 'DeSmuME', 'PSP': 'PPSSPP', 'DC': 'Flycast',
                'PS1': 'SwanStation or Beetle PSX', 'SATURN': 'Beetle Saturn'}


# ---------------------------------------------------------------------------------------------------------------

class RetroDebug:
    def __init__(self, scan, bridge, lock, settings_dir):
        self.scan, self.bridge, self.lock = scan, bridge, lock
        self.dir = Path(settings_dir) / 'retroarch-patches'
        self.profile = None
        self.session = None                  # the Binding the profile was made for
        self.watch = None
        self.live = {}                       # run start -> {address, original, patched} (derived from self.edits)
        self.edits = {}                      # guest address -> [original byte, patched byte] (alpha.45, finding 8)
        self.owned = None                    # {'pid', 'slots', 'attached'}: what this debugger set up in RegLatch
        self._orphan = None
        self._sha = {}

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
            if handler is None:
                raise DebugError(f'Unknown RetroArch debug action {action}')
            return {'ok': True, 'result': await handler(args)}
        except (DebugError, ra.RetroArchError, isa.IsaError) as exc:
            return {'ok': False, 'error': str(exc)}
        except OSError as exc:      # the process went away, or /proc refused: say what to do, not errno text
            return {'ok': False, 'error': 'RetroArch could not be read or written (it may have closed or switched '
                                          f'game). Select the game in Find again. ({exc.strerror or "I/O error"})'}
        except (KeyError, TypeError, ValueError) as exc:
            return {'ok': False, 'error': f'That request was incomplete or malformed ({type(exc).__name__}); '
                                          'refresh the screen and try again'}
        finally:
            if self._orphan:                                 # watch slots left from before a rebind
                orphan, self._orphan = self._orphan, None
                try:
                    async with self.lock:
                        await self._release(orphan)
                except Exception:                            # noqa: BLE001 - best effort; RegLatch may be gone
                    pass

    # profile ----------------------------------------------------------------------------------------------------
    def _binding(self):
        binding = self.scan.bound
        if not binding:
            raise DebugError('Bind the RetroArch game in Find first')
        return binding

    def _profile_for(self, binding):
        cls = PROFILES.get((binding.core_name, binding.layout.system))
        if cls is None:
            system = binding.layout.system
            best = SYSTEM_CORES.get(system, 'its main core')
            ready = any(p.system == system for p in PROFILES.values())
            raise DebugError(f'RetroArch Debug supports one core per system: {best} for {system}'
                             f'{"" if ready else " (coming in the next builds)"}. Find, Freeze, Library and '
                             f'Inspect work with {binding.core_name} too.')
        key = (binding.core.device, binding.core.inode)
        if key not in self._sha:
            self._sha[key] = _sha256(ra._open_core_file(binding.pid, binding.core))
        build = cls.builds.get(self._sha[key])
        if build is None:
            raise DebugError(f'This {binding.core_name} build is not profiled yet (core updated?). Debug needs the '
                             'profiled build; Find, Freeze, Library and Inspect still work.')
        memory = ra._checked(binding)
        try:
            profile = cls(binding, memory, build)
            regs, pc, _flags = profile.live_registers(memory)
            if not profile.jit and profile.host_of(memory, pc) is None:
                raise DebugError(f'The {binding.core_name} registers do not look right (PC {profile.fmt(pc)}); '
                                 'Debug is disabled for this build')
        finally:
            memory.close()
        return profile

    def _ready(self):
        binding = self._binding()
        if self.profile is None or self.session != binding:
            profile = self._profile_for(binding)
            if self.owned:                                   # a watch armed on the previous game: let it go
                self._orphan, self.owned = self.owned, None
            self.profile, self.session, self.live, self.watch = profile, binding, {}, None
            self.edits = {}
        return self.profile

    async def _do_status(self, _args):
        try:
            profile = await asyncio.to_thread(self._ready)
        except DebugError as exc:
            return {'connected': False, 'reason': str(exc)}
        out = {'connected': True, 'system': profile.system, 'cpu': profile.cpu, 'core': profile.core}
        if (profile.jit or profile.no_edits) and getattr(profile, 'JIT_EDITS', None):
            out['note'] = profile.JIT_EDITS
        return out

    async def _do_start(self, args):
        return await self._do_status(args)

    # watch ------------------------------------------------------------------------------------------------------
    async def _do_arm(self, args):
        profile = await asyncio.to_thread(self._ready)
        binding = self.session
        layout = binding.layout
        width = int(args.get('length', 1))
        if width not in (1, 2, 4):
            raise DebugError('Watch 1, 2 or 4 bytes')
        offset = ra.parse_address(layout, args.get('address'), width)
        region, inner = ra._region_at(layout, offset, width)
        if layout.swapped:                                   # big-endian words held in host order: watch the word(s)
            unit = layout.swap
            start, end = inner - inner % unit, -(-(inner + width) // unit) * unit
            host, length = region.host + start, end - start
        else:
            host, length = region.host + inner, width
        pieces = watch_pieces(host, length)
        memory = ra._checked(binding)
        try:
            before = ra.read_guest(memory, layout, offset, width)
        finally:
            memory.close()
        guest = layout.regions[layout.regions.index(region)].guest + inner
        async with self.lock:
            await self._release()
            current = await self._bridge('debug_state') or {}
            if current.get('pid') and current.get('pid') != binding.pid:
                raise DebugError('RegLatch is busy with another game (a PC watch?). Stop it first.')
            # Only what this debugger sets up is ever removed: the slot it chose and the attach it made. Another
            # Malory view on the same game keeps its own slots (alpha.45, QA finding 6).
            owned = {'pid': binding.pid, 'slots': set(), 'attached': not current.get('pid')}
            taken = {int(k) for k in (current.get('watchpoints') or {})}
            free = [n for n in range(4) if n not in taken]
            if not free:
                raise DebugError('All four hardware watch slots are in use by another Malory view. Stop one first.')
            if len(pieces) > len(free):
                raise DebugError(f'This value needs {len(pieces)} hardware watch slots and {len(free)} are free; '
                                 'watch fewer bytes or stop the other watch')
            try:
                if owned['attached']:
                    await self._bridge('select', {'pid': binding.pid, 'starttime': binding.start})
                    await self._bridge('debug_attach')
                self.owned = owned
                history = await self._bridge('debug_events', {'brief': True}) or []
                captures = [{'address': f'0x{host:X}', 'length': length}] + \
                           [{'address': f'0x{h:X}', 'length': n} for h, n in profile.captures()]
                for slot, (at, size) in zip(free, pieces):
                    await self._bridge('watch_set', {
                        'slot': slot, 'address': f'0x{at:X}', 'length': size, 'mode': 'write',
                        'max_hits': MAX_HITS, 'seconds': WATCH_SECONDS, **profile.watch_options(),
                        'captures': captures})
                    owned['slots'].add(slot)
            except BaseException:
                await self._release()                         # undo a partial setup
                raise
        self.watch = {'state': 'armed', 'address': profile.fmt(guest) if layout.system != 'NES' else f'0x{guest:04X}',
                      'guest': guest, 'offset': offset, 'width': width, 'host': host, 'length': length,
                      'inner': inner - (inner - inner % layout.swap if layout.swapped else inner),
                      'before': before.hex().upper(),
                      'armed_value': before.hex().upper(),
                      'seen': max((int(e.get('sequence') or 0) for e in history), default=0),
                      'pid': binding.pid, 'armed_at': time.monotonic(), 'hits': 0, 'slots': len(pieces)}
        return self._view()

    async def _do_poll(self, _args):
        watch = self.watch
        if not watch or watch['state'] not in ('armed', 'observed'):
            return self._view()
        try:
            async with self.lock:
                events = await self._bridge('debug_events', {'since': watch['seen']}) or []
            verified = await asyncio.to_thread(self._take, events)
        except BaseException:
            watch['state'] = 'stopped'
            async with self.lock:
                await self._release()
            raise
        if verified or watch['state'] in ('expired', 'stopped') or \
                time.monotonic() - watch['armed_at'] > WATCH_SECONDS + 2:
            if watch['state'] in ('armed', 'observed') and not verified:
                watch['state'] = 'unattributed' if watch['hits'] else 'expired'
            async with self.lock:
                await self._release()
        return self._view()

    def _take(self, events):
        watch, profile = self.watch, self.profile
        layout = self.session.layout
        for e in events:
            if not isinstance(e, dict):
                continue
            seq = int(e.get('sequence') or 0)
            if seq <= watch['seen']:
                continue
            watch['seen'] = seq
            if e.get('kind') == 'trace_auto_stop':
                # RegLatch ends the whole trace (every slot of a split watch) with one event
                watch['state'] = 'expired' if not watch['hits'] else watch['state']
                continue
            if e.get('kind') in ('exited', 'detached'):
                watch['state'] = 'stopped'
                continue
            if e.get('kind') != 'watchpoint':
                continue
            try:
                raw = [bytes.fromhex(c) for c in e.get('captures') or []]
            except ValueError:
                continue
            if len(raw) < 2:
                continue
            value = raw[0]
            if layout.swapped:
                value = ra._swap(value, layout.swap)
            value = value[watch['inner']:watch['inner'] + watch['width']]
            watch['hits'] += 1
            watch['value'] = value.hex().upper()
            regs, pc, flags = profile.registers(raw[1:])
            memory = ra._checked(self.session)
            try:
                profile.candidates = []
                found = profile.event_writer(memory, e, watch['guest'], watch['width'])
                if found is NotImplemented:
                    found = profile.writer(memory, regs, pc, flags, watch['guest'], watch['width'])
                if profile.candidates:
                    watch['candidates'] = [{'pc': profile.fmt(m[0]), 'text': m[2]} for m in profile.candidates]
                if found:
                    start, size, text, _ = found
                    code = self._code(memory, start, flags)
            finally:
                memory.close()
            if profile.jit:            # the recompiler keeps the guest registers in host registers: not shown
                watch['registers'], watch['pc_after'] = None, None
            else:
                watch['registers'] = {k: (profile.fmt(v) if k == 'PC' else f'0x{v:X}') for k, v in regs.items()}
                watch['pc_after'] = profile.fmt(pc) if pc else None
            if found:
                # 6502-style read-modify-write puts the old value back first, then the new one: report the second
                rmw = text.split(' ')[0].upper() in ('INC', 'DEC', 'ASL', 'LSR', 'ROL', 'ROR', 'TSB', 'TRB')
                previous = watch.get('last', watch['armed_value'])
                if rmw and watch['value'] == previous and watch.get('pending') != start:
                    watch['pending'] = start
                    watch['last'] = watch['value']
                    watch['state'] = 'observed'
                    continue
                watch.update(state='hit', pc=profile.fmt(start), text=text, code=code, before=previous, candidates=None)
                return True
            watch['last'] = watch['value']
            watch['state'] = 'observed'
        return False

    async def _do_stop(self, _args):
        if self.watch and self.watch['state'] in ('armed', 'observed'):
            self.watch['state'] = 'stopped'
        async with self.lock:
            await self._release()
        return self._view()

    async def _release(self, owned=None):
        """Remove only the slots this debugger set and detach only if it attached, and only from the process it
        set them on. Clears the record whatever RegLatch says (the process may be gone)."""
        mine = owned or self.owned
        if owned is None:
            self.owned = None
        if not mine:
            return
        current = await self.bridge.request('debug_state', {})
        state = (current.get('result') or {}) if current.get('ok') else {}
        if state.get('pid') != mine['pid']:
            return                                            # exited, or RegLatch now serves someone else
        for slot in sorted(mine['slots']):
            if str(slot) in {str(k) for k in (state.get('watchpoints') or {})}:
                await self.bridge.request('watch_remove', {'slot': slot})
        others = {str(k) for k in (state.get('watchpoints') or {})} - {str(n) for n in mine['slots']}
        if mine['attached'] and not others:
            await self.bridge.request('debug_detach', {})

    def _view(self):
        if not self.watch:
            return {'state': None}
        keep = ('state', 'address', 'width', 'before', 'value', 'pc', 'pc_after', 'text', 'code', 'registers', 'hits',
                'candidates')
        view = {k: self.watch.get(k) for k in keep}
        hint = getattr(self.profile, 'NEEDS_INTERPRETER', None)
        if view['state'] == 'unattributed' and hint:
            view['hint'] = hint
        return view

    async def _bridge(self, action, args=None):
        reply = await self.bridge.request(action, args or {})
        if not reply.get('ok'):
            raise DebugError(reply.get('error') or f'RegLatch {action} failed')
        return reply.get('result')

    # code -------------------------------------------------------------------------------------------------------
    def _code(self, memory, address, flags):
        profile = self.profile
        data = profile.read_code(memory, address, CODE_BYTES)
        cpu = flags.get('cpu') or profile.cpu
        rows = isa.disassemble(cpu, address, data, limit=12, flags=flags, format_address=profile.fmt)
        last = profile.parse(rows[-1]['address']) + rows[-1]['length'] if rows else None
        if len(rows) > 1 and last is not None and last > address + len(data) - 4:
            rows = rows[:-1]
            last = profile.parse(rows[-1]['address']) + rows[-1]['length']
        for row in rows:
            start = profile.parse(row['address'])
            row['edited'] = any(a in self.edits for a in range(start, start + row['length']))
        return {'rows': rows, 'next': profile.fmt(last) if last is not None else None,
                'flags': flags}

    async def _do_code(self, args):
        profile = await asyncio.to_thread(self._ready)

        def read():
            memory = ra._checked(self.session)
            try:
                address = profile.parse(args.get('address'))
                _regs, _pc, flags = profile.live_registers(memory)
                if args.get('flags'):
                    flags = {**flags, **{k: bool(v) for k, v in args['flags'].items() if k in ('m16', 'x16')}}
                    if _arm_family(args['flags'].get('cpu')) == _arm_family(profile.cpu) is not None:
                        flags['cpu'] = args['flags']['cpu']
                if profile.host_of(memory, address) is None:
                    raise DebugError(f'{profile.fmt(address)} is not code or memory the core maps')
                return self._code(memory, address, flags)
            finally:
                memory.close()
        return await asyncio.to_thread(read)

    SAFE_TRIES = 300

    async def _safe_write(self, address, expect, new, profile=None):
        """Write code while RetroArch is paused and its CPU is not in the middle of the bytes being changed
        (resuming inside a changed instruction would run garbage). Retries for a few milliseconds.
        The binding and profile are pinned when the request starts; if Debug rebinds meanwhile (another game or
        core), nothing is written (alpha.45, QA finding 9)."""
        profile = profile or self.profile
        binding = getattr(profile, 'binding', None) or self.session
        if getattr(profile, 'JIT_EDITS', None) and (profile.jit or profile.no_edits):
            raise DebugError(profile.JIT_EDITS)
        async with self.lock:
            if self.session is not binding or (self.profile is not None and self.profile is not profile):
                raise DebugError('The game or core changed. Nothing was written; open Code again')
            state = await self._bridge('debug_state') or {}
            if state.get('pid') and state.get('pid') != binding.pid:
                raise DebugError('RegLatch is busy with another game (a PC watch?). Stop it first.')
            attached_here = not state.get('pid')
            if attached_here:
                await self._bridge('select', {'pid': binding.pid, 'starttime': binding.start})
                await self._bridge('debug_attach')
            try:
                for _ in range(self.SAFE_TRIES):
                    await self._bridge('debug_pause')
                    try:
                        calls = await asyncio.to_thread(self._unlock_calls, address, len(new), binding, profile)
                        for function, call_args in calls:
                            await self._bridge('call', {'address': f'0x{function:X}', 'args': call_args, 'blobs': []})
                        done = await asyncio.to_thread(self._write_if_outside, address, expect, new, binding, profile)
                    finally:
                        await self._bridge('debug_continue')
                    if done:
                        return
                    # RetroArch idles between frames, so most pauses land on the same frame-end PC: spread the
                    # attempts across the frame to catch the CPU elsewhere
                    await asyncio.sleep(random.uniform(0.0005, 0.009))
                raise DebugError('The game is waiting inside that code at every frame (a wait loop?). Try the '
                                 'edit when the game is doing something else')
            finally:
                if attached_here:
                    await self.bridge.request('debug_detach', {})

    def _unlock_calls(self, address, size, binding=None, profile=None):
        memory = ra._checked(binding or self.session)
        try:
            return (profile or self.profile).unlock_calls(memory, address, size)
        finally:
            memory.close()

    def _write_if_outside(self, address, expect, new, binding=None, profile=None):
        profile = profile or self.profile
        memory = ra._checked(binding or self.session, writable=True)
        try:
            if profile.read_code(memory, address, len(expect)) != expect:
                raise DebugError('The bytes at that address changed (another version or another edit?). '
                                 'Nothing was written; refresh Code')
            _regs, pc, flags = profile.live_registers(memory)
            fetch = profile.fetch_address(pc, flags)
            if address < fetch < address + len(new):
                return False
            self._write(memory, address, new, profile)
            return True
        finally:
            memory.close()

    def _write(self, memory, address, data, profile=None):
        """All of `data` or none of it: the original bytes are kept, and if any byte fails to write or to read
        back, the bytes already written are put back (still paused) before the error is reported
        (alpha.45, QA finding 7)."""
        profile = profile or self.profile
        hosts = [profile.host_of(memory, address + i) for i in range(len(data))]
        if None in hosts:
            raise DebugError('Part of that range is not memory the core maps')
        if any(m.start <= h < m.end and m.mode[1] != 'w' and m.mode[3] == 's' for h in hosts for m in memory.rows):
            # a shared read-only page: the core protects it on purpose (Flycast's compiled code). Private read-only
            # pages (ROM loaded copy-on-write) are fine: /proc/PID/mem writes them like a debugger.
            raise DebugError('The core has compiled this code and write-protected it, and could not be made to drop '
                             'it; the edit would not run, so nothing was written')
        original = profile.read_code(memory, address, len(data))
        if len(original) != len(data):
            raise DebugError('Part of that range could not be read; nothing was written')
        done = 0
        try:
            for host, byte in zip(hosts, data):
                if os.pwrite(memory.fd, bytes([byte]), host) != 1:
                    raise OSError('short write')
                done += 1
            if profile.read_code(memory, address, len(data)) == data:
                profile.code_written(memory, address, len(data))
                return
            problem = 'The write did not verify'
        except OSError as exc:
            problem = f'The write failed after {done} of {len(data)} bytes ({exc.strerror or exc})'
        restored = True
        for host, byte in zip(hosts, original):
            try:
                os.pwrite(memory.fd, bytes([byte]), host)
            except OSError:
                restored = False
        if restored and profile.read_code(memory, address, len(data)) == original:
            raise DebugError(f'{problem}; the original bytes were put back, nothing changed')
        raise DebugError(f'{problem}, and the original bytes could not all be put back. Original: '
                         f'{original.hex().upper()} — restore them from Code before playing on')

    async def _prepare_edit(self, args):
        profile = await asyncio.to_thread(self._ready)
        address = profile.parse(args['address'])
        expected = _hex_bytes(args.get('expected'), 'the current bytes')
        flags = args.get('flags') or {}
        if args.get('mode') == 'hex':
            new = _hex_bytes(args.get('value'), 'the new bytes')
            if len(new) != len(expected):
                raise DebugError(f'Enter exactly {len(expected)} bytes ({2 * len(expected)} hex digits), '
                                 f'for example {" ".join(["00"] * len(expected))}')
        else:
            cpu = flags.get('cpu') if _arm_family(flags.get('cpu')) == _arm_family(profile.cpu) is not None \
                else profile.cpu
            new = isa.assemble(cpu, args['value'], address, len(expected),
                               {k: bool(v) for k, v in flags.items() if k in ('m16', 'x16')})
        return profile, address, expected, new, flags

    async def _do_preview(self, args):
        profile, address, _, new, flags = await self._prepare_edit(args)
        cpu = flags.get('cpu') if _arm_family(flags.get('cpu')) == _arm_family(profile.cpu) is not None else profile.cpu
        rows = isa.disassemble(cpu, address, new, limit=12, flags=flags, format_address=profile.fmt)
        return {'hex': new.hex().upper(), 'text': ' / '.join(row['text'] for row in rows)}

    async def _do_edit(self, args):
        profile, address, expected, new, flags = await self._prepare_edit(args)
        await self._safe_write(address, expected, new, profile)
        self._record(profile, address, expected, new)

        def view():
            memory = ra._checked(self.session)
            try:
                _r, _p, live_flags = profile.live_registers(memory)
                return self._code(memory, address, {**live_flags, **{k: (v if k == 'cpu' else bool(v))
                                                                     for k, v in flags.items()}})
            finally:
                memory.close()
        return await asyncio.to_thread(view)

    def _record(self, profile, address, before, after):
        """Track every byte of every edited span with its first original, so overlapping or shorter re-edits keep
        the true original of each byte (alpha.45, QA finding 8). Contiguous edited bytes form one live edit (one
        restore, one saved patch) starting where the first edit started; a run whose bytes are all back to their
        originals is dropped."""
        for i, (old, new) in enumerate(zip(before, after)):
            self.edits[address + i] = (self.edits.get(address + i, (old, None))[0], new)
        runs, run = [], []
        for a in sorted(self.edits) + [None]:
            if run and (a is None or a != run[-1] + 1):
                runs.append(run)
                run = []
            if a is not None:
                run.append(a)
        self.live = {}
        for run in runs:
            if all(self.edits[x][0] == self.edits[x][1] for x in run):
                for x in run:
                    del self.edits[x]
                continue
            start = run[0]
            self.live[start] = {'address': profile.fmt(start), 'length': len(run),
                                'original': bytes(self.edits[x][0] for x in run).hex().upper(),
                                'patched': bytes(self.edits[x][1] for x in run).hex().upper()}

    def _live_at(self, address):
        """The live edit that covers `address` (any byte of it)."""
        for start, item in self.live.items():
            if start <= address < start + item['length']:
                return start, item
        return None, None

    # patches ----------------------------------------------------------------------------------------------------
    def _game_file(self):
        """Saved patches are keyed by the ROM file's identity (size + content digest), not its name, so two
        games or revisions never share a list (alpha.45, QA finding 10). The title is kept for display."""
        binding = self.session
        if not binding.content_id:
            raise DebugError('Malory cannot identify this game\'s file, so patches cannot be saved for it. Start '
                             'the game from its ROM file (EmuDeck / Steam shortcut) with RetroArch\'s history list on')
        return self.dir / f'{binding.layout.system}-{binding.content_id}.json'

    def _saved(self):
        try:
            data = json.loads(self._game_file().read_text())
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _store(self, items):
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self._game_file()
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(items, indent=1))
        os.replace(tmp, path)

    def _patches_view(self):
        return {'live': list(self.live.values()), 'saved': self._saved()}

    async def _do_live(self, _args):
        # Opening an instruction should never depend on hashing the game for saved patches.
        await asyncio.to_thread(self._ready)
        return list(self.live.values())

    async def _do_patches(self, _args):
        await asyncio.to_thread(self._ready)
        return self._patches_view()

    def _game_version(self):
        """The release in the ROM file name ("(Rev 1)", "(v1.1)"), as RetroArch loaded it; '' when none."""
        from malory_game_identity import version_from_filename
        binding = self.session
        try:
            path = ra._history_content(binding.pid, binding.core) or str(ra.content_path(binding.pid) or '')
        except (OSError, AttributeError):
            path = ''
        return version_from_filename(path.partition('#')[2] or path)

    async def _do_save(self, args):
        await asyncio.to_thread(self._ready)
        _start, item = self._live_at(self.profile.parse(args['address']))
        if not item:
            raise DebugError('Make a live edit first')
        saved = self._saved()
        saved = [s for s in saved if s.get('address') != item['address']]
        saved.append({'id': secrets.token_hex(6), 'name': str(args.get('name') or '').strip()[:80] or
                      f'Patch at {item["address"]}', 'game': self.scan.title or '',
                      'game_version': self._game_version(), 'address': item['address'],
                      'original_hex': item['original'], 'patched_hex': item['patched']})
        self._store(saved)
        return self._patches_view()

    async def _do_restore(self, args):
        profile = await asyncio.to_thread(self._ready)
        address, item = self._live_at(profile.parse(args['address']))
        if not item:
            raise DebugError('No live edit at that address')
        before, after = bytes.fromhex(item['patched']), bytes.fromhex(item['original'])
        await self._safe_write(address, before, after, profile)
        self._record(profile, address, before, after)
        return self._patches_view()

    async def _do_apply(self, args):
        profile = await asyncio.to_thread(self._ready)
        item = next((s for s in self._saved() if s.get('id') == args.get('id')), None)
        if not item:
            raise DebugError('Patch not found')
        address = profile.parse(item['address'])
        before, after = bytes.fromhex(item['original_hex']), bytes.fromhex(item['patched_hex'])
        await self._safe_write(address, before, after, profile)
        self._record(profile, address, before, after)
        return self._patches_view()

    async def _do_delete(self, args):
        await asyncio.to_thread(self._ready)
        saved = self._saved()
        kept = [s for s in saved if s.get('id') != args.get('id')]
        if len(kept) == len(saved):
            raise DebugError('Patch not found')
        self._store(kept)
        return self._patches_view()

    async def close(self):
        async with self.lock:
            try:
                await self._release()
            except Exception:  # noqa: BLE001 - closing never fails the reset
                pass
