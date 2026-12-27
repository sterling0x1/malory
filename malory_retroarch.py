"""RetroArch Find adapter: console RAM of the loaded libretro core, read and edited directly (0.9.5-alpha.40).

How RAM is located (no Network Commands, no scripts, no pinned offsets):
1. The RetroArch process (native or the Flatpak org.libretro.RetroArch) maps exactly one `*_libretro.so` core.
2. Malory reads that core file (through /proc/PID/root, so the Flatpak sandbox path works), finds its exported
   `retro_get_memory_data` / `retro_get_memory_size`, and evaluates them with a small x86-64 emulator
   (malory_x86_emu) whose memory reads come from the live process. The result is exactly the pointer and size
   RetroArch itself gets.
3. A per-system layout turns that block into console addresses. Where the libretro block is only part of the RAM
   (GBA IWRAM), the rest comes from the core's own memory table, checked for redundant entries before use.

Every access re-checks the process start time, the mapped core inode and the resolved pointers, so a restarted
RetroArch, a swapped core or a new game makes Malory ask for a fresh bind instead of reading stale memory.
"""
from __future__ import annotations

import array
import os
from dataclasses import dataclass
from pathlib import Path
import struct
import threading

from malory_game_token import game_token, require
from malory_mgba import BridgeError, RAM_SIZE as HELPER_SIZE, Session, scan_native
from malory_pc_scan import PcScanError
from malory_process_finder import _target_uid
from malory_scan_history import ScanHistory
from malory_session import process_start
from malory_values import parse_int
from malory_x86_emu import Emulator, EmuError, dynamic_symbols

PAGE_SIZE = 40
MEMORY_SAVE, MEMORY_SYSTEM, MEMORY_VIDEO = 0, 2, 3
GETTERS = ('retro_get_memory_data', 'retro_get_memory_size')
CONTENT_SUFFIXES = {'.nes', '.fds', '.unf', '.unif', '.sfc', '.smc', '.fig', '.swc', '.bs', '.gb', '.gbc',
                    '.sgb', '.cgb', '.gba', '.agb', '.md', '.gen', '.smd', '.bin', '.68k', '.sms', '.gg', '.sg',
                    '.zip', '.7z', '.chd', '.cue', '.iso', '.cso', '.pbp', '.elf', '.z64', '.n64', '.v64', '.nds', '.exe', '.cdi', '.gdi'}

# Core file stem (without _libretro.so) -> console family. Cores that run more than one system are decided by
# the sizes their getters report (see _layout).
NES_CORES = {'mesen', 'nestopia', 'fceumm', 'quicknes'}
SNES_CORES = {'snes9x', 'snes9x2010', 'snes9x2005', 'snes9x2005_plus', 'snes9x2002', 'mesen-s'}
SNES_NO_MEMORY = {'bsnes', 'bsnes_hd_beta', 'bsnes2014_accuracy', 'bsnes2014_balanced', 'bsnes2014_performance',
                  'bsnes_mercury_accuracy', 'bsnes_mercury_balanced', 'bsnes_mercury_performance'}
GB_CORES = {'gambatte', 'sameboy', 'gearboy', 'tgbdual'}
# DoubleCherryGB (link-cable multi-console) reports a console instance other than the running game.
UNSUPPORTED = {'DoubleCherryGB': 'DoubleCherryGB reports the RAM of a linked console, not the running game. '
                                  'Use Gambatte, SameBoy or Gearboy for Game Boy',
               'pcsx_rearmed': 'PCSX ReARMed does not expose the PS1 RAM to RetroArch. Use the SwanStation or '
                               'Beetle PSX core for PS1'}
GBA_CORES = {'vbam', 'vba_next', 'gpsp'}
MD_CORES = {'genesis_plus_gx', 'genesis_plus_gx_wide', 'picodrive', 'blastem'}
SMS_CORES = {'gearsystem', 'smsplus'}
N64_CORES = {'mupen64plus_next', 'parallel_n64'}
# melonDS DS exposes no RAM through libretro (lab-checked); classic melonDS and DeSmuME do
DS_CORES = {'melonds', 'desmume', 'desmume2015'}
PSP_CORES = {'ppsspp'}
DC_CORES = {'flycast'}
# PS1 (alpha.56): both report the 2 MiB main RAM. PCSX ReARMed reports none (its RAM sits behind memory maps).
PS1_CORES = {'swanstation', 'mednafen_psx', 'mednafen_psx_hw'}
# Saturn (alpha.56): Beetle Saturn reports both work RAMs as one 2 MiB array of host-order 16-bit words.
SATURN_CORES = {'mednafen_saturn'}
UNSUPPORTED_DS = {'melondsds': 'melonDS DS does not expose the DS RAM to RetroArch. Use the melonDS or DeSmuME core '
                                'for Find (DeSmuME for Debug)'}
# Systems whose RAM is larger than the small native scanner's buffer: scanned with PcScan (bin/azahar-scan.so)
LARGE_SYSTEMS = {'N64', 'DS', 'PSP', 'DC', 'PS1', 'SATURN'}


class SaturnScan:
    """PcScan over Beetle Saturn's work RAM (host-order big-endian 16-bit words, two regions) that shows and takes
    Saturn addresses. The native scanner compares in that order (byte-order mode 2: 16-bit values native, 32-bit
    values with their halves swapped); a byte at Saturn address A sits at host byte A ^ 1."""

    def __new__(cls, library, pid, layout):
        from malory_pc_scan import PcScan

        class _Scan(PcScan):
            def __init__(self):
                self.layout = layout
                spans = sorted((r.host, r.host + r.size) for r in layout.regions)
                super().__init__(library, pid, regions=spans, modes=('exact', 'unknown'), snapshot_limit=1 << 30)
                self.be_mode = 2

            def _guest(self, host):
                for r in self.layout.regions:
                    if r.host <= host < r.host + r.size:
                        return r.guest + host - r.host
                raise PcScanError('Address outside Saturn work RAM')

            def show(self, host):
                return f'0x{self._guest(host):08X}'

            def host(self, address):
                value = int(str(address), 16)
                for r in self.layout.regions:
                    if r.guest <= value < r.guest + r.size:
                        return r.host + value - r.guest
                raise ValueError(address)

            def _width(self, row):
                from malory_pc_scan import AUTO_TYPE, TYPES
                return int(row.get('bits', 32)) // 8 if self.type == AUTO_TYPE else TYPES[self.type][1]

            def page(self, page):
                result = super().page(page)
                for row in result['rows']:
                    if self._width(row) == 1:
                        row['address'] = f"0x{int(row['address'], 16) ^ 1:08X}"
                return result

            def edit(self, address, value, type_id):
                from malory_pc_scan import TYPES
                width = TYPES[type_id][1]
                guest = int(str(address), 16)
                if width == 1:
                    guest ^= 1
                elif width == 4:
                    raw = parse_int(value) & 0xFFFFFFFF
                    raw = ((raw << 16) | (raw >> 16)) & 0xFFFFFFFF
                    value = str(raw - (1 << 32) if raw >= 1 << 31 else raw)
                return super().edit(f'0x{guest:X}', value, type_id)

        return _Scan()


class RetroArchError(ValueError):
    pass


@dataclass(frozen=True)
class Mapping:
    start: int
    end: int
    mode: str
    offset: int
    device: tuple[int, int]
    inode: int
    path: str

    def contains(self, address, size):
        return self.start <= address and 0 < size <= self.end - address


@dataclass(frozen=True)
class Region:
    name: str
    guest: int          # console address of the first byte
    host: int           # address in the RetroArch process
    size: int


@dataclass(frozen=True)
class Layout:
    system: str         # NES, SNES, GB, GBC, GBA, MD, SMS
    cpu: str
    regions: tuple[Region, ...]
    swap: int = 0           # big-endian guest RAM kept as host-order words of this many bytes (MD 2, N64 4)

    @property
    def swapped(self):
        return bool(self.swap)

    @property
    def size(self):
        return sum(r.size for r in self.regions)


@dataclass(frozen=True)
class Binding:
    pid: int
    start: str
    core: Mapping
    core_name: str
    flatpak: bool
    layout: Layout
    content: tuple | None = None       # content generation (history playlist stat); changes on every game load
    content_id: str | None = None      # stable identity of the ROM file (size + head/tail digest)


# ---------------------------------------------------------------------------------------------------------------
# process and core discovery

def _maps(pid):
    rows = []
    for line in Path(f'/proc/{pid}/maps').read_text().splitlines():
        span, mode, offset, device, inode, *path = line.split(maxsplit=5)
        start, end = (int(word, 16) for word in span.split('-'))
        major, minor = (int(word, 16) for word in device.split(':'))
        rows.append(Mapping(start, end, mode, int(offset, 16), (major, minor), int(inode),
                            path[0] if path else ''))
    return rows


def retroarch_start(pid):
    """Start time of a RetroArch process owned by the SteamOS user, else None."""
    proc = Path(f'/proc/{pid}')
    try:
        if proc.stat().st_uid != _target_uid():
            return None
        if Path(os.readlink(proc / 'exe')).name.casefold() != 'retroarch':
            return None
        return process_start(pid)
    except OSError:
        return None


def is_flatpak(pid):
    try:
        return 'org.libretro.RetroArch' in Path(f'/proc/{pid}/root/.flatpak-info').read_text(errors='replace')
    except OSError:
        return False


def _core_mapping(rows):
    cores = {m.path for m in rows if m.path.endswith('_libretro.so') and m.inode}
    if not cores:
        raise RetroArchError('Load a core and start a game in RetroArch')
    if len(cores) != 1:
        raise RetroArchError('RetroArch has more than one core mapped; close content and start the game again')
    path = cores.pop()
    first = [m for m in rows if m.path == path and m.offset == 0]
    if len(first) != 1:
        raise RetroArchError('Cannot read the RetroArch core mapping')
    return first[0]


def core_name(mapping):
    return Path(mapping.path).name[:-len('_libretro.so')]


def _core_extent(rows, core):
    spans = [m for m in rows if m.path == core.path and m.inode == core.inode]
    return min(m.start for m in spans), max(m.end for m in spans)


def _open_core_file(pid, core):
    """Path of the mapped core as seen from outside the sandbox, checked to be the same inode."""
    path = f'/proc/{pid}/root{core.path}'
    info = os.stat(path)
    if info.st_ino != core.inode or (os.major(info.st_dev), os.minor(info.st_dev)) != core.device:
        raise RetroArchError('The RetroArch core file changed on disk; restart the game')
    return path


_SYMBOLS = {}


def _getter_offsets(pid, core):
    key = (core.device, core.inode)
    if key not in _SYMBOLS:
        found = dynamic_symbols(_open_core_file(pid, core), set(GETTERS))
        if set(found) != set(GETTERS):
            raise RetroArchError(f'The {core_name(core)} core does not export libretro memory')
        _SYMBOLS.clear()
        _SYMBOLS[key] = found
    return _SYMBOLS[key]


class _Memory:
    def __init__(self, pid, rows, writable=False):
        self.rows = rows
        self.fd = os.open(f'/proc/{pid}/mem', os.O_RDWR if writable else os.O_RDONLY)

    def close(self):
        os.close(self.fd)

    def readable(self, address, size, write=False):
        """[address, address+size) is covered by contiguous mappings that all allow the access. A core may split its
        RAM (Flycast write-protects the pages holding code it has compiled), so one mapping is not required."""
        end = address + size
        if size <= 0:
            return False
        want = 'rw' if write else 'r'
        at = address
        for m in self.rows:                                  # /proc/PID/maps is sorted by address
            if m.end <= at:
                continue
            if m.start > at or not m.mode.startswith(want):
                return False
            at = m.end
            if at >= end:
                return True
        return False

    def read(self, address, size):
        if not self.readable(address, size):
            raise RetroArchError('RetroArch memory changed or is unavailable')
        data = os.pread(self.fd, size, address)
        if len(data) != size:
            raise RetroArchError('Short read from RetroArch')
        return data

    def emu_read(self, address, size):
        try:
            return self.read(address, size)
        except (OSError, RetroArchError):
            return b''

    def u64(self, address):
        return struct.unpack('<Q', self.read(address, 8))[0]

    def u32(self, address):
        return struct.unpack('<I', self.read(address, 4))[0]


def _libretro_blocks(pid, rows, core, memory):
    """{id: (pointer, size)} exactly as the core reports them; null or empty blocks are left out.

    Only system RAM is evaluated. Save RAM is not: some cores (Genesis Plus GX, PicoDrive) size it by walking the
    whole SRAM, which is slow to emulate and not needed for Find.
    """
    lo, hi = _core_extent(rows, core)
    offsets = _getter_offsets(pid, core)
    blocks = {}
    for ident in (MEMORY_SYSTEM,):
        try:
            pointer = Emulator(memory.emu_read, lo, hi).call(core.start + offsets['retro_get_memory_data'], ident)
            size = Emulator(memory.emu_read, lo, hi).call(core.start + offsets['retro_get_memory_size'], ident)
        except EmuError as exc:
            if ident != MEMORY_SYSTEM:
                continue
            raise RetroArchError(f'Cannot evaluate the {core_name(core)} memory getter: {exc}') from exc
        if pointer and 0 < size <= 64 << 20 and memory.readable(pointer, size):
            blocks[ident] = (pointer, size)
    return blocks


# ---------------------------------------------------------------------------------------------------------------
# per-system layouts

def _core_rw_spans(rows, core):
    """The core's writable data: its rw file mappings plus the anonymous .bss that follows them."""
    spans, last_end = [], None
    for m in rows:
        if m.path == core.path and m.inode == core.inode:
            last_end = m.end
            if m.mode.startswith('rw'):
                spans.append((m.start, m.end))
        elif last_end == m.start and not m.path and m.mode.startswith('rw'):
            spans.append((m.start, m.end))
            last_end = m.end
        else:
            last_end = None
    return spans


def _find_qwords(memory, spans, value):
    needle = struct.pack('<Q', value)
    for start, end in spans:
        data = memory.read(start, end - start)
        at = data.find(needle)
        while at >= 0:
            if at % 8 == 0:
                yield start + at
            at = data.find(needle, at + 1)


def _gba_iwram(name, rows, core, memory, ewram, blocks):
    """IWRAM (0x03000000, 32 KiB) for each GBA core, from that core's own memory layout."""
    if name == 'mgba':
        # mGBA allocates EWRAM and IWRAM as one block (GBAMemoryInit: iwram = &wram[SIZE_WORKING_RAM >> 2]).
        iwram = ewram + 0x40000
        if memory.readable(iwram, 0x8000, write=True):
            return iwram
    elif name in ('vbam', 'vba_next'):
        # VBA's memoryMap table: {uint8_t *address; uint32_t mask;}, entry 2 = EWRAM (mask 0x3FFFF), entry 3 = IWRAM.
        for at in _find_qwords(memory, _core_rw_spans(rows, core), ewram):
            if memory.u32(at + 8) == 0x3FFFF and memory.u32(at + 24) == 0x7FFF:
                iwram = memory.u64(at + 16)
                if memory.readable(iwram, 0x8000, write=True):
                    return iwram
    elif name == 'gpsp':
        # gpsp's memory_map_read[] has one pointer per 32 KiB page: EWRAM fills eight consecutive pages
        # (0x02000000-0x0203FFFF) and IWRAM's page (0x03000000) is 0x200 entries later, mirrored next to it.
        for at in _find_qwords(memory, _core_rw_spans(rows, core), ewram):
            if all(memory.u64(at + 8 * k) == ewram + 0x8000 * k for k in range(8)):
                iwram = memory.u64(at + 0x1000)
                if iwram and memory.u64(at + 0x1008) == iwram and memory.readable(iwram, 0x8000, write=True):
                    return iwram
    return None


def _mgba_platform(pid):
    """mGBA reports identical RAM sizes for GB and GBA, so the content file decides."""
    loaded = _history_content(pid)
    path = Path(loaded.partition('#')[2] or loaded) if loaded else content_path(pid)
    suffix = path.suffix.lower() if path else ''
    if suffix in ('.gba', '.agb'):
        return 'GBA'
    if suffix in ('.gb', '.gbc', '.sgb', '.cgb'):
        return 'GB'
    raise RetroArchError('Malory cannot tell whether mGBA is running a GB or a GBA game. Start the game from its '
                         'ROM file (not an archive) so RetroArch\'s command line names it')


def _layout(name, blocks, rows, core, memory, pid):
    system = blocks.get(MEMORY_SYSTEM)
    if name in UNSUPPORTED or name in UNSUPPORTED_DS:
        raise RetroArchError({**UNSUPPORTED, **UNSUPPORTED_DS}[name])
    if name in SNES_NO_MEMORY:
        raise RetroArchError(f'{name} does not expose console RAM. Use the Snes9x or Mesen-S core for SNES')
    if not system:
        raise RetroArchError(f'The {name} core reports no console RAM yet. Start a game, then bind again')
    pointer, size = system
    platform = _mgba_platform(pid) if name == 'mgba' else None

    if name in NES_CORES and size == 0x800:
        return Layout('NES', '6502 (2A03)', (Region('RAM', 0x0000, pointer, 0x800),))
    if name in SNES_CORES and size == 0x20000:
        return Layout('SNES', '65C816', (Region('WRAM', 0x7E0000, pointer, 0x20000),))
    if (name in GB_CORES or platform == 'GB') and size in (0x2000, 0x8000):
        # 32 KiB is Game Boy Color WRAM (bank 0 at C000, banks 1-7 switched in at D000); 8 KiB is the original GB.
        return Layout('GB', 'SM83', (Region('WRAM', 0xC000, pointer, size),))
    # mGBA reports 0x8000 for GBA system RAM, but the pointer is EWRAM (checked readable for 256 KiB below).
    if (name in GBA_CORES and size == 0x40000) or platform == 'GBA':
        iwram = _gba_iwram(name, rows, core, memory, pointer, blocks)
        regions = [Region('EWRAM', 0x02000000, pointer, 0x40000)]
        if iwram:
            regions.append(Region('IWRAM', 0x03000000, iwram, 0x8000))
        if not memory.readable(pointer, 0x40000):
            raise RetroArchError('GBA EWRAM is not readable')
        return Layout('GBA', 'ARM7TDMI', tuple(regions))
    if name in MD_CORES and size == 0x10000:
        return Layout('MD', '68000', (Region('RAM', 0xFF0000, pointer, 0x10000),), swap=2)
    if name in N64_CORES and size in (0x400000, 0x800000):
        # mupen64plus keeps RDRAM as host-order 32-bit words (as the standalone RMG target does)
        return Layout('N64', 'VR4300 (MIPS III)', (Region('RDRAM', 0x80000000, pointer, size),), swap=4)
    if name in DC_CORES and size == 0x1000000:
        # Dreamcast main RAM: 16 MiB at 0x0C000000, shown at its usual cached (P1) address 0x8C000000
        return Layout('DC', 'SH-4', (Region('RAM', 0x8C000000, pointer, size),))
    if name in PSP_CORES and size in (0x2000000, 0x4000000):
        # PPSSPP reports user RAM from 0x08000000 (32 MiB PSP-1000, 64 MiB PSP-2000+ memory layout)
        return Layout('PSP', 'Allegrex (MIPS32)', (Region('RAM', 0x08000000, pointer, size),))
    if name in PS1_CORES and size in (0x200000, 0x800000):
        # main RAM from 0x80000000 (KSEG0, the address games use); 8 MiB is the dev-board RAM option
        return Layout('PS1', 'R3000A (MIPS I)', (Region('RAM', 0x80000000, pointer, size),))
    if name in SATURN_CORES and size == 0x200000:
        # WorkRAM[]: low work RAM (1 MiB, 0x00200000) then high work RAM (1 MiB, 0x06000000, where games run)
        return Layout('SATURN', 'SH-2 (master)', (Region('High WRAM', 0x06000000, pointer + 0x100000, 0x100000),
                                                  Region('Low WRAM', 0x00200000, pointer, 0x100000)), swap=2)
    if name in DS_CORES and size in (0x400000, 0x1000000):
        return Layout('DS', 'ARM946E-S (ARM9)', (Region('Main RAM', 0x02000000, pointer, size),))
    if (name in SMS_CORES or name in MD_CORES) and size == 0x2000:
        return Layout('SMS', 'Z80', (Region('RAM', 0xC000, pointer, 0x2000),))
    raise RetroArchError(f'The {name} core is not supported yet (system RAM {size:#x} bytes)')


def _resolve(pid, rows, core, memory):
    name = core_name(core)
    return _layout(name, _libretro_blocks(pid, rows, core, memory), rows, core, memory, pid)


# ---------------------------------------------------------------------------------------------------------------
# snapshot order: scan space is guest RAM in console order; Mega Drive RAM is converted to big-endian guest bytes
# and reversed, so the little-endian native scanner compares 68000 values (and their order) correctly.

def _swap(data, unit):
    """Reverse every `unit`-byte word (host-order words <-> big-endian guest bytes)."""
    words = array.array('H' if unit == 2 else 'I', data)
    words.byteswap()
    return words.tobytes()


def _swap16(data):
    words = array.array('H', data)
    words.byteswap()
    return words.tobytes()


def _raw(memory, layout):
    return b''.join(memory.read(r.host, r.size) for r in layout.regions)


def scan_bytes(layout, raw):
    return _swap(raw, layout.swap)[::-1] if layout.swapped else raw


def guest_offset(layout, position, width):
    """Offset into guest RAM (console order) of a scan-space position."""
    return layout.size - position - width if layout.swapped else position


def address_text(layout, offset):
    if layout.system == 'GB' and offset >= 0x2000:
        return f'W{offset // 0x1000}:0x{0xD000 + offset % 0x1000:04X}'      # GBC WRAM banks 2-7
    for region in layout.regions:
        if offset < region.size:
            return f'0x{region.guest + offset:0{6 if region.guest > 0xFFFF else 4}X}'
        offset -= region.size
    raise RetroArchError('Address outside console RAM')


def parse_address(layout, text, width):
    """Console address -> offset into guest RAM. The whole value must lie in one region."""
    text = str(text).strip()
    if layout.system == 'GB' and text[:1] in 'Ww' and ':' in text:
        bank, _, rest = text[1:].partition(':')
        bank, value = int(bank), int(rest, 16)
        if layout.size == 0x8000 and 2 <= bank <= 7 and 0xD000 <= value and value + width <= 0xE000:
            return bank * 0x1000 + value - 0xD000
        raise RetroArchError(f'{text} is not in Game Boy Color WRAM')
    value = int(text, 16)
    base = 0
    for region in layout.regions:
        end = region.guest + (0x2000 if layout.system == 'GB' else region.size)
        if region.guest <= value and value + width <= end:
            return base + value - region.guest
        base += region.size
    raise RetroArchError(f'{text} is not in {layout.system} RAM')


# ---------------------------------------------------------------------------------------------------------------

def bind(pid, start):
    if not start or retroarch_start(pid) != start:
        raise RetroArchError('Choose a running RetroArch process')
    rows = _maps(pid)
    core = _core_mapping(rows)
    memory = _Memory(pid, rows)
    try:
        layout = _resolve(pid, rows, core, memory)
        if _resolve(pid, rows, core, memory) != layout or retroarch_start(pid) != start:
            raise RetroArchError('RetroArch game changed while binding')
    finally:
        memory.close()
    return Binding(pid, start, core, core_name(core), is_flatpak(pid), layout, content_signal(pid),
                   content_identity(pid, core))


def _checked(binding, writable=False):
    pid = binding.pid
    if retroarch_start(pid) != binding.start:
        raise RetroArchError('RetroArch exited or restarted. Bind it again.')
    if content_signal(pid) != binding.content:
        raise RetroArchError('RetroArch loaded a game since you selected it. Select it again in Find.')
    rows = _maps(pid)
    if binding.core not in rows:
        raise RetroArchError('RetroArch core changed. Bind the game again.')
    memory = _Memory(pid, rows, writable)
    try:
        if _resolve(pid, rows, binding.core, memory) != binding.layout:
            raise RetroArchError('RetroArch game changed. Bind the game again.')
    except Exception:
        memory.close()
        raise
    return memory


def snapshot(binding):
    memory = _checked(binding)
    try:
        return _raw(memory, binding.layout)
    finally:
        memory.close()


def write_value(binding, offset, width, value):
    """Write a console value (in the console's byte order) and verify it."""
    if not 0 <= value < 1 << (8 * width):
        raise RetroArchError(f'Enter a value that fits in {8 * width} bits')
    order = 'big' if binding.layout.swapped else 'little'
    memory = _checked(binding, writable=True)
    try:
        write_guest(memory, binding.layout, offset, value.to_bytes(width, order))
    finally:
        memory.close()


def _region_at(layout, offset, length):
    base = 0
    for region in layout.regions:
        if base <= offset < base + region.size:
            if offset + length > base + region.size:
                raise RetroArchError(f'The range crosses the end of {region.name}')
            return region, offset - base
        base += region.size
    raise RetroArchError('Address outside console RAM')


def read_guest(memory, layout, offset, length):
    """Bytes in console order (68000 RAM converted from host-order words)."""
    region, inner = _region_at(layout, offset, length)
    if not layout.swapped:
        return memory.read(region.host + inner, length)
    unit = layout.swap
    start, end = inner - inner % unit, -(-(inner + length) // unit) * unit
    words = _swap(memory.read(region.host + start, end - start), unit)
    return words[inner - start:inner - start + length]


def write_guest(memory, layout, offset, data):
    """Write console-order bytes. In a byte-swapped layout (MD words, N64 RDRAM) only the requested lanes are
    written: guest byte g of a `unit`-byte word lives at host byte g ^ (unit - 1), so the lanes of one word form one
    contiguous host run. The neighbouring bytes of the word are never read back and rewritten, so a value the game
    changes at the same time is not lost (alpha.45, QA finding 2)."""
    region, inner = _region_at(layout, offset, len(data))
    writes = []                                          # (host, payload)
    if layout.swapped:
        unit, pos = layout.swap, 0
        while pos < len(data):
            at = inner + pos
            lane = at % unit
            take = min(unit - lane, len(data) - pos)     # lanes lane .. lane+take-1 of this word
            word = at - lane
            host = region.host + word + (unit - 1 - (lane + take - 1))
            writes.append((host, bytes(reversed(data[pos:pos + take]))))
            pos += take
    else:
        writes.append((region.host + inner, bytes(data)))
    for host, payload in writes:
        if not memory.readable(host, len(payload), write=True):
            raise RetroArchError('Console RAM is not writable')
    for host, payload in writes:
        if os.pwrite(memory.fd, payload, host) != len(payload):
            raise RetroArchError('Could not write console RAM')
    for host, payload in writes:
        if memory.read(host, len(payload)) != payload:
            raise RetroArchError('Could not verify the write. The game may have overwritten the value.')


# ---------------------------------------------------------------------------------------------------------------
# content identity (alpha.45, QA findings 3 and 10)
#
# A new game on the same core can reuse the same RAM, so process + core + layout checks alone can miss a game
# change. RetroArch (stock, history list on by default) rewrites its content history playlist every time content is
# loaded, from the command line or its own menu, newest entry first. Its stat is the generation signal: when it
# changes, the binding is stale. The newest entry's path (when its core matches the loaded core) names the ROM, and
# a digest of that file keys saved patches, so two ROMs with the same name or the same bytes at one address never
# share a patch list. With the history list turned off, the command line is the fallback.

_HISTORY_PATHS = {}                                   # (pid, start) -> [candidate history files, as seen by RetroArch]
_HISTORY_CACHE = {}                                   # file -> ((mtime_ns, size), newest entry)


def _environ(pid):
    try:
        raw = Path(f'/proc/{pid}/environ').read_bytes()[:131072]
    except OSError:
        return {}
    out = {}
    for item in raw.split(b'\0'):
        key, sep, value = item.partition(b'=')
        if sep:
            out[os.fsdecode(key)] = os.fsdecode(value)
    return out


def _cfg_value(text, key):
    for line in text.splitlines():
        name, sep, value = line.partition('=')
        if sep and name.strip() == key:
            return value.strip().strip('"')
    return None


def _history_files(pid):
    key = (pid, retroarch_start(pid))
    if key in _HISTORY_PATHS:
        return _HISTORY_PATHS[key]
    env = _environ(pid)
    home = env.get('HOME', '')
    config = env.get('XDG_CONFIG_HOME') or (home + '/.config' if home else '')
    root = f'/proc/{pid}/root'
    files = []
    if config:
        cfgdir = config.rstrip('/') + '/retroarch'
        try:
            cfg = Path(root + cfgdir + '/retroarch.cfg').read_text(errors='replace')
        except OSError:
            cfg = ''
        if _cfg_value(cfg, 'history_list_enable') == 'false':
            _HISTORY_PATHS[key] = []
            return []
        playlists = _cfg_value(cfg, 'playlist_directory') or ''
        if playlists.startswith('~'):
            playlists = home + playlists[1:]
        if not playlists or playlists.startswith(':'):
            playlists = cfgdir + '/playlists'
        explicit = _cfg_value(cfg, 'content_history_path') or ''
        if explicit.startswith('~'):
            explicit = home + explicit[1:]
        for candidate in (explicit, playlists + '/builtin/content_history.lpl', playlists + '/content_history.lpl',
                          cfgdir + '/content_history.lpl'):
            if candidate and candidate.startswith('/') and candidate not in files:
                files.append(candidate)
    _HISTORY_PATHS[key] = [root + f for f in files]
    return _HISTORY_PATHS[key]


def _newest_entry(path, stamp):
    cached = _HISTORY_CACHE.get(path)
    if cached and cached[0] == stamp:
        return cached[1]
    entry = None
    try:
        text = Path(path).read_text(errors='replace')
        if text.lstrip().startswith('{'):
            import json
            items = json.loads(text).get('items') or []
            if items and isinstance(items[0], dict):
                entry = {'path': str(items[0].get('path') or ''), 'core': str(items[0].get('core_path') or '')}
        else:                                          # old six-line playlist format
            lines = text.splitlines()
            if len(lines) >= 3:
                entry = {'path': lines[0], 'core': lines[2]}
    except (OSError, ValueError, AttributeError):
        entry = None
    _HISTORY_CACHE[path] = (stamp, entry)
    return entry


def content_signal(pid):
    """(file, mtime_ns, size) of the history playlist RetroArch writes on each content load, or None."""
    best = None
    for path in _history_files(pid):
        try:
            st = os.stat(path)
        except OSError:
            continue
        if best is None or st.st_mtime_ns > best[1]:
            best = (path, st.st_mtime_ns, st.st_size)
    return best


def _history_content(pid, core=None):
    signal = content_signal(pid)
    if not signal:
        return None
    entry = _newest_entry(signal[0], signal[1:])
    if not entry or not entry['path']:
        return None
    if core is not None and entry['core'] and Path(entry['core']).name != Path(core.path).name:
        return None                                    # the newest history entry is for another core
    return entry['path']


def content_identity(pid, core=None):
    """Short digest of the loaded ROM file: size + first 1 MiB + last 64 KiB (+ archive member), or None."""
    import hashlib
    path = _history_content(pid, core) or (str(content_path(pid) or '') or None)
    if not path:
        return None
    file, _sep, member = path.partition('#')           # 'game.zip#game.sfc' is a member of an archive
    where = f'/proc/{pid}/root{file}' if file.startswith('/') else f'/proc/{pid}/cwd/{file}'
    try:
        with open(where, 'rb') as f:
            size = os.fstat(f.fileno()).st_size
            digest = hashlib.sha256(f'{size}:{member}'.encode())
            digest.update(f.read(1 << 20))
            if size > (1 << 20):
                f.seek(max(1 << 20, size - (1 << 16)))
                digest.update(f.read(1 << 16))
    except OSError:
        return None
    return digest.hexdigest()[:20]


def content_path(pid):
    """ROM path from RetroArch's command line (EmuDeck and Steam ROM Manager pass it as the last argument)."""
    try:
        args = Path(f'/proc/{pid}/cmdline').read_bytes()[:65536].split(b'\0')
    except OSError:
        return None
    for arg in reversed(args):
        path = Path(os.fsdecode(arg))
        if path.suffix.lower() in CONTENT_SUFFIXES and not path.name.endswith('_libretro.so'):
            return path
    return None


def content_title(pid):
    loaded = _history_content(pid)
    path = Path(loaded.partition('#')[2] or loaded) if loaded else content_path(pid)
    return ''.join(c for c in path.stem if c.isprintable()).strip()[:200] if path else ''


# ---------------------------------------------------------------------------------------------------------------

class RetroArch(ScanHistory):
    def __init__(self):
        self.lock = threading.RLock()
        self.bound = None
        self.title = ''
        self.session = Session()
        self.large_scan, self.large_type = None, None

    def _value(self, data, position, width):
        return int.from_bytes(data[position:position + width], 'little')

    def _rows(self, page=1, live=None):
        session, layout = self.session, self.bound.layout
        offsets = session.candidates or ()
        width = session.width
        pages = max(1, (len(offsets) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(1, int(page)), pages)
        data = session.previous if live is None else live
        rows = []
        for position in offsets[(page - 1) * PAGE_SIZE:page * PAGE_SIZE]:
            rows.append({'address': address_text(layout, guest_offset(layout, position, width)),
                         'value': self._value(data, position, width), 'bits': 8 * width})
        return {'count': len(offsets), 'page': page, 'pages': pages, 'round': session.round,
                'undo_depth': self.undo_depth(), 'rows': rows}

    def _game(self):
        b = self.bound
        name = self.title or f'{b.layout.system} game'
        # The Library key: one list per game (ROM name), shared by every core for that system.
        return {'name': name, 'title_id': f'{b.layout.system}:{self.title or b.core_name}',
                'system': b.layout.system, 'core': b.core_name, 'cpu': b.layout.cpu,
                'regions': [{'name': r.name, 'start': f'0x{r.guest:X}', 'size': r.size} for r in b.layout.regions],
                'flatpak': b.flatpak}

    def _game_token(self):
        b = self.bound
        return game_token(b.pid, b.start, b.core.path if b.core else None, b.content, b.content_id)

    def request(self, action, args):
        with self.lock:
            try:
                return {'ok': True, 'result': self._perform(action, args)}
            except (OSError, BridgeError, ValueError, TypeError, KeyError, PcScanError) as exc:
                return {'ok': False, 'error': str(exc)}

    def _processes(self):
        found = []
        for p in Path('/proc').iterdir():
            if not p.name.isdecimal() or not retroarch_start(int(p.name)):
                continue
            pid = int(p.name)
            entry = {'pid': pid, 'name': 'RetroArch'}
            try:
                core = core_name(_core_mapping(_maps(pid)))
                entry['name'] = f'RetroArch · {core}'
                title = content_title(pid)
                if title:
                    entry['game'] = {'name': title}
            except (OSError, ValueError):
                entry['name'] = 'RetroArch (no game loaded)'
            found.append(entry)
        return found

    # ---- large RAM (N64): PcScan over the region, same engine and address rules as the standalone N64 target
    def _large(self, action, args):
        from malory_rmg import N64Scan
        layout = self.bound.layout
        region = layout.regions[0]
        if action in ('first',):
            if self.large_scan:
                self.large_scan.close()
                self.large_scan = None
            bits = int(args.get('bits', 32))
            type_id = {8: 1, 16: 2, 32: 3}.get(bits)
            if type_id is None:
                raise RetroArchError('Choose 8, 16 or 32 bits')
            library = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'azahar-scan.so')
            if layout.system == 'SATURN':
                scan = SaturnScan(library, self.bound.pid, layout)
            elif layout.system == 'N64':
                scan = N64Scan(library, self.bound.pid, region.host, region.size, 'words', modes=('exact', 'unknown'),
                               snapshot_limit=1 << 30)
            else:                                              # little-endian guest RAM: rows show guest addresses
                from malory_pc_scan import PcScan
                scan = PcScan(library, self.bound.pid, regions=[(region.host, region.host + region.size)],
                              address_base=region.host - region.guest, modes=('exact', 'unknown'),
                              snapshot_limit=1 << 30)
            try:
                scan.first(type_id, args.get('mode', 'exact'), args.get('value'))
            except Exception:
                scan.close()
                raise
            self.large_scan, self.large_type = scan, type_id
            return scan.page(1)
        scan = self.large_scan
        if scan is None:
            raise RetroArchError('Run a first scan')
        if action == 'next':
            scan.next(args.get('mode', 'exact'), args.get('value'))
            return scan.page(1)
        if action == 'undo':
            scan.undo()
            return scan.page(args.get('page', 1))
        if action == 'page':
            return scan.page(args.get('page', 1))
        if action == 'edit':
            scan.edit(args['address'], args['value'], self.large_type)
            return {'written': args['address']}
        raise RetroArchError('Unsupported RetroArch scan action')

    def _perform(self, action, args):
        if action == 'processes':
            return {'processes': self._processes()}
        if action == 'select-process':
            pid = int(args['pid'])
            self.bound = bind(pid, retroarch_start(pid))
            self.title = content_title(pid)
            self.session = Session()
            if self.large_scan:
                self.large_scan.close()
            self.large_scan = None
            return {'selected': pid}
        if action == 'reset':
            self.session = Session()
            if self.large_scan:
                self.large_scan.close()
                self.large_scan = None
            return self._rows() if self.bound else {'count': 0, 'rows': []}
        if not self.bound:
            raise RetroArchError('Bind RetroArch in Find first')
        layout = self.bound.layout
        if action == 'poke':
            # Value keeper (Freeze / Library): `value` is the number, written in the console's byte order.
            width = int(args.get('bits', 8)) // 8
            if width not in (1, 2, 4, 8):
                raise RetroArchError('Unsupported value width')
            write_value(self.bound, parse_address(layout, args['address'], width), width, int(args['value']))
            return {'written': args['address']}
        if action == 'browser-read':
            length = args.get('length', 128)
            if not isinstance(length, int) or not 1 <= length <= 128:
                raise RetroArchError('Memory pages are limited to 128 bytes')
            offset = parse_address(layout, args.get('address'), 1)
            region, inner = _region_at(layout, offset, 1)
            length = min(length, region.size - inner)
            memory = _checked(self.bound)
            try:
                data = read_guest(memory, layout, offset, length)
            finally:
                memory.close()
            return {'pid': self.bound.pid, 'starttime': self.bound.start,
                    'address': address_text(layout, offset), 'length': length, 'bytes': list(data),
                    'region': f'{layout.system} {region.name}', 'permissions': 'rw-',
                    'game': self._game_token()}
        if action == 'browser-write':
            if str(args.get('starttime') or '') != self.bound.start:
                raise RetroArchError('RetroArch restarted; refresh before editing')
            require(args, self._game_token(), RetroArchError)
            try:
                expected = bytes.fromhex(args.get('expected_hex', ''))
                replacement = bytes.fromhex(args.get('new_hex', ''))
            except (TypeError, ValueError) as exc:
                raise RetroArchError('Bytes must be hexadecimal') from exc
            if not expected or len(expected) != len(replacement) or len(replacement) > 8:
                raise RetroArchError('Original and replacement must contain the same 1–8 bytes')
            offset = parse_address(layout, args.get('address'), len(replacement))
            memory = _checked(self.bound, writable=True)
            try:
                if read_guest(memory, layout, offset, len(expected)) != expected:
                    raise RetroArchError('Original bytes changed; edit refused. Refresh before trying again')
                write_guest(memory, layout, offset, replacement)
            finally:
                memory.close()
            return {'pid': self.bound.pid, 'starttime': self.bound.start, 'address': address_text(layout, offset),
                    'before': expected.hex().upper(), 'after': replacement.hex().upper(),
                    'length': len(replacement), 'verified': True}
        if action == 'edit' and layout.system in LARGE_SYSTEMS:
            _checked(self.bound).close()
            return self._large(action, args)
        if action == 'edit':
            width = int(args.get('bits', 8)) // 8
            if width not in (1, 2, 4):
                raise RetroArchError('RetroArch Find edits 8, 16 or 32-bit values')
            offset = parse_address(layout, args['address'], width)
            position = layout.size - offset - width if layout.swapped else offset
            if self.session.width != width or position not in (self.session.candidates or ()):
                raise RetroArchError('Select a current scan result')
            write_value(self.bound, offset, width, parse_int(args['value']))
            return {'written': args['address']}
        if layout.system in LARGE_SYSTEMS and action in ('first', 'next', 'undo', 'page', 'edit'):
            _checked(self.bound).close()                      # same process, core and game as when bound
            return self._large(action, args)
        if action not in ('status', 'page', 'undo', 'first', 'next'):
            raise RetroArchError('Unsupported RetroArch scan action')
        if action == 'status' and layout.system in LARGE_SYSTEMS:
            _checked(self.bound).close()
            return {**(self.large_scan.page(1) if self.large_scan else
                       {'count': 0, 'page': 1, 'pages': 1, 'round': 0, 'undo_depth': 0, 'rows': []}),
                    'game': self._game()}
        live = scan_bytes(layout, snapshot(self.bound))
        if action == 'status':
            return {**(self._rows(live=live) if self.session.candidates is not None else
                       {'count': 0, 'page': 1, 'pages': 1, 'round': 0, 'undo_depth': 0, 'rows': []}),
                    'game': self._game()}
        if action in ('page', 'undo'):
            if action == 'undo':
                self._undo_session()
            return self._rows(args.get('page', 1), live)
        bits = int(args.get('bits', 8))
        if bits not in (8, 16, 32):
            raise RetroArchError('RetroArch Find supports 8, 16 and 32-bit values')
        width = bits // 8
        mode = args.get('mode', 'exact')
        allowed = ('exact', 'unknown') if action == 'first' else ('exact', 'changed', 'unchanged', 'increased',
                                                                   'decreased')
        if mode not in allowed:
            raise RetroArchError('Unsupported scan mode')
        value = parse_int(args.get('value', '')) if mode == 'exact' else 0
        if not 0 <= value < 1 << bits:
            raise RetroArchError(f'Enter a value that fits in {bits} bits')
        old = self.session
        if action == 'next':
            if old.candidates is None:
                raise RetroArchError('Run a first scan')
            if old.width != width:
                raise RetroArchError(f'This scan uses {8 * old.width}-bit values; start a new scan to change it')
        padding = bytes(HELPER_SIZE - len(live))
        previous = old.previous + padding if action == 'next' else None
        candidates = old.candidates if action == 'next' else None
        hits = array.array('I') if candidates is not None and not candidates else scan_native(
            action, bits, mode, value, live + padding, previous, candidates)
        if action == 'first':
            limit = len(live) - width
            hits = array.array('I', (p for p in hits if p <= limit and self._one_region(p, width)))
        self.session = Session(width=width, candidates=hits, previous=live,
                               round=1 if action == 'first' else old.round + 1)
        return self._rows()

    def _one_region(self, position, width):
        """A value must not straddle EWRAM/IWRAM (the scan space joins them)."""
        layout = self.bound.layout
        if len(layout.regions) == 1:
            return True
        offset = guest_offset(layout, position, width)
        for region in layout.regions:
            if offset < region.size:
                return offset + width <= region.size
            offset -= region.size
        return False
