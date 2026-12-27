"""Experimental, read-only discovery and verified GBA RAM editing for standalone VBA-M.

VBA-M's gbaGlobals.cpp defines distinct g_rom, g_rom2, g_internalRAM,
g_workRAM and g_paletteRAM pointers. It allocates EWRAM and IWRAM separately,
so mGBA's contiguous-memory layout must not be assumed.

Only a validated ROM and nearby pointer cluster can enable writes.
Unsupported builds fail closed with a diagnostic; no blind RAM edits.
"""
from __future__ import annotations
from dataclasses import dataclass
import os
import struct
import hashlib
from malory_mgba_direct import (Map, maps_for, read_process, write_process,
    start_time, DirectUnavailable)
from malory_mgba_rom import (inspect_rom_header, rom_game_info, locate_rom_headers,
    _candidate_map_order, _read_chunks, RomDiscoveryError)

EWRAM = 0x40000
IWRAM = 0x8000
HEADER_SIZE = 0xC0
ALLOWED_EXE = {'visualboyadvance-m', 'visualboyadvance', 'visualboyadvance-m-qt',
               'visualboyadvance-m-sdl', 'vbam', 'vbam-qt', 'vbam-sdl'}
SCAN_BUDGET = 192 * 1024 * 1024

class VbamUnavailable(DirectUnavailable):
    pass


def running_vbam():
    result = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            exe = os.path.basename(os.readlink(f'/proc/{pid}/exe')).lower().removesuffix(' (deleted)')
            if exe in ALLOWED_EXE:
                result.append((pid, start_time(pid)))
        except (OSError, ValueError):
            continue
    return sorted(result)


def running_vbam_details():
    return [{'pid': p, 'name': f'VBA-M · PID {p}'} for p, _ in running_vbam()]


@dataclass(frozen=True)
class VbamMapping:
    rom: int
    rom_identity: str
    title: str
    iram: int
    wram: int
    pointer_slot: int
    layout: str = "globals"



# VBA-M's native memoryMap table is a second, ROM-header-independent signature.
# In gba.cpp CPUReset(): map[2] = EWRAM, map[3] = IWRAM, maps[8-10,12]
# all reference the same ROM. SetMapMasks() assigns stable GBA region masks.
# memoryMap is 16 bytes on 64-bit release builds; debugger-enabled builds
# add pointer fields and normally make the stride 48 bytes. Never assume a
# fixed host address or that ROM hacks have an untouched cartridge header.
MAP_MASKS = {0: 0x3FFF, 1: 0, 2: 0x3FFFF, 3: 0x7FFF,
             4: 0x3FF, 5: 0x3FF, 6: 0x1FFFF, 7: 0x3FF,
             8: 0x1FFFFFF, 9: 0x1FFFFFF, 10: 0x1FFFFFF,
             11: 0, 12: 0x1FFFFFF, 13: 0}
MAP_STRIDES = (16, 48)
MAP_BUDGET = 256 * 1024 * 1024


def _writable_region(maps, addr, length):
    return (addr > 0 and any(m.perms.startswith('rw') and
            m.start <= addr and addr + length <= m.end for m in maps))


def _readable_region(maps, addr, length):
    return (addr > 0 and any(m.perms.startswith('r') and
            m.start <= addr and addr + length <= m.end for m in maps))


def _map_table_fields(raw, stride):
    if len(raw) < stride * 14:
        return None
    fields = [struct.unpack_from('<QI', raw, i * stride) for i in range(14)]
    if any(fields[i][1] != mask for i, mask in MAP_MASKS.items()):
        return None
    # 8, 9, 10 and 12 are different GBA ROM mirrors of ONE ROM buffer.
    rom = fields[8][0]
    if not rom or any(fields[i][0] != rom for i in (9, 10, 12)):
        return None
    return fields


def _check_map_table(pid, maps, read_fn, table, stride, *, expected=None):
    """Read and validate the WHOLE signature; never accept a lone string/mask."""
    fields = _map_table_fields(read_fn(pid, table, stride * 14), stride)
    if not fields:
        raise VbamUnavailable('VBA-M memoryMap signature changed')
    wram, iram, rom = fields[2][0], fields[3][0], fields[8][0]
    if expected and (wram, iram, rom) != expected:
        raise VbamUnavailable('VBA-M memoryMap pointers changed')
    bounds = ((wram, EWRAM), (iram, IWRAM),
              (fields[4][0], 0x400), (fields[5][0], 0x400),
              (fields[6][0], 0x20000), (fields[7][0], 0x400))
    if any(not _writable_region(maps, base, size) for base, size in bounds):
        raise VbamUnavailable('VBA-M memoryMap region bounds are invalid')
    if not _readable_region(maps, rom, HEADER_SIZE):
        raise VbamUnavailable('VBA-M ROM mapping is not readable')
    bases = [x[0] for x in bounds]
    if len(set(bases)) != len(bases) or any(base & 7 for base in bases):
        raise VbamUnavailable('VBA-M memoryMap regions are aliased or unaligned')
    if (wram < iram + IWRAM and iram < wram + EWRAM):
        raise VbamUnavailable('VBA-M EWRAM/IWRAM overlap')
    for base, size in ((wram, EWRAM), (iram, IWRAM)):
        if len(read_fn(pid, base, size)) != size:
            raise VbamUnavailable('Short VBA-M GBA RAM read')
    sample = read_fn(pid, rom, HEADER_SIZE)
    if len(sample) != HEADER_SIZE:
        raise VbamUnavailable('Short VBA-M ROM read')
    return wram, iram, rom, sample


def locate_vbam_map_ram(pid, maps, read_fn=read_process, *, budget=MAP_BUDGET):
    """Find VBA-M RAM by its static GBA region mask table, not ROM strings.

    Scans writable ELF .data first, then heap, then remaining RW VMAs.
    Requires 14 coherent entries, ROM mirrors, and 6 separate valid banks.
    """
    readable = [m for m in maps if m.perms.startswith('rw') and m.size >= 14 * 16]
    def rank(m):
        # Static map[] is usually in the writable data area of the executable
        # or libvbam core, not in its large anonymous ROM / texture memory.
        file_backed = m.name.startswith('/') and not m.name.startswith('/dev/')
        return (0 if file_backed else 1 if m.name == '[heap]' else
                2 if m.size <= (8 << 20) else 3, m.size)
    readable.sort(key=rank)
    candidates = {}
    # 0x3FFFF appears as the EWRAM region mask in entry 2.
    token = struct.pack('<I', MAP_MASKS[2])
    for addr, data in _read_chunks(pid, readable, read_fn, budget, overlap=14*48):
        pos = data.find(token)
        while pos != -1:
            abspos = addr + pos
            for stride in MAP_STRIDES:
                start = abspos - (2*stride + 8)
                if start <= 0 or start % 8:
                    continue
                if not any(m.start <= start and start+stride*14 <= m.end for m in readable):
                    continue
                try:
                    wram, iram, rom, sample = _check_map_table(pid, maps, read_fn, start, stride)
                except (OSError, ValueError, DirectUnavailable):
                    continue
                validated = inspect_rom_header(sample)
                if validated:
                    identity, title = validated
                else:
                    # ROM hacks can modify the header. Hash the actual header
                    # to detect a game change even when the console checksum
                    # is absent or deliberately nonstandard.
                    identity = 'MAP'+hashlib.sha256(sample).hexdigest()[:16]
                    title_raw = sample[0xA0:0xAC].split(b'\0', 1)[0]
                    title = (title_raw.decode('ascii', 'replace')
                             if title_raw and all(32 <= c < 127 for c in title_raw)
                             else 'GBA game')
                candidates[(wram, iram, rom)] = VbamMapping(
                    rom, identity, title, iram, wram, start, f'map:{stride}')
            pos = data.find(token, pos+4)
    if len(candidates) != 1:
        if not candidates:
            raise VbamUnavailable('No validated VBA-M GBA memoryMap table found '
                                  '(ROM header not required; may be unsupported build or unreadable data)')
        raise VbamUnavailable(f'{len(candidates)} possible VBA-M memoryMap tables; refusing ambiguous writes')
    return next(iter(candidates.values()))


def _locate_vbam_globals_ram(pid, maps, read_fn=read_process, *, budget=SCAN_BUDGET):
    """Match VBA-M's ROM and two *separate* RAM globals on x86_64.

    Expected source declaration layout: g_bios, g_rom, g_rom2, g_internalRAM,
    g_workRAM, g_paletteRAM. The matching ROM pointer must be at slot 1 and
    IWRAM/EWRAM at slots 3/4 in the same 6-pointer sequence. ABI/linker layouts
    can differ, in which case we deliberately fail rather than guessing.
    """
    headers = locate_rom_headers(pid, maps, read_fn)
    if not headers:
        raise VbamUnavailable('No validated GBA ROM header found inside VBA-M')
    rw = [m for m in maps if m.perms.startswith('rw')]
    def contains(addr, length):
        return addr > 0 and any(m.start <= addr and addr + length <= m.end for m in rw)
    tokens = {struct.pack('<Q', a): (a, identity[0], identity[1])
              for a, identity in headers.items()}
    results = {}
    for addr, data in _read_chunks(pid, _candidate_map_order(maps), read_fn, budget):
        for token, (rom, rom_id, title) in tokens.items():
            pos = 0
            while True:
                pos = data.find(token, pos)
                if pos < 0:
                    break
                pos += 1
                # Slot 1 = g_rom; slot 3 = g_internalRAM; slot 4 = g_workRAM.
                ref_pos = pos - 1
                if ref_pos < 8 or ref_pos + 32 > len(data) or (addr + ref_pos) % 8:
                    continue
                try:
                    bios, rom_pointer, rom2, iram, wram, palette = struct.unpack_from('<6Q', data, ref_pos - 8)
                except struct.error:
                    continue
                if rom_pointer != rom or not contains(wram, EWRAM) or not contains(iram, IWRAM):
                    continue
                if wram == iram or not (wram % 8 == iram % 8 == 0):
                    continue
                # Separate regions cannot overlap, though allocator VMAs may.
                if wram < iram + IWRAM and iram < wram + EWRAM:
                    continue
                try:
                    if inspect_rom_header(read_fn(pid, rom, HEADER_SIZE)) != (rom_id, title):
                        continue
                    if len(read_fn(pid, wram, EWRAM)) != EWRAM or len(read_fn(pid, iram, IWRAM)) != IWRAM:
                        continue
                except (OSError, DirectUnavailable, ValueError):
                    continue
                slot_addr = addr + ref_pos
                result = VbamMapping(rom, rom_id, title, iram, wram, slot_addr)
                results[(rom, iram, wram)] = result
    if not results:
        raise VbamUnavailable(f'Found {len(headers)} valid ROM header(s), but no matching '
            'VBA-M g_rom/g_internalRAM/g_workRAM pointer cluster. '
            'This build may use a different pointer layout or inaccessible mappings.')
    if len(results) != 1:
        raise VbamUnavailable(f'{len(results)} possible VBA-M RAM mappings; refusing ambiguous writes')
    return next(iter(results.values()))


def locate_vbam_ram(pid, maps, read_fn=read_process, *, budget=SCAN_BUDGET):
    # Do the tightly constrained native table first. It is independent of
    # Nintendo logos, text strings and game-specific cartridge checksums.
    try:
        return locate_vbam_map_ram(pid, maps, read_fn)
    except (OSError, ValueError, DirectUnavailable) as map_error:
        try:
            return _locate_vbam_globals_ram(pid, maps, read_fn, budget=budget)
        except (OSError, ValueError, DirectUnavailable, RomDiscoveryError) as globals_error:
            raise VbamUnavailable(f'VBA-M table: {map_error}; ROM-pointer fallback: {globals_error}') from globals_error


class VbamBridge:
    def __init__(self, selected=None):
        self.selected = selected
        self.pid = None
        self.started = None
        self.mapping = None
        self.transport = 'Native VisualBoyAdvance-M (no script)'

    def __enter__(self):
        games = running_vbam()
        if not games:
            raise VbamUnavailable('No standalone VisualBoyAdvance-M executable detected')
        if self.selected is not None:
            if self.selected not in games:
                raise VbamUnavailable('Selected VBA-M process has exited or restarted. Refresh PIDs.')
            games = [self.selected]
        valid, errors = [], []
        for pid, started in games:
            try:
                found = locate_vbam_ram(pid, maps_for(pid))
                if start_time(pid) != started:
                    raise VbamUnavailable('Emulator PID restarted during RAM discovery')
                valid.append((pid, started, found))
            except (OSError, ValueError, DirectUnavailable) as exc:
                errors.append(f'PID {pid}: {str(exc)[:220]}')
        if len(valid) != 1:
            if len(valid) > 1:
                raise VbamUnavailable('Multiple VBA-M games found; select a PID: '+', '.join(str(x[0]) for x in valid))
            raise VbamUnavailable('No verified VBA-M GBA RAM: '+'; '.join(errors)[:600])
        self.pid, self.started, self.mapping = valid[0]
        return self

    def __exit__(self, *args):
        return False

    def _check(self):
        if start_time(self.pid) != self.started:
            raise VbamUnavailable('VBA-M PID restarted; reconnect before editing')
        m = self.mapping
        maps = maps_for(self.pid)
        if m.layout.startswith('map:'):
            stride = int(m.layout.partition(':')[2])
            wram, iram, rom, sample = _check_map_table(
                self.pid, maps, read_process, m.pointer_slot, stride,
                expected=(m.wram, m.iram, m.rom))
            header = inspect_rom_header(sample)
            current_id = header[0] if header else 'MAP'+hashlib.sha256(sample).hexdigest()[:16]
            if current_id != m.rom_identity:
                raise VbamUnavailable('VBA-M GBA ROM contents changed; reconnect')
        else:
            if inspect_rom_header(read_process(self.pid, m.rom, HEADER_SIZE)) != (m.rom_identity, m.title):
                raise VbamUnavailable('VBA-M game or ROM mapping changed; reconnect')
            # Verify the live pointer cluster before EVERY read and write.
            p = struct.unpack('<4Q', read_process(self.pid, m.pointer_slot, 32))
            if p[0] != m.rom or p[2] != m.iram or p[3] != m.wram:
                raise VbamUnavailable('VBA-M RAM pointers changed; reconnect before editing')
        for base, length in ((m.wram, EWRAM), (m.iram, IWRAM)):
            if not any(x.perms.startswith('rw') and x.start <= base and base + length <= x.end for x in maps):
                raise VbamUnavailable('VBA-M RAM region unmapped; reconnect')

    def identity(self):
        self._check()
        m = self.mapping
        return (f'VBAM{self.pid}T{self.started}W{m.wram:X}I{m.iram:X}R{m.rom_identity}',
                f'VBA-M PID {self.pid} · {m.title}')

    def game_info(self):
        try:
            return rom_game_info(read_process(self.pid, self.mapping.rom, HEADER_SIZE))
        except (OSError, ValueError, DirectUnavailable):
            return None

    def snapshot(self):
        self._check()
        # Preserve mGBA's unified scanner input layout: EWRAM then IWRAM.
        return read_process(self.pid, self.mapping.wram, EWRAM) + read_process(self.pid, self.mapping.iram, IWRAM)

    def probe(self):
        self._check()
        snap = self.snapshot()
        for bank, base, start in ((EWRAM, self.mapping.wram, 0), (IWRAM, self.mapping.iram, EWRAM)):
            for offset in (0, 0x123, 0x1000):
                if read_process(self.pid, base+offset, 1) != snap[start+offset:start+offset+1]:
                    raise VbamUnavailable('RAM changed during probe; pause game and retry')
        return 6

    def write(self, address, bits, value):
        self._check()
        if bits not in (8, 16, 32) or not isinstance(value, int) or not 0 <= value < (1 << bits):
            raise ValueError('Invalid unsigned GBA value')
        size = bits // 8
        if 0x02000000 <= address and address+size <= 0x02040000:
            base, offset = self.mapping.wram, address-0x02000000
        elif 0x03000000 <= address and address+size <= 0x03008000:
            base, offset = self.mapping.iram, address-0x03000000
        else:
            raise ValueError('Address outside VBA-M EWRAM/IWRAM')
        if offset % size:
            raise ValueError('Unaligned GBA value write')
        data = value.to_bytes(size, 'little')
        write_process(self.pid, base + offset, data)
        if read_process(self.pid, base + offset, size) != data:
            raise VbamUnavailable('VBA-M write did not verify')
