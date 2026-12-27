"""ROM-anchored native RAM discovery for standalone mGBA on 64-bit Linux.

Only accepts an actual GBAMemory-compatible pointer quartet whose rom member
points at a validated GBA header and whose wram/iwram pair references a writable
288-KiB allocation. No signature by itself authorizes a memory edit.
"""
from __future__ import annotations
import hashlib
import struct
from dataclasses import dataclass

EWRAM = 0x40000
TOTAL_RAM = 0x48000
ROM_PREFIX = bytes.fromhex('24 FF AE 51 69 9A A2 21 3D 84 82 0A 84 E4 09 AD')
ROM_HEADER_SIZE = 0xC0
ROM_BUDGET = 256 * 1024 * 1024
STRUCT_BUDGET = 256 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024

class RomDiscoveryError(Exception):
    pass

@dataclass(frozen=True)
class RomRamMapping:
    ram_base: int
    rom_base: int
    rom_id: str
    title: str


def inspect_rom_header(buf):
    """Return a small identity for a well-formed GBA cartridge header."""
    if len(buf) < ROM_HEADER_SIZE or buf[4:20] != ROM_PREFIX:
        return None
    if buf[0xB2] != 0x96:
        return None
    # GBA header complement over 0xA0..0xBC inclusive (including version).
    if (sum(buf[0xA0:0xBD]) + 0x19 + buf[0xBD]) & 0xff:
        return None
    title = buf[0xA0:0xAC].split(b'\0', 1)[0]
    code = buf[0xAC:0xB0]
    if not title or any(c < 0x20 or c > 0x7e for c in title):
        return None
    if any(not (48 <= c <= 57 or 65 <= c <= 90) for c in code):
        return None
    return hashlib.sha256(buf[:0xBE]).hexdigest()[:16], title.decode('ascii', 'replace')


def rom_game_info(buf):
    """Cartridge title/code from a validated live GBA header, never a PID label."""
    identity = inspect_rom_header(buf)
    if not identity:
        return None
    return {'name': identity[1], 'product_code': bytes(buf[0xAC:0xB0]).decode('ascii'),
            'rom_id': identity[0], 'version': f'Rev {buf[0xBC]}'}


def _regions(maps, predicate):
    return [m for m in maps if predicate(m)]


def _read_chunks(pid, regions, read_fn, byte_budget, *, overlap=32):
    """Read bounded ranges, allowing pointers/signatures to cross chunk boundaries."""
    total = 0
    for m in regions:
        if total >= byte_budget:
            break
        # A fair per-map cap prevents giant Qt/JIT mappings starving everything.
        limit = min(m.size, 64 * 1024 * 1024, byte_budget - total)
        pos = 0
        while pos < limit:
            width = min(CHUNK_SIZE, limit - pos)
            if width <= overlap:
                break
            try:
                data = read_fn(pid, m.start + pos, width)
                if len(data) != width:
                    raise OSError('short read')
            except Exception:  # A bad VMA must not invalidate healthy ones.
                pos += width
                continue
            total += width
            yield (m.start + pos, data)
            pos += width - overlap if width < limit - pos else width


def _candidate_map_order(maps, *, for_rom=False):
    def eligible(m):
        if m.size < ROM_HEADER_SIZE or not m.perms.startswith('r'):
            return False
        if '[stack' in m.name or '[vvar' in m.name or '[vdso' in m.name:
            return False
        return True
    regions = _regions(maps, eligible)
    def priority(m):
        anon = not m.name or m.name.startswith(('[heap]', '[anon:', '/memfd:'))
        gba_file = m.name.lower().endswith(('.gba', '.agb', '.bin'))
        moderate = 0x100000 <= m.size <= 64 * 1024 * 1024
        if for_rom:
            return (0 if gba_file else 1 if moderate and anon else 2 if moderate else 3, m.size)
        writable = m.perms.startswith('rw')
        return (0 if writable and m.name == '[heap]' else 1 if writable and anon else 2 if writable else 3, m.size)
    return sorted(regions, key=priority)


def locate_rom_headers(pid, maps, read_fn, budget=ROM_BUDGET):
    """Find bounded, validated cartridge headers. No address guessing."""
    hits = {}
    ordered = _candidate_map_order(maps, for_rom=True)
    # Most mGBA ROM images are mapped at the start of their own VMA. Probe
    # those addresses first; this avoids searching enormous Qt allocations.
    for m in ordered:
        try:
            header = read_fn(pid, m.start, ROM_HEADER_SIZE)
            identity = inspect_rom_header(header)
            if identity:
                hits[m.start] = identity
        except Exception:
            continue
    if hits:
        return hits
    for start, data in _read_chunks(pid, ordered, read_fn, budget):
        off = 0
        while True:
            at = data.find(ROM_PREFIX, off)
            if at < 0:
                break
            base = start + at - 4
            off = at + len(ROM_PREFIX)
            if base < 0 or base & 3:
                continue
            if len(hits) >= 32:
                raise RomDiscoveryError('More than 32 ROM signatures found; ambiguous process memory')
            try:
                header = read_fn(pid, base, ROM_HEADER_SIZE)
            except Exception:
                continue
            identity = inspect_rom_header(header)
            if identity:
                hits[base] = identity
    return hits


def locate_native_ram(pid, maps, read_fn, rom_budget=ROM_BUDGET, struct_budget=STRUCT_BUDGET):
    """Locate GBAMemory via a validated ROM header and 4 pointer fields.

    Structure prefix on x86_64: [BIOS*, WRAM*, IWRAM*, ROM*]. The ROM pointer
    must reference a validated header; writable WRAM and IWRAM must be contiguous.
    """
    headers = locate_rom_headers(pid, maps, read_fn, budget=rom_budget)
    if not headers:
        raise RomDiscoveryError('No validated cartridge ROM header in readable mGBA mappings; ' 
                                'may be a different core, mapping, or insufficient read coverage')
    rw = [m for m in maps if m.perms.startswith('rw') and m.size >= TOTAL_RAM]
    def writable(base):
        return any(m.start <= base and base + TOTAL_RAM <= m.end for m in rw)
    # For each candidate ROM base, its encoded address is the fastest possible
    # discriminator; only then inspect the three pointers before it.
    encoded = {struct.pack('<Q', a): (a, *identity) for a, identity in headers.items()}
    results = {}
    for start, data in _read_chunks(pid, _candidate_map_order(maps), read_fn, struct_budget):
        for token, (rom_base, rom_id, title) in encoded.items():
            offset = 0
            while True:
                pos = data.find(token, offset)
                if pos < 0:
                    break
                offset = pos + 8
                if pos < 24 or (start + pos) & 7:
                    continue
                bios, wram, iwram, rom = struct.unpack_from('<QQQQ', data, pos - 24)
                if rom != rom_base or iwram != wram + EWRAM or wram & 4095:
                    continue
                if not writable(wram):
                    continue
                # Validate entire target block is accessible before enabling writes.
                try:
                    if len(read_fn(pid, wram, TOTAL_RAM)) != TOTAL_RAM:
                        continue
                    live_header = read_fn(pid, rom_base, ROM_HEADER_SIZE)
                    if inspect_rom_header(live_header) != (rom_id, title):
                        continue
                except Exception:
                    continue
                results[(wram, rom_base)] = RomRamMapping(wram, rom_base, rom_id, title)
    if len(results) != 1:
        if not results:
            raise RomDiscoveryError(f'Validated {len(headers)} ROM header(s), but no matching ' 
                                    'GBAMemory structure and contiguous EWRAM/IWRAM pointers. ' 
                                    'Possible unsupported mGBA build or limited process access')
        raise RomDiscoveryError(f'Validated {len(results)} different ROM/RAM pairs; ' 
                                'refusing ambiguous native memory access')
    return next(iter(results.values()))
