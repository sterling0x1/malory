"""Malory N64 adapter for RMG (Rosalie's Mupen GUI, the mupen64plus core). GPL-3.0-or-later.

Stock RMG only (Flatpak com.github.Rosalie241.RMG, AppImage or distro build). Nothing is injected and RMG has no
debugger: Malory finds N64 RAM in RMG's process memory and reads / writes it with process_vm_readv / writev.
RetroArch with the Mupen64Plus-Next core is detected too (same core); it is untested.

How N64 RAM looks inside mupen64plus (lab model: tests/fixtures/n64/fake_rmg.c; NOT yet confirmed on a Deck):
  * RDRAM (4 MiB, 8 MiB with the Expansion Pak) is an array of host-native 32-bit words holding the big-endian N64
    words. A 32-bit value at N64 address A is the little-endian word at offset A; an N64 byte at A sits at A ^ 3 and
    an N64 halfword at A ^ 2. Scans, edits, Keep and Memory all translate addresses this way. 64-bit values would
    come out with their halves swapped, so they are not offered yet.
  * The boot code leaves fixed values at 0x80000300: osTvType, osRomType, osRomBase (0xB0000000), osResetType,
    osCicId, osVersion, osMemSize (0x400000 or 0x800000). That fingerprint finds RDRAM and its size. Copies that
    never change (a savestate buffer) are told apart by watching which candidate changes; still ambiguous = refuse.
  * The cartridge ROM sits in memory in the same word order. Its header (CRC1/CRC2, name, game code) names the game.
    The copy RMG is running is the one whose boot code (ROM 0x1000..) matches RAM at the entry point; the ROM file
    on RMG's command line is the fallback.

Addresses are shown in KSEG0 (0x80000000 + offset), like GameShark codes; 0xA0… and physical 0x00… are accepted.
"""
from __future__ import annotations

import json
import os
import re
import struct
import tempfile
import threading
import time
import uuid
import zlib
from dataclasses import dataclass

from malory_game_token import game_token, require
from malory_azahar import AUTO_TYPE, TYPES, encode_value, format_value
from malory_mgba_direct import CHUNK, DirectUnavailable, read_process, start_time, write_process
from malory_pc_scan import PcScan, PcScanError

KSEG0 = 0x80000000
RAM_SIZES = (4 << 20, 8 << 20)
OS_ROM_BASE = 0xB0000000
FINGERPRINT_AT = 0x300
ROM_MAGIC = 0x80371240                   # first word of every cartridge header (PI settings)
N64_TYPES = (1, 2, 3, 5)                 # 8/16/32-bit and float; 64-bit values need half-swapping (not yet)
XOR = {1: 3, 2: 2, 4: 0}                 # N64 address -> host offset, by value width
VIEW_BYTES = 128
UNKNOWN_LIMIT = 1 << 30
MIN_ROW = 4 << 20                        # RDRAM lives in a mapping at least this big
ROM_EXTS = ('.z64', '.n64', '.v64', '.rom', '.bin')
RMG_NAMES = ('rmg',)
GAME_ID_RE = re.compile(r'^[0-9A-F]{8}-[0-9A-F]{8}$')


class RmgError(Exception):
    pass


# ------------------------------------------------------------------ process discovery
def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def _comm(pid):
    try:
        with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
            return stream.read().strip()
    except OSError:
        return ''


def _maps_text(pid):
    try:
        with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
            return stream.read()
    except OSError:
        return ''


def emulator_of(pid):
    """'RMG', 'RetroArch (Mupen64Plus-Next)' or '' for a process."""
    exe = os.path.basename(_exe(pid)).lower()
    comm = _comm(pid).lower()
    if exe in ('bash', 'sh', 'apprun', 'python3', 'python', 'bwrap', 'flatpak-spawn'):
        return ''
    if exe in RMG_NAMES or comm in RMG_NAMES:
        return 'RMG'
    if 'retroarch' in exe or comm.startswith('retroarch'):
        if 'mupen64plus_next' in _maps_text(pid):
            return 'RetroArch (Mupen64Plus-Next)'
    return ''


def running_rmg():
    """[(pid, start)] of RMG processes (and RetroArch running the Mupen64Plus-Next core)."""
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        if not emulator_of(pid):
            continue
        try:
            found.append((pid, start_time(pid)))
        except (OSError, DirectUnavailable):
            continue
    return found


def packaging(pid):
    exe = _exe(pid)
    if exe.startswith('/app/'):
        return 'Flatpak'
    if '/.mount_' in exe or '/tmp/.mount' in exe:
        return 'AppImage'
    return 'native'


def maps(pid):
    """[(start, end, perms, name)]"""
    rows = []
    for line in _maps_text(pid).splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        start, end = (int(x, 16) for x in parts[0].split('-'))
        rows.append((start, end, parts[1], parts[5].strip() if len(parts) > 5 else ''))
    return rows


def _anonymous(name):
    return name in ('', '[heap]') or name.startswith(('[anon', '/memfd:', '/dev/shm/', '/dev/zero'))


def _rows_to_search(rows, minimum):
    return [(lo, hi) for lo, hi, perms, name in rows
            if perms.startswith('rw') and _anonymous(name) and hi - lo >= minimum]


def _read_big(read_fn, pid, address, length):
    out = bytearray()
    while len(out) < length:
        take = min(CHUNK, length - len(out))
        out += read_fn(pid, address + len(out), take)
    return bytes(out)


def _find_all(read_fn, pid, lo, hi, needle, step_align, at_mod):
    """Host addresses in [lo, hi) holding needle at an address = at_mod (mod step_align). Unreadable parts skipped."""
    hits, address, overlap = [], lo, len(needle) - 1
    while address < hi:
        length = min(CHUNK, hi - address)
        try:
            data = read_fn(pid, address, length)
        except (OSError, DirectUnavailable):
            address += length
            continue
        at = data.find(needle)
        while at >= 0:
            host = address + at
            if host % step_align == at_mod % step_align:
                hits.append(host)
            at = data.find(needle, at + 1)
        address += max(1, length - overlap)
        if length < CHUNK:
            break
    return hits


# ------------------------------------------------------------------ byte orders
# How the emulator keeps N64 (big-endian) data. 'words': host-native 32-bit words (mupen64plus's documented
# design: N64 byte A at host A ^ 3). 'big': the N64 bytes as they are. Both are detected; nothing assumes one.
ORDERS = ('words', 'big')


def host_offset(offset, width, order='words'):
    """Host offset of an N64 value of this width (1, 2 or 4 bytes) at an N64 offset."""
    return offset ^ XOR[width] if order == 'words' else offset


def to_host(le_data, order):
    """A value encoded little-endian -> the bytes to store for this order."""
    return le_data if order == 'words' else le_data[::-1]


def from_host(data, order):
    """Stored bytes -> the value little-endian."""
    return data if order == 'words' else data[::-1]


def to_n64_order(raw, order='words'):
    """Host bytes of whole words -> N64 (big-endian) byte order."""
    if order == 'big':
        return raw
    return b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))


def from_n64_order(be, order):
    return to_n64_order(be, order)               # the same swap both ways


def _u32s(data, order, count):
    return struct.unpack(('<' if order == 'words' else '>') + f'{count}I', data[:4 * count])


# ------------------------------------------------------------------ one pass over RMG's memory
def _merged_rows(rows, minimum):
    """rw anonymous rows, adjacent ones joined (an allocation can be split by mprotect)."""
    out = []
    for lo, hi, perms, name in sorted(rows):
        if not perms.startswith('rw') or not _anonymous(name):
            continue
        if out and out[-1][1] == lo:
            out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return [(lo, hi) for lo, hi in out if hi - lo >= minimum]


_NATIVE = {}


def _native():
    """bin/azahar-scan.so's az_find_multi, or None (then the Python search is used)."""
    if 'lib' not in _NATIVE:
        _NATIVE['lib'] = None
        try:
            import ctypes
            lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'azahar-scan.so'))
            fn = lib.az_find_multi
            fn.restype = ctypes.c_int64
            fn.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_char_p,
                           ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
                           ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64),
                           ctypes.POINTER(ctypes.c_uint32), ctypes.c_int64]
            pairs = lib.az_find_pairs
            pairs.restype = ctypes.c_int64
            pairs.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
                              ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64),
                              ctypes.c_int64]
            _NATIVE['lib'], _NATIVE['ctypes'], _NATIVE['pairs'] = fn, ctypes, pairs
        except (OSError, AttributeError):
            pass
    return _NATIVE['lib']


def _search(read_fn, pid, regions, needles):
    """{key: [host]} for every needle (bytes, alignment, residue). One pass per region, in native code when the
    reads are real process reads (alpha.31: the Python search took seconds on the Deck)."""
    if not needles:
        return {}
    if read_fn is read_process:                    # a real game: native only (alpha.32: Python is far too slow)
        fn = _native()
        if not fn:
            raise RmgError('Malory\'s native search (bin/azahar-scan.so) did not load. Reinstall the plugin.')
        return _search_native(fn, pid, regions, needles)
    return _search_python(read_fn, pid, regions, needles)     # tests' simulated memory only


def _search_native(fn, pid, regions, needles):
    ctypes = _NATIVE['ctypes']
    keys = list(needles)
    blob = b''.join(needles[k][0] for k in keys)
    U32 = ctypes.c_uint32 * len(keys)
    lens, aligns, residues = (U32(*[len(needles[k][0]) for k in keys]), U32(*[needles[k][1] for k in keys]),
                              U32(*[needles[k][2] % max(1, needles[k][1]) for k in keys]))
    hits = {key: [] for key in keys}
    cap = 4096
    for lo, hi in regions:
        while True:
            addrs, idx = (ctypes.c_uint64 * cap)(), (ctypes.c_uint32 * cap)()
            got = fn(pid, lo, hi - lo, blob, lens, aligns, residues, len(keys), addrs, idx, cap)
            if got <= cap:
                break
            cap = int(got) + 64                         # more hits than room: once more with enough room
        for i in range(max(0, min(got, cap))):
            bucket = hits[keys[idx[i]]]
            if not bucket or bucket[-1] != addrs[i]:
                bucket.append(addrs[i])
    for bucket in hits.values():
        bucket.sort()
    return hits


def _search_python(read_fn, pid, regions, needles):
    """Tests' simulated memory only (never a real game). {key: [host]} for every needle (bytes, alignment, residue). Reads each chunk once; unreadable parts skipped."""
    hits = {key: [] for key in needles}
    longest = max((len(n) for n, _a, _r in needles.values()), default=1)
    for lo, hi in regions:
        address = lo
        while address < hi:
            length = min(CHUNK, hi - address)
            try:
                data = read_fn(pid, address, length)
            except (OSError, DirectUnavailable):
                address += length
                continue
            for key, (needle, align, residue) in needles.items():
                at = data.find(needle)
                while at >= 0:
                    host = address + at
                    if host % align == residue % align and (not hits[key] or hits[key][-1] != host):
                        hits[key].append(host)
                    at = data.find(needle, at + 1)
            if address + length >= hi:
                break
            address += length - (longest - 1)
    return hits


# ------------------------------------------------------------------ RDRAM
def fingerprint(words):
    """The boot values at 0x80000300 (osTvType, osRomType, osRomBase, osResetType, osCicId, osVersion, osMemSize)
    -> RAM size, or None. Strict (alpha.31): accepting osRomBase 0 matched blank memory on the Deck."""
    tv, romtype, rombase, reset, cic, version, memsize = words[:7]
    if memsize not in RAM_SIZES or rombase != OS_ROM_BASE:
        return None
    if tv > 2 or romtype > 1 or reset > 1 or cic > 0xFF or version > 0xFF:
        return None
    return memsize


def _fingerprint_needles():
    needles = {}
    for order in ORDERS:
        pack = '<I' if order == 'words' else '>I'
        for size in RAM_SIZES:
            needles[('fp', order, size)] = (struct.pack(pack, size), 8, FINGERPRINT_AT + 0x18)
    return needles


def _rom_needles():
    """The header magic in each order a ROM can sit in memory: native words, as dumped (.z64), byte-swapped (.v64)."""
    return {('rom', 'words'): (struct.pack('<I', ROM_MAGIC), 16, 0),
            ('rom', 'big'): (struct.pack('>I', ROM_MAGIC), 16, 0),
            ('rom', 'v64'): (b'\x37\x80\x40\x12', 16, 0)}


def _fp_candidates(read_fn, pid, hits, regions):
    found = []
    for (kind, order, _size), hosts in hits.items():
        if kind != 'fp':
            continue
        for host in hosts:
            base = host - FINGERPRINT_AT - 0x18
            region = next(((lo, hi) for lo, hi in regions if lo <= base < hi), None)
            if not region:
                continue
            try:
                size = fingerprint(_u32s(read_fn(pid, base + FINGERPRINT_AT, 32), order, 8))
            except (OSError, DirectUnavailable):
                continue
            if size and base + size <= region[1] and (base, size, order) not in found:
                found.append((base, size, order))
    return found


def rdram_candidates(pid, read_fn=read_process, rows=None):
    """[(host base, size, order)] of every block that carries the boot fingerprint."""
    rows = maps(pid) if rows is None else rows
    regions = _merged_rows(rows, MIN_ROW)
    return _fp_candidates(read_fn, pid, _search(read_fn, pid, regions, _fingerprint_needles()), regions)


def _sample(read_fn, pid, base, size):
    out = []
    for offset in range(0, size, size // 8):
        try:
            out.append(read_fn(pid, base + offset, 0x10000))
        except (OSError, DirectUnavailable):
            out.append(b'')
    return out


def pick_live(pid, candidates, read_fn=read_process, wait=0.15):
    """Of several candidate blocks, the ones whose content changes (the running game's RAM)."""
    if len(candidates) < 2:
        return list(candidates)
    first = [_sample(read_fn, pid, c[0], c[1]) for c in candidates]
    time.sleep(wait)
    second = [_sample(read_fn, pid, c[0], c[1]) for c in candidates]
    return [c for c, a, b in zip(candidates, first, second) if a != b]


# ------------------------------------------------------------------ ROM header
def _rom_be(data, order):
    """ROM bytes in the given storage order -> big-endian (.z64) order."""
    if order == 'words':
        return b''.join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
    if order == 'v64':
        return b''.join(data[i:i + 2][::-1] for i in range(0, len(data), 2))
    return data


def parse_header(data, order='words'):
    """A cartridge header (64 bytes in the given storage order) -> dict, or None."""
    if len(data) < 64:
        return None
    be = _rom_be(data[:64], order)
    if struct.unpack_from('>I', be, 0)[0] != ROM_MAGIC:
        return None
    return header_fields(be)


def header_fields(be):
    """A big-endian (.z64) header -> dict."""
    entry, _release, crc1, crc2 = struct.unpack_from('>IIII', be, 8)
    name = be[0x20:0x34].split(b'\0')[0].decode('ascii', 'replace').strip()
    code = be[0x3B:0x3F].decode('ascii', 'replace')
    clean = ''.join(ch for ch in code if ch.isalnum())
    return {'entry': entry, 'crc1': crc1, 'crc2': crc2, 'name': name or 'N64 game',
            'code': clean if len(clean) == 4 else '', 'version': be[0x3F],
            'game_id': f'{crc1:08X}-{crc2:08X}'}


def rom_file_header(path):
    """Header of a ROM file in any of the three dump byte orders (.z64 big-endian, .v64 byte-swapped, .n64 LE)."""
    try:
        with open(path, 'rb') as stream:
            head = stream.read(64)
    except OSError:
        return None
    for order in ('big', 'v64', 'words'):
        found = parse_header(head, order)
        if found:
            return found
    return None


# The boot chip (CIC) a cartridge was made for, by the CRC32 of its IPL3 boot code (ROM 0x40-0x1000), and how far
# below the header's entry point that IPL3 loads the game's code: 6103 games 1 MiB lower, 6106 games 2 MiB lower
# (Deck, alpha.31: Paper Mario is a 6103 game; RAM came out 1 MiB off).
CIC_BY_CRC = {0x6170A4A1: ('6101', 0), 0x90BB6CB5: ('6102', 0), 0x0B050EE0: ('6103', 0x100000),
              0x98BC2C86: ('6105', 0), 0xACC8580A: ('6106', 0x200000), 0x009E9EA3: ('7102', 0)}


def boot_chip(ipl3_be):
    """(CIC name, load shift) or (None, None) when the boot code is not one of the known IPL3s."""
    return CIC_BY_CRC.get(zlib.crc32(ipl3_be) & 0xFFFFFFFF, (None, None))


def _roms(read_fn, pid, hits):
    """[(header, host, order, boot code BE)] for every ROM header in memory with readable boot code. The header gets
    'cic' and 'loads': the RAM offsets IPL3 may have copied ROM 0x1000 to (one when the chip is known)."""
    out = []
    for (kind, order), hosts in ((k, v) for k, v in hits.items() if k[0] == 'rom'):
        for host in hosts:
            try:
                head = parse_header(read_fn(pid, host, 64), order)
                if not head:
                    continue
                entry = head['entry'] & 0x1FFFFFFF
                if not 0x400 <= entry < (8 << 20) or entry % 8:
                    continue
                boot = _rom_be(read_fn(pid, host + 0x1000, 0x40), order)
                if len(set(boot)) < 4:                     # blank: a header without its ROM (ROM browser)
                    continue
                cic, shift = boot_chip(_rom_be(read_fn(pid, host + 0x40, 0xFC0), order))
                head['cic'] = cic
                head['loads'] = ([entry - shift] if cic else
                                 [o for o in (entry, entry - 0x100000, entry - 0x200000) if o >= 0x400])
                out.append((head, host, order, boot))
            except (OSError, DirectUnavailable):
                continue
    return out


def _memsize(read_fn, pid, base, order):
    try:
        size = _u32s(read_fn(pid, base + FINGERPRINT_AT + 0x18, 4), order, 1)[0]
    except (OSError, DirectUnavailable):
        return 0
    return size if size in RAM_SIZES else 0


def _links(read_fn, pid, roms, base, size, order):
    """The ROM whose boot code sits in this RAM block where IPL3 loads it, or None."""
    for head, host, rom_order, boot in roms:
        for load in head.get('loads') or [head['entry'] & 0x1FFFFFFF]:
            if load + 0x40 > size:
                continue
            try:
                if to_n64_order(read_fn(pid, base + load, 0x40), order) == boot:
                    return head, host, rom_order
            except (OSError, DirectUnavailable):
                continue
    return None


def _boot_candidates(read_fn, pid, roms, regions):
    """RAM blocks found from a ROM: its boot code (in either RAM order) at the entry point. [(base, size, order)]"""
    needles = {}
    for index, (head, _host, _o, boot) in enumerate(roms):
        for order in ORDERS:
            needles[('boot', index, order)] = (from_n64_order(boot, order), 8, head['loads'][0])
    if not needles:
        return []
    hits = _search(read_fn, pid, regions, needles)
    found = []
    rom_boot = {host + 0x1000 for _h, host, _o, _b in roms}     # where each ROM keeps its own boot code
    for (_k, index, order), hosts in hits.items():
        head = roms[index][0]
        for host in hosts:
            if host in rom_boot:
                continue
            options = []
            for load in head['loads']:
                base = host - load
                region = next(((lo, hi) for lo, hi in regions if lo <= base < hi), None)
                if region and base + (4 << 20) <= region[1]:
                    options.append((base, _memsize(read_fn, pid, base, order), region))
            # Chip unknown: the load address whose RAM has osMemSize where IPL3 writes it; else the header's own.
            options = [o for o in options if o[1]] or options[:1]
            for base, memsize, region in options:
                # osMemSize when IPL3 wrote it; otherwise the 4 MiB every N64 has (never past the end of RAM).
                size = memsize or 4 << 20
                if base + size <= region[1] and (base, size, order) not in found:
                    found.append((base, size, order))
    return found


QUICK_MAX = 128 << 20         # N64 RAM (4/8 MiB) and ROMs (up to 64 MiB) live in blocks this size or smaller
ROM_MIN = 1 << 20
HEAD = 16 << 20               # a core that reserves one huge block for N64 memory keeps RAM at its start


CORE_NAMES = ('libmupen64plus', 'mupen64plus_next', 'parallel_n64')
ALLOC_STARTS = (0, 0x10)      # where a big buffer starts in its own mapping (mmap'd malloc puts a 16-byte header first)


def core_region(rows):
    """The mupen64plus core library's own memory: its writable segments and the anonymous rows straight after them
    (.bss and the core's statics), [(lo, hi)]."""
    out, inside = [], False
    for lo, hi, perms, name in sorted(rows):
        base = os.path.basename(name)
        if any(base.startswith(c) or c in base for c in CORE_NAMES):
            inside = True
            if perms.startswith('rw'):
                out.append((lo, hi))
            continue
        if inside and perms.startswith('rw') and _anonymous(name) and out and lo == out[-1][1]:
            out.append((lo, hi))
            continue
        inside = False
    return out


# mupen64plus keeps `uint32_t *dram; size_t dram_size;` (struct rdram) and `uint8_t *rom; size_t rom_size;` (struct
# cart_rom) in its own statics (g_dev), so a pointer followed by a size of 1-128 MiB there names N64 RAM or the
# cartridge ROM without searching anything (alpha.32).
STATICS_MAX = 256 << 20        # more than any core's .data + .bss (the Deck: ~64 MiB)
PAIR_SIZES = (ROM_MIN, 128 << 20)


PAIRS_MAX = 4096


def _pairs_native(pid, lo, hi, rw):
    ctypes = _NATIVE['ctypes']
    ranges = (ctypes.c_uint64 * (2 * len(rw)))(*[x for r in rw for x in r])
    out = (ctypes.c_uint64 * (3 * PAIRS_MAX))()
    n = _NATIVE['pairs'](pid, lo, hi - lo, PAIR_SIZES[0], PAIR_SIZES[1], ranges, len(rw), out, PAIRS_MAX)
    return [(out[3 * i], out[3 * i + 1], out[3 * i + 2]) for i in range(min(max(n, 0), PAIRS_MAX))]


def _pairs_python(read_fn, pid, lo, hi, rw):
    """Tests' simulated memory only."""
    tops = sorted({(a >> 40) & 0xFF for a, _b in rw} | {((b - 1) >> 40) & 0xFF for _a, b in rw})
    try:
        data = _read_big(read_fn, pid, lo, hi - lo)
    except (OSError, DirectUnavailable):
        return []
    out, end = [], len(data) - 16
    for top in tops:
        needle = bytes((top, 0, 0))
        at = data.find(needle, 5)
        while 0 <= at:
            start = at - 5
            if start > end:
                break
            if (lo + start) % 8 == 0:
                pointer, size = struct.unpack_from('<QQ', data, start)
                if PAIR_SIZES[0] <= size <= PAIR_SIZES[1] and any(a <= pointer < b for a, b in rw):
                    out.append((pointer, size, lo + start))
            at = data.find(needle, at + 1)
    return out


def _region_pairs(read_fn, pid, region, rw):
    """Per region of the core's statics, in order: [(pointer, size, where)]. Native for real games (alpha.33: the
    Deck's core has 64 MiB of statics; Python took 450 ms over them)."""
    native = read_fn is read_process and _native() and _NATIVE.get('pairs')
    for lo, hi in region:
        if hi - lo > STATICS_MAX:
            continue
        yield _pairs_native(pid, lo, hi, rw) if native else _pairs_python(read_fn, pid, lo, hi, rw)


# Where the RAM pointer sat last time, per core library (path + layout of its mappings): the plugin keeps running,
# so the next RMG start reads 16 bytes there first (alpha.33).
_HINTS = {}


def _core_key(rows):
    core = [(name, hi - lo, perms) for lo, hi, perms, name in sorted(rows)
            if any(c in os.path.basename(name) for c in CORE_NAMES)]
    return tuple(core) if core else None


def _magic_order(data):
    for (_k, order), (needle, _a, _r) in _rom_needles().items():
        if data == needle:
            return order
    return None


def _fast_roms(read_fn, pid, rows, pairs=(), cache=None):
    """The ROM without a search: a pointer in the core's statics, else the start of a big buffer (one 4-byte read
    each, each place read once per `cache`)."""
    cache = {} if cache is None else cache          # place -> order (or None)

    def look(places):
        hits = {('rom', 'words'): [], ('rom', 'big'): [], ('rom', 'v64'): []}
        for place in places:
            if place not in cache:
                try:
                    cache[place] = _magic_order(read_fn(pid, place, 4))
                except (OSError, DirectUnavailable):
                    cache[place] = None
            order = cache[place]
            if order and place not in hits[('rom', order)]:
                hits[('rom', order)].append(place)
        return _roms(read_fn, pid, hits) if any(hits.values()) else []
    roms = look([pointer for pointer, size in pairs if size >= ROM_MIN])
    if roms:
        return roms
    starts = {lo for lo, _hi, perms, name in rows if perms.startswith('rw') and _anonymous(name)}
    starts |= {lo for lo, _hi in _merged_rows(rows, ROM_MIN)}
    return look([pointer for pointer, _size in pairs] + [lo + start for lo in sorted(starts) for start in ALLOC_STARTS])


def _valid_ram(read_fn, pid, roms, base, size, order):
    if roms and _links(read_fn, pid, roms, base, size, order):
        return True
    try:
        return fingerprint(_u32s(read_fn(pid, base + FINGERPRINT_AT, 32), order, 8)) == size
    except (OSError, DirectUnavailable, struct.error):
        return False


def _fast(pid, read_fn, rows):
    """No search: the core's RAM pointer (the remembered place first, then the core's statics region by region,
    stopping at the first that works), else RAM at the start of a buffer; each checked against the ROM's boot code
    (or the boot fingerprint) in either byte order. [(base, size, order)], roms, how"""
    rw = _merged_rows(rows, MIN_ROW)
    region = core_region(rows)
    key = _core_key(rows)

    def ram_from(pairs, roms):
        found = []
        for pointer, size, _where in pairs:
            if size not in RAM_SIZES or not any(lo <= pointer and pointer + size <= hi for lo, hi in rw):
                continue
            for order in ORDERS:
                if _valid_ram(read_fn, pid, roms, pointer, size, order) and (pointer, size, order) not in found:
                    found.append((pointer, size, order))
        return found

    hint = _HINTS.get(key) if key and region else None
    if hint:
        ram_at, rom_at = (region[0][0] + offset if offset is not None else None for offset in hint)
        try:
            pairs = [struct.unpack('<QQ', read_fn(pid, at, 16)) + (at,) for at in (ram_at, rom_at) if at is not None]
        except (OSError, DirectUnavailable, struct.error):
            pairs = []
        roms = _fast_roms(read_fn, pid, rows, [(p, s) for p, s, _w in pairs])
        found = ram_from(pairs, roms)
        if found:
            return found, roms, 'the core\'s RAM pointer (remembered place)'
    seen, magic = [], {}
    for pairs in _region_pairs(read_fn, pid, region, rw):
        seen += pairs
        roms = _fast_roms(read_fn, pid, rows, [(p, s) for p, s, _w in seen], magic)
        found = ram_from(seen, roms)
        if found:
            if key:
                ram_where = next(w for p, s, w in seen if (p, s) == found[0][:2])
                rom_where = next((w for p, s, w in seen if roms and p == roms[0][1]), None)
                _HINTS[key] = (ram_where - region[0][0], rom_where - region[0][0] if rom_where else None)
            return found, roms, 'the core\'s RAM pointer'
    roms = _fast_roms(read_fn, pid, rows, [(p, s) for p, s, _w in seen], magic)
    if not roms:
        return [], roms, ''
    found = []
    for lo, hi in rw:
        for start in ALLOC_STARTS:
            base = lo + start
            for order in ORDERS:
                if _links(read_fn, pid, roms, base, 4 << 20, order):
                    size = _memsize(read_fn, pid, base, order) or 4 << 20
                    if base + size <= hi and (base, size, order) not in found:
                        found.append((base, size, order))
    return found, roms, 'RAM at the start of a buffer' if found else ''


def survey(pid, read_fn=read_process, rows=None, quick=True):
    """Everything the RAM search sees. alpha.31 (Deck: 29 s over 1.2 GiB): find the ROM first (it sits in a block of
    1-128 MiB), then only its boot code (2 patterns) - first in blocks RAM fits in and the start of bigger ones, then
    everywhere. The boot fingerprint (several patterns over everything) only when no ROM is found."""
    rows = maps(pid) if rows is None else rows
    big, every = _merged_rows(rows, MIN_ROW), _merged_rows(rows, ROM_MIN)
    if quick:
        found, fast_roms, how = _fast(pid, read_fn, rows)
        if found:
            return {'regions': core_region(rows), 'fingerprint': [], 'roms': fast_roms, 'boot': found, 'how': how,
                    'stages': [f'no search: {how}'], 'quick': True, 'rom_hits': {}}
    small_rom = [r for r in every if r[1] - r[0] <= QUICK_MAX]
    small_ram = [r for r in big if r[1] - r[0] <= QUICK_MAX]
    heads = [(lo, lo + HEAD) for lo, hi in big if hi - lo > QUICK_MAX]
    searched, stages = [], []
    hits = _search(read_fn, pid, small_rom if quick else every, _rom_needles())
    roms = _roms(read_fn, pid, hits)
    searched += small_rom if quick else every
    if not roms and quick:
        hits = _search(read_fn, pid, every, _rom_needles())
        roms, searched = _roms(read_fn, pid, hits), every
        stages.append('ROM: everything')
    boot = []
    if roms:
        for regions, label in (((small_ram + heads), 'boot code: RAM-sized blocks'), (big, 'boot code: everything')):
            if not quick and label.endswith('blocks'):
                continue
            boot = _boot_candidates(read_fn, pid, roms, regions)
            stages.append(label)
            if boot:
                break
    fp = []
    if not boot:
        fp_hits = _search(read_fn, pid, big, _fingerprint_needles())
        fp = _fp_candidates(read_fn, pid, fp_hits, big)
        stages.append('fingerprint: everything')
    return {'regions': big, 'fingerprint': fp, 'roms': roms, 'boot': boot, 'stages': stages, 'how': '',
            'quick': quick and stages[:1] == ['boot code: RAM-sized blocks'] and bool(boot),
            'rom_hits': {k[1]: len(v) for k, v in hits.items() if k[0] == 'rom'}}


def _backing(rows_full, address):
    """(inode, file offset) of the shared object behind this address, or None (private anonymous memory)."""
    for lo, hi, _perms, offset, inode, name in rows_full:
        if lo <= address < hi:
            return (inode, offset + address - lo) if inode not in ('0', 0, '') else None
    return None


def maps_full(pid):
    """[(start, end, perms, offset, inode, name)]"""
    rows = []
    for line in _maps_text(pid).splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        start, end = (int(x, 16) for x in parts[0].split('-'))
        rows.append((start, end, parts[1], int(parts[2], 16), parts[4], parts[5].strip() if len(parts) > 5 else ''))
    return rows


def _words(read_fn, pid, base, offsets):
    out = []
    for offset in offsets:
        try:
            out.append(read_fn(pid, base + offset, 4))
        except (OSError, DirectUnavailable):
            out.append(None)
    return out


def leader(pid, candidates, read_fn=read_process, seconds=0.6):
    """Of several live copies of N64 RAM, the one the others follow (a copy made each frame changes after the real
    RAM). Read-only. Returns (candidate or None, 'leads' | 'same' | 'unclear')."""
    size = min(c[1] for c in candidates)
    try:
        first = [_read_big(read_fn, pid, c[0], size) for c in candidates]
        time.sleep(0.05)
        second = [_read_big(read_fn, pid, c[0], size) for c in candidates]
    except (OSError, DirectUnavailable):
        return None, 'unclear'
    changed = set()
    for a, b in zip(first, second):
        for chunk in range(0, size, 1 << 16):               # words that change anywhere in RAM
            if a[chunk:chunk + (1 << 16)] != b[chunk:chunk + (1 << 16)]:
                changed.update(i for i in range(chunk, chunk + (1 << 16), 4) if a[i:i + 4] != b[i:i + 4])
    changed = sorted(changed)
    offsets = changed[::max(1, len(changed) // 48)][:48]
    if not offsets:
        return None, 'unclear'
    leads = [0] * len(candidates)
    differ = 0
    previous = [_words(read_fn, pid, c[0], offsets) for c in candidates]
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now = [_words(read_fn, pid, c[0], offsets) for c in candidates]
        for k in range(len(offsets)):
            values = [now[c][k] for c in range(len(candidates))]
            if len(set(values)) > 1:
                differ += 1
            for c in range(len(candidates)):
                moved = now[c][k] != previous[c][k]
                behind = any(now[o][k] == previous[c][k] for o in range(len(candidates)) if o != c)
                if moved and behind:
                    leads[c] += 1
        previous = now
    if not differ:
        return candidates[0], 'same'                       # two views of one memory: either is right
    best = max(range(len(candidates)), key=lambda c: leads[c])
    others = max([leads[c] for c in range(len(candidates)) if c != best], default=0)
    if leads[best] >= 3 and leads[best] >= 3 * max(1, others):
        return candidates[best], 'leads'
    return None, 'unclear'


def pick_real(pid, candidates, read_fn=read_process, rows_full=None, wait=0.15):
    """The running game's RAM among several candidates: views of the same memory count once; copies that do not
    change are dropped; of live copies, the one the others follow. Returns (candidate or None, how)."""
    if len(candidates) < 2:
        return (candidates[0] if candidates else None), 'only one'
    rows_full = maps_full(pid) if rows_full is None else rows_full
    unique, seen = [], set()
    for c in candidates:
        backing = _backing(rows_full, c[0])
        if backing and backing in seen:
            continue
        seen.add(backing or ('private', c[0]))
        unique.append(c)
    if len(unique) == 1:
        return unique[0], 'one memory, several views'
    live = pick_live(pid, unique, read_fn, wait)
    if len(live) == 1:
        return live[0], 'the only one that changes'
    if not live:
        return None, 'none changes (is the game paused?)'
    chosen, how = leader(pid, live, read_fn)
    if chosen:
        return chosen, 'the one the other copies follow' if how == 'leads' else 'same contents (one memory)'
    return None, f'{len(live)} copies change together'


def _cmdline(pid):
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as stream:
            return [a.decode('utf-8', 'replace') for a in stream.read().split(b'\0') if a]
    except OSError:
        return []


def rom_file(pid):
    """The ROM file RMG was started with (command line) or still has open."""
    for arg in _cmdline(pid)[1:]:
        if arg.lower().endswith(ROM_EXTS):
            path = arg if arg.startswith('/') else os.path.join(f'/proc/{pid}/cwd', arg)
            for candidate in (os.path.join(f'/proc/{pid}/root', path.lstrip('/')), path):
                if os.path.isfile(candidate):
                    return candidate
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if target.lower().endswith(ROM_EXTS):
                return f'/proc/{pid}/fd/{fd}'
    except OSError:
        pass
    return ''


# ------------------------------------------------------------------ instance
@dataclass(frozen=True)
class Instance:
    pid: int
    started: str
    base: int                  # host address of N64 address 0x80000000
    size: int                  # 4 or 8 MiB
    game_id: str               # 'CRC1-CRC2' (how mupen64plus names a game), '' when unknown
    title: str
    code: str                  # 4-letter game code (e.g. NSME), '' when unknown
    rom: int                   # host address of the ROM header in memory (0 when found from the file)
    emulator: str = 'RMG'
    source: str = ''           # where the game identity came from: 'memory', 'file' or ''
    console: str = 'N64'
    order: str = 'words'       # how this emulator stores N64 RAM ('words' or 'big')
    rom_order: str = 'words'   # ... and the ROM ('words', 'big' or 'v64')
    found_by: str = ''         # 'fingerprint' or 'boot code'

    @property
    def session(self):
        return (self.pid, self.started, self.base, self.size, self.game_id, self.order)

    @property
    def serial(self):
        return self.game_id


_CACHE = {}
_CACHE_LOCK = threading.Lock()
_MISSES = {}                   # pid -> (start, until, message): a failed search is not repeated for a few seconds
MISS_FOR = 4.0


def _still_valid(inst, read_fn):
    try:
        if inst.rom:
            head = parse_header(read_fn(inst.pid, inst.rom, 64), inst.rom_order)
            if not head or head['game_id'] != inst.game_id:
                return False
            boot = _rom_be(read_fn(inst.pid, inst.rom + 0x1000, 0x40), inst.rom_order)
            entry = head['entry'] & 0x1FFFFFFF
            return to_n64_order(read_fn(inst.pid, inst.base + entry, 0x40), inst.order) == boot
        return fingerprint(_u32s(read_fn(inst.pid, inst.base + FINGERPRINT_AT, 32), inst.order, 8)) == inst.size
    except (OSError, DirectUnavailable, struct.error):
        return False


def locate_instance(pid, read_fn=read_process, maps_fn=maps, wait=0.15):
    started = str(start_time(pid))
    with _CACHE_LOCK:
        cached = _CACHE.get(pid)
    if cached and cached.started == started and _still_valid(cached, read_fn):
        return cached
    with _CACHE_LOCK:
        miss = _MISSES.get(pid)
    if miss and miss[0] == started and time.monotonic() < miss[1]:
        raise RmgError(miss[2])
    try:
        return _locate(pid, started, read_fn, maps_fn, wait)
    except RmgError as exc:
        with _CACHE_LOCK:
            _MISSES[pid] = (started, time.monotonic() + MISS_FOR, str(exc))
        raise


def _locate(pid, started, read_fn, maps_fn, wait):
    seen = survey(pid, read_fn, maps_fn(pid))
    roms = seen['roms']
    # Best: a block with the fingerprint AND the running ROM's boot code; then boot code alone; then fingerprint alone.
    linked = [(c, _links(read_fn, pid, roms, *c)) for c in seen['fingerprint']]
    confirmed = [(c, link) for c, link in linked if link]
    if confirmed:
        pool, found_by = confirmed, 'fingerprint + boot code'
    elif seen['boot']:
        pool, found_by = [(c, _links(read_fn, pid, roms, *c)) for c in seen['boot']], seen.get('how') or 'boot code'
    elif seen['fingerprint']:
        pool, found_by = linked, 'fingerprint'
    else:
        raise RmgError('N64 RAM was not found in RMG. Start a game (not just RMG\'s game list) and try again; if it '
                       'still fails, open Debug › Probe RMG and send it.')
    if len(pool) > 1:
        chosen, how = pick_real(pid, [c for c, _l in pool], read_fn, wait=wait)
        if not chosen:
            raise RmgError(f'Found {len(pool)} copies of N64 RAM in RMG and could not tell which one the game uses: '
                           f'{how}. Let the game run (not paused), then try again.')
        pool = [p for p in pool if p[0] == chosen]
        found_by += ', ' + how
    (base, size, order), link = pool[0]
    if link:
        head, rom, rom_order, source = link[0], link[1], link[2], 'memory'
    else:
        path = rom_file(pid)
        head, rom, rom_order, source = (rom_file_header(path) if path else None), 0, 'big', 'file'
        if not head:
            head, source = None, ''
    inst = Instance(pid, started, base, size, head['game_id'] if head else '', head['name'] if head else '',
                    head['code'] if head else '', rom, emulator_of(pid) or 'RMG', source, 'N64', order, rom_order,
                    found_by)
    with _CACHE_LOCK:
        _CACHE[pid] = inst
    return inst


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)
        _MISSES.pop(pid, None)


# ------------------------------------------------------------------ addresses
def n64_offset(raw, size=8 << 20, width=1):
    """'0x80123456' / '0xA0123456' / '0x00123456' -> offset into RDRAM, checked against the RAM size and alignment."""
    if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw.strip()):
        raise ValueError('Enter an N64 address such as 0x80100000')
    value = int(raw.strip(), 16)
    segment = value & 0xE0000000
    if segment not in (0x00000000, 0x80000000, 0xA0000000):
        raise ValueError('N64 RAM addresses are 0x80000000 and up (0xA0… uncached also works)')
    offset = value & 0x1FFFFFFF
    if offset + width > size:
        raise ValueError(f'Past the end of N64 RAM ({size >> 20} MiB in this game)')
    if offset % width:
        raise ValueError(f'{width * 8}-bit N64 values sit on {width}-byte boundaries')
    return offset


def n64_address(offset):
    return f'0x{KSEG0 | offset:08X}'


def region_name(offset):
    return 'RDRAM (Expansion Pak)' if offset >= (4 << 20) else 'RDRAM'


def _width(type_id):
    if type_id not in N64_TYPES:
        raise ValueError('N64 values: 8, 16 or 32-bit whole numbers, or 32-bit float (64-bit values are not '
                         'supported yet)')
    return TYPES[type_id][1]


class N64Scan(PcScan):
    """PcScan over RDRAM that shows and takes N64 addresses (byte order translated per value width)."""

    def __init__(self, library, pid, base, size, order='words', **kwargs):
        super().__init__(library, pid, regions=[(base, base + size)], big_endian=order == 'big', address_base=base,
                         **kwargs)
        self.size, self.order = size, order

    def _row_width(self, row):
        if self.type == AUTO_TYPE:
            return int(row.get('bits', 32)) // 8
        return TYPES[self.type][1]

    def page(self, page):
        result = super().page(page)
        for row in result['rows']:
            offset = host_offset(int(row['address'], 16), self._row_width(row), self.order)
            row['address'] = n64_address(offset)
            row['region'] = region_name(offset)
        return result

    def edit(self, address, value, type_id):
        width = _width(type_id)
        offset = n64_offset(address, self.size, width)
        return super().edit(f'0x{host_offset(offset, width, self.order):X}', value, type_id)


# ------------------------------------------------------------------ service
class RmgService:
    """Find / Memory / Library values for N64 in RMG. Request contract matches PPSSPP's (type ids, ops by name)."""

    def __init__(self, library_path=None, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 running_fn=running_rmg, locate_fn=None, maps_fn=maps):
        root = os.path.dirname(os.path.abspath(__file__))
        self.library_path = library_path or os.path.join(root, 'bin', 'azahar-scan.so')
        self.cheat_dir = os.path.join(settings_dir, 'rmg-cheats') if settings_dir else None
        self.read_fn, self.write_fn = read_fn, write_fn
        self.running_fn, self.maps_fn = running_fn, maps_fn
        self.locate_fn = locate_fn or (lambda pid: locate_instance(pid, read_fn, maps_fn))
        self.selected = None
        self._lock = threading.RLock()
        self._scan = None
        self._scan_session = None
        self._freezes = {}
        self._session = None
        self.session_note = ''
        self._thread = None
        self._stop = threading.Event()
        self._wake = threading.Event()          # a save / toggle wakes the idle background writer (alpha.41)
        self._cheat_cache = (0.0, {})
        from malory_n64_code import N64Code          # code edits + saved patches (alpha.41)
        self.code = N64Code(self)

    # -------------------------------------------------------------- plumbing
    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported N64 request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (RmgError, PcScanError, DirectUnavailable, ValueError, KeyError, TypeError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self._lock:
            self._close_scan()
            self._freezes.clear()

    def pid(self):
        games = self.running_fn()
        if not games:
            raise RmgError('No RMG process detected')
        if self.selected is not None:
            if self.selected not in [pid for pid, _s in games]:
                raise RmgError('The selected RMG process exited. Choose it again in Find.')
            return self.selected
        if len(games) == 1:
            return games[0][0]
        raise RmgError('Several RMG processes are running; choose one in Find.')

    def instance(self):
        inst = self.locate_fn(self.pid())
        self._adopt(inst)
        return inst

    def _adopt(self, inst):
        """A different game (or RAM moved) drops transient freezes and the scan: they are never carried over."""
        if inst.session != self._session:
            if self._session is not None and (self._freezes or self._scan):
                self.session_note = (f'The game changed, so {len(self._freezes)} temporary freeze(s) and the scan '
                                     'were dropped (saved values stay, per game).')
            self._freezes.clear()
            self._close_scan()
            self._session = inst.session

    def _close_scan(self):
        if self._scan:
            self._scan.close()
        self._scan, self._scan_session = None, None

    def _require_scan(self, inst):
        if not self._scan:
            raise RmgError('Start a first scan')
        if self._scan_session != inst.session:
            self._close_scan()
            raise RmgError('RMG restarted or changed game; start a new scan')

    def _read_value(self, inst, offset, width):
        """The value at an N64 offset, little-endian (whatever the emulator's order)."""
        try:
            raw = self.read_fn(inst.pid, inst.base + host_offset(offset, width, inst.order), width)
        except (OSError, DirectUnavailable) as exc:
            raise RmgError(f'{n64_address(offset)} could not be read') from exc
        return from_host(raw, inst.order)

    def _write_value(self, inst, offset, data):
        """Write a value given little-endian."""
        self.write_fn(inst.pid, inst.base + host_offset(offset, len(data), inst.order), to_host(data, inst.order))

    def _read_n64(self, inst, offset, length):
        """Bytes in N64 (big-endian) order."""
        lo, hi = offset & ~3, (offset + length + 3) & ~3
        try:
            raw = self.read_fn(inst.pid, inst.base + lo, hi - lo)
        except (OSError, DirectUnavailable) as exc:
            raise RmgError(f'{n64_address(offset)} could not be read') from exc
        return to_n64_order(raw, inst.order)[offset - lo:offset - lo + length]

    # -------------------------------------------------------------- processes
    def rom_version(self, inst):
        """The cartridge header's revision byte (0x3F) as 'Rev n', or '' when the ROM is not in memory."""
        if not getattr(inst, 'rom', 0):
            return ''
        try:
            head = parse_header(self.read_fn(inst.pid, inst.rom, 64), inst.rom_order)
        except (OSError, ValueError):
            return ''
        return f"Rev {head['version']}" if head else ''

    def _game(self, inst):
        if not inst.game_id and not inst.title:
            return None
        return {'name': inst.title or inst.code or 'N64 game', 'product_code': inst.code or inst.game_id,
                'title_id': inst.game_id, 'version': self.rom_version(inst), 'source': 'rmg', 'console': 'N64'}

    def _game_of(self, pid):
        """For the process list: never searches RMG's memory (that made Find slow, alpha.31). The game already found,
        else the ROM file's header (instant), else nothing yet."""
        with _CACHE_LOCK:
            cached = _CACHE.get(pid)
        try:
            if cached and cached.started == str(start_time(pid)):
                return self._game(cached)
            path = rom_file(pid)
            head = rom_file_header(path) if path else None
        except (OSError, DirectUnavailable):
            return None
        if not head:
            return None
        return {'name': head['name'], 'product_code': head['code'] or head['game_id'], 'title_id': head['game_id'],
                'version': '', 'source': 'rmg', 'console': 'N64'}

    def _do_processes(self, _args):
        rows = [{'pid': pid, 'start': started, 'name': emulator_of(pid) or 'RMG', 'game': self._game_of(pid)}
                for pid, started in self.running_fn()]
        return {'processes': rows, 'selected': self.selected}

    def _do_select_process(self, args):
        pid = args.get('pid', 0)
        if not isinstance(pid, int) or pid <= 0:
            raise ValueError('Choose an RMG process')
        if pid not in [p for p, _s in self.running_fn()]:
            raise RmgError('That process is not a running RMG emulator')
        self.selected = pid
        self._close_scan()
        self._freezes.clear()
        return {'selected': pid}

    def _do_status(self, _args):
        inst = self.instance()
        return {'pid': inst.pid, 'starttime': inst.started, 'game': self._game(inst), 'rom_title': inst.title,
                'rom_code': inst.code or inst.game_id, 'game_id': inst.game_id, 'emulator': inst.emulator,
                'identity_source': inst.source, 'base': f'0x{inst.base:X}', 'ram_mib': inst.size >> 20,
                'byte_order': inst.order, 'found_by': inst.found_by,
                'freezes': len(self._freezes), 'scan': bool(self._scan), 'note': self._take_note()}

    def _take_note(self):
        note, self.session_note = self.session_note, ''
        return note

    def _do_probe(self, _args):
        pid = self.selected or next((p for p, _s in self.running_fn()), None)
        if not pid:
            return {'steps': [{'step': 'RMG', 'ok': False, 'detail': 'No RMG process detected. Start RMG and a game.'}]}
        return {'steps': probe(pid, self.read_fn, self.maps_fn)}

    # -------------------------------------------------------------- scans
    def _do_reset(self, _args):
        self._close_scan()
        return {'round': 0, 'count': 0}

    def _payload(self, page, timing_ms=None):
        result = self._scan.page(page)
        result.pop('pc_engine', None)
        result['type'] = self._scan.type
        for row in result['rows']:
            row['frozen'] = int(row['address'], 16) & 0x1FFFFFFF in self._freezes
        if timing_ms is not None:
            result['ms'] = round(timing_ms, 1)
        return result

    def _do_first(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id != AUTO_TYPE:
            _width(type_id)
        mode = args.get('mode', 'exact')
        self._close_scan()
        scan = N64Scan(self.library_path, inst.pid, inst.base, inst.size, inst.order,
                       modes=('exact', 'unknown', 'xor'), snapshot_limit=UNKNOWN_LIMIT)
        started = time.monotonic()
        try:
            scan.first(type_id, mode, args.get('value'))
        except Exception:
            scan.close()
            raise
        self._scan, self._scan_session = scan, inst.session
        return self._payload(1, (time.monotonic() - started) * 1000)

    def _do_next(self, args):
        inst = self.instance()
        self._require_scan(inst)
        started = time.monotonic()
        self._scan.next(args.get('op', args.get('mode', 'exact')), args.get('value'))
        return self._payload(1, (time.monotonic() - started) * 1000)

    def _do_undo(self, _args):
        self._require_scan(self.instance())
        self._scan.undo()
        return self._payload(1)

    def _do_page(self, args):
        self._require_scan(self.instance())
        return self._payload(args.get('page', 1))

    def _do_edit(self, args):
        inst = self.instance()
        type_id = args.get('type', self._scan.type if self._scan and self._scan.type in N64_TYPES else 3)
        width = _width(type_id)
        offset = n64_offset(args.get('address'), inst.size, width)
        if self._scan and self._scan.mode == 'xor' and self._scan_session == inst.session:
            self._scan.edit(n64_address(offset), args.get('value'), type_id)
            data = self._read_value(inst, offset, width)
        else:
            data = encode_value(args.get('value'), type_id)
            self._write_value(inst, offset, data)
            if self._read_value(inst, offset, width) != data:
                raise RmgError('Write was attempted but the game changed it straight back (Keep it instead)')
        if offset in self._freezes:
            self._freezes[offset]['data'] = data
        return {'address': n64_address(offset), 'value': format_value(int.from_bytes(data, 'little'), type_id),
                'verified': True, **(self._payload(1) if self._scan else {})}

    # -------------------------------------------------------------- freezes (Keep)
    def _do_freeze(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        width = _width(type_id)
        offset = n64_offset(args.get('address'), inst.size, width)
        data = (encode_value(args['value'], type_id) if args.get('value') not in (None, '')
                else self._read_value(inst, offset, width))
        self._freezes[offset] = {'data': data, 'type': type_id, 'session': inst.session}
        self._start_freezer()
        return self._do_freezes({})

    def _do_unfreeze(self, args):
        self._freezes.pop(n64_offset(args.get('address')), None)
        return self._do_freezes({})

    def _do_unfreeze_all(self, _args):
        self._freezes.clear()
        return {'freezes': []}

    def _do_freezes(self, _args):
        return {'freezes': [{'address': n64_address(o), 'type': f['type'],
                             'value': format_value(int.from_bytes(f['data'], 'little'), f['type'])}
                            for o, f in sorted(self._freezes.items())]}

    # -------------------------------------------------------------- saved values (Library)
    def _cheat_file(self, game_id):
        if not self.cheat_dir:
            raise RmgError('No settings folder for saved N64 values')
        if not GAME_ID_RE.fullmatch(game_id or ''):
            raise RmgError('This game could not be identified (no ROM header found), so values cannot be saved for '
                           'it. Open the Probe to see what Malory found.')
        return os.path.join(self.cheat_dir, game_id + '.json')

    def _load_cheats(self, game_id):
        try:
            with open(self._cheat_file(game_id)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise RmgError('Saved N64 values could not be read: ' + str(exc)) from exc

    def _store_cheats(self, game_id, entries):
        path = self._cheat_file(game_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.cheats-')
        with os.fdopen(fd, 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, path)
        self._cheat_cache = (0.0, {})

    def _do_cheats(self, args):
        inst = None if args.get('serial') else self.instance()
        game_id = args.get('serial') or inst.game_id
        return {'serial': game_id, 'title': inst.title if inst else '', 'cheats': self._load_cheats(game_id)}

    def _do_cheat_save(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        width = _width(type_id)
        offset = n64_offset(args.get('address'), inst.size, width)
        value = args.get('value')
        if value in (None, ''):
            value = format_value(int.from_bytes(self._read_value(inst, offset, width), 'little'), type_id)
        encode_value(value, type_id)
        entries = self._load_cheats(inst.game_id)
        entry = {'id': uuid.uuid4().hex, 'name': str(args.get('name') or '').strip()[:60] or
                 f'Value {n64_address(offset)}', 'address': n64_address(offset), 'type': type_id, 'value': str(value),
                 'enabled': bool(args.get('enabled', True)), 'game': inst.title, 'saved': int(time.time())}
        entries.append(entry)
        self._store_cheats(inst.game_id, entries)
        self._start_freezer()
        return {'serial': inst.game_id, 'cheats': entries, 'cheat': entry}

    def _update_cheat(self, args, change):
        game_id = args.get('serial') or self.instance().game_id
        entries = self._load_cheats(game_id)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise RmgError('Saved value not found')
        change(entries, entry)
        self._store_cheats(game_id, entries)
        return {'serial': game_id, 'cheats': entries}

    def _do_cheat_toggle(self, args):
        def change(_entries, entry):
            entry['enabled'] = bool(args['enabled']) if 'enabled' in args else not entry.get('enabled')
        result = self._update_cheat(args, change)
        self._start_freezer()
        return result

    def _do_cheat_rename(self, args):
        def change(_entries, entry):
            entry['name'] = str(args.get('name') or '').strip()[:60] or entry['name']
        return self._update_cheat(args, change)

    def _do_cheat_update(self, args):
        def change(_entries, entry):
            encode_value(args.get('value'), entry['type'])
            entry['value'] = str(args.get('value'))
        return self._update_cheat(args, change)

    def _do_cheat_delete(self, args):
        game_id = args.get('serial') or self.instance().game_id
        entries = [e for e in self._load_cheats(game_id) if e.get('id') != args.get('id')]
        self._store_cheats(game_id, entries)
        return {'serial': game_id, 'cheats': entries}

    def _do_gameshark(self, args):
        """GameShark text for saved values (80 = 8-bit write, 81 = 16-bit; a 32-bit value is two 81 lines)."""
        inst = None if args.get('serial') else self.instance()
        game_id = args.get('serial') or inst.game_id
        lines = []
        for e in self._load_cheats(game_id):
            if not e.get('enabled') and not args.get('all'):
                continue
            lines.append(f'# {e["name"]}')
            lines.extend(gameshark_lines(e['address'], encode_value(e['value'], int(e['type']))))
        return {'serial': game_id, 'text': '\n'.join(lines)}

    # -------------------------------------------------------------- background writer
    def _start_freezer(self):
        self._wake.set()
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._freezer, name='rmg-freeze', daemon=True)
        self._thread.start()

    def start_background(self):
        """Saved values and code patches apply whenever their game runs in RMG, with the panel closed too."""
        if (self.cheat_dir and os.path.isdir(self.cheat_dir)) or self.code.any_enabled():
            self._start_freezer()

    def _enabled_cheats(self, game_id):
        stamp, cache = self._cheat_cache
        if time.monotonic() - stamp > 3 or game_id not in cache:
            try:
                rows = [e for e in self._load_cheats(game_id) if e.get('enabled')]
            except RmgError:
                rows = []
            items = []
            for e in rows:
                try:
                    data = encode_value(e['value'], int(e['type']))
                    items.append((n64_offset(e['address'], 8 << 20, len(data)), data))
                except (ValueError, KeyError, TypeError):
                    continue
            cache = {**cache, game_id: items}
            self._cheat_cache = (time.monotonic(), cache)
        return self._cheat_cache[1].get(game_id, [])

    def _has_any_enabled(self):
        if not self.cheat_dir or not os.path.isdir(self.cheat_dir):
            return False
        return any(name.endswith('.json') and self._enabled_cheats(name[:-5]) for name in os.listdir(self.cheat_dir))

    def _freezer(self):
        inst, next_look = None, 0.0
        while not self._stop.wait(0.05):
            with self._lock:
                freezes = list(self._freezes.items())
            if not freezes and not self._has_any_enabled() and not self.code.any_enabled() and not self.code.removed:
                inst = None
                self._wake.wait(2.0)
                self._wake.clear()
                if self._stop.is_set():
                    break
                continue
            now = time.monotonic()
            if inst is None or now >= next_look:
                next_look = now + 3.0
                try:
                    with self._lock:
                        inst = self.instance()
                except Exception:
                    inst = None
            if inst is None:
                continue
            writes = ([(o, f['data']) for o, f in freezes if f.get('session') == inst.session]
                      + (self._enabled_cheats(inst.game_id) if inst.game_id else []))
            for offset, data in writes:
                if offset + len(data) > inst.size:
                    continue
                try:
                    host = inst.base + host_offset(offset, len(data), inst.order)
                    stored = to_host(data, inst.order)
                    if self.read_fn(inst.pid, host, len(stored)) != stored:
                        self.write_fn(inst.pid, host, stored)
                except (OSError, DirectUnavailable, KeyError):
                    continue
            if inst.game_id:                                  # saved code patches (alpha.41)
                try:
                    with self._lock:
                        self.code.apply_running(inst)
                except (OSError, DirectUnavailable, RmgError, KeyError):
                    pass

    # -------------------------------------------------------------- memory browser
    def _do_browser_read(self, args):
        inst = self.instance()
        length = args.get('length', VIEW_BYTES)
        if not isinstance(length, int) or not 1 <= length <= VIEW_BYTES:
            raise ValueError('Memory browser pages are limited to 128 bytes')
        offset = n64_offset(args.get('address'), inst.size)
        length = min(length, inst.size - offset)
        token = args.get('starttime')
        if token and str(token) != inst.started:
            raise RmgError('RMG restarted; refresh before editing')
        data = self._read_n64(inst, offset, length)
        return {'pid': inst.pid, 'starttime': inst.started, 'address': n64_address(offset), 'length': length,
                'bytes': list(data), 'region': 'N64 ' + region_name(offset), 'permissions': 'rw-',
                'game': game_token(*inst.session)}

    def _do_browser_write(self, args):
        inst = self.instance()
        token = args.get('starttime')
        if not token:
            raise RmgError('Read this address before editing')
        if str(token) != inst.started:
            raise RmgError('RMG restarted; refresh before editing')
        require(args, game_token(*inst.session), RmgError)       # same process, another game: refused
        try:
            expected = bytes.fromhex(args.get('expected_hex', ''))
            replacement = bytes.fromhex(args.get('new_hex', ''))
        except (TypeError, ValueError) as exc:
            raise ValueError('Bytes must be hexadecimal') from exc
        if not expected or len(expected) != len(replacement) or len(replacement) > 8:
            raise ValueError('Original and replacement must contain the same 1–8 bytes')
        offset = n64_offset(args.get('address'), inst.size, 1)
        if offset + len(replacement) > inst.size:
            raise ValueError('Past the end of N64 RAM')
        if self._read_n64(inst, offset, len(expected)) != expected:
            raise RmgError('Original bytes changed; edit refused. Refresh before trying again')
        for i, byte in enumerate(replacement):        # byte by byte: each N64 byte has its own host address
            self.write_fn(inst.pid, inst.base + host_offset(offset + i, 1, inst.order), bytes([byte]))
        checked = self._read_n64(inst, offset, len(replacement))
        if checked != replacement:
            raise RmgError('Write verification failed; refresh to inspect the actual memory')
        return {'pid': inst.pid, 'starttime': inst.started, 'address': n64_address(offset),
                'before': expected.hex().upper(), 'after': checked.hex().upper(), 'length': len(replacement),
                'verified': True}

    # -------------------------------------------------------------- debugger (step 1, alpha.37)
    def _do_cpu_registers(self, _args):
        import malory_n64_cpu as cpu
        inst = self.instance()
        return cpu.registers(inst.pid, inst, read_fn=self.read_fn)

    def _do_disassemble(self, args):
        """N64 instructions at an address (KSEG0/KSEG1 or physical), as the game has them in RAM."""
        from malory_mips import decode_mips
        inst = self.instance()
        count = args.get('count', 10)
        if not isinstance(count, int) or not 1 <= count <= 64:
            raise ValueError('Disassemble 1-64 instructions')
        raw = args.get('address')
        offset = n64_offset(raw, inst.size) & ~3
        count = min(count, (inst.size - offset) // 4)
        be = self._read_n64(inst, offset, count * 4)
        le = b''.join(be[i:i + 4][::-1] for i in range(0, len(be), 4))
        segment = int(str(raw).strip(), 16) & 0xE0000000 or 0x80000000
        address = segment | offset
        rows = decode_mips(le, address, vr4300=True)
        try:
            saved = {int(p['address'], 16) & 0x1FFFFFFF: p for p in self.code.load(inst.game_id)} if inst.game_id else {}
        except RmgError:
            saved = {}
        for row, i in zip(rows, range(0, len(be), 4)):
            row['bytes'] = be[i:i + 4].hex().upper()          # N64 order, as N64 tools and GameShark codes show it
            edit = self.code.live.get(offset + i)
            row['live'] = bool(edit and edit['session'] == inst.session)
            patch = next((p for at, p in saved.items() if at <= offset + i < at + len(p.get('after', '')) // 2), None)
            row['patch'] = {'id': patch['id'], 'name': patch['name'], 'enabled': bool(patch.get('enabled')),
                            'before': patch['before'], 'after': patch['after']} if patch else None
        return {'address': f'0x{address:08X}', 'rows': rows, 'decoder': 'Capstone (MIPS III / VR4300)',
                'region': 'N64 ' + region_name(offset), 'mode': self.code.mode(inst), 'game_id': inst.game_id}

    # code edits and saved patches (alpha.41): malory_n64_code
    def _do_assemble(self, args):
        return self.code.assemble_preview(args)

    def _do_decode(self, args):
        return self.code.decode_preview(args)

    def _do_live_apply(self, args):
        return self.code.live_apply(args)

    def _do_live_undo(self, args):
        return self.code.live_undo(args)

    def _do_live_undo_all(self, args):
        return self.code.live_undo(args, everything=True)

    def _do_live_list(self, args):
        return self.code.live_list(args)

    def _do_patch_list(self, args):
        return self.code.patch_list(args)

    def _do_patch_save(self, args):
        return self.code.patch_save(args)

    def _do_patch_toggle(self, args):
        return self.code.patch_toggle(args)

    def _do_patch_rename(self, args):
        return self.code.patch_rename(args)

    def _do_patch_delete(self, args):
        return self.code.patch_delete(args)

    def _do_patch_gameshark(self, args):
        return self.code.gameshark(args)

    def _do_resolve(self, args):
        inst = self.instance()
        offset = n64_offset(args.get('address'), inst.size)
        return {'address': n64_address(offset), 'host': f'0x{inst.base + offset:X}', 'pid': inst.pid,
                'region': region_name(offset)}


def gameshark_lines(address, data):
    """Saved value (little-endian data) -> GameShark lines (80aaaaaa 00vv / 81aaaaaa vvvv)."""
    offset = n64_offset(address, 8 << 20, len(data))
    value = int.from_bytes(data, 'little')
    if len(data) == 1:
        return [f'80{offset:06X} 00{value:02X}']
    if len(data) == 2:
        return [f'81{offset:06X} {value:04X}']
    return [f'81{offset:06X} {value >> 16:04X}', f'81{offset + 2:06X} {value & 0xFFFF:04X}']


# ------------------------------------------------------------------ probe
def _environ(pid):
    env = {}
    try:
        with open(f'/proc/{pid}/environ', 'rb') as stream:
            for item in stream.read().split(b'\0'):
                key, _, value = item.partition(b'=')
                env[key.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')
    except OSError:
        pass
    return env


def _rmg_path(pid, kind, *parts):
    """A file or folder of RMG's, as the RMG process sees it (Flatpak: ~/.var/app/<id>/<kind>/RMG/...).
    kind: 'config' or 'data'."""
    env = _environ(pid)
    home = env.get('HOME', '')
    xdg = env.get('XDG_CONFIG_HOME' if kind == 'config' else 'XDG_DATA_HOME', '')
    local = '.config' if kind == 'config' else '.local/share'
    bases = [xdg, os.path.join(home, '.var/app/com.github.Rosalie241.RMG', kind) if home else '',
             os.path.join(home, local) if home else '']
    for base in filter(None, bases):
        for root in (f'/proc/{pid}/root', ''):
            path = os.path.join(root + base if root else base, 'RMG', *parts)
            if os.path.exists(path):
                return path
    return ''


def _rmg_config(pid):
    """RMG's mupen64plus.cfg as seen from the RMG process."""
    return _rmg_path(pid, 'config', 'mupen64plus.cfg')


def cpu_mode(path):
    """R4300Emulator from mupen64plus.cfg: 0 pure interpreter, 1 cached interpreter, 2 dynamic recompiler."""
    try:
        with open(path, encoding='utf-8', errors='replace') as stream:
            for line in stream:
                m = re.match(r'\s*R4300Emulator\s*=\s*(\d+)', line)
                if m:
                    return {'0': 'pure interpreter', '1': 'cached interpreter',
                            '2': 'dynamic recompiler'}.get(m.group(1), 'mode ' + m.group(1))
    except OSError:
        return None
    return None


def probe(pid, read_fn=read_process, maps_fn=maps):
    """What Malory can see of this RMG, step by step (for the Deck recon run)."""
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
    emulator = emulator_of(pid) or '?'
    add('RMG', True, f'{emulator} · PID {pid} · {packaging(pid)} · {_exe(pid) or "?"}')
    rows = maps_fn(pid)
    core = sorted({os.path.basename(name) for _lo, _hi, _p, name in rows if 'mupen64plus' in name.lower()})
    add('mupen64plus core', bool(core), ', '.join(core) or 'not loaded (no game started yet?)')
    started = time.monotonic()
    try:
        seen = survey(pid, read_fn, rows)
    except (OSError, DirectUnavailable) as exc:
        add('N64 RAM', False, f'could not read RMG memory: {exc}')
        return steps
    took = time.monotonic() - started
    total = sum(hi - lo for lo, hi in seen['regions'])
    if seen.get('how'):
        add('Memory searched', True, f'{took * 1000:.0f} ms · nothing searched: {seen["how"]} '
                                     f'(read from the core\'s own memory, {total >> 10} KiB)')
    else:
        add('Memory searched', bool(seen['regions']), f'{took * 1000:.0f} ms · ' + (' → '.join(
            ['ROM: blocks up to 128 MiB'] + seen['stages'])) +
            f' · {len(seen["regions"])} RAM-sized block(s), {total >> 20} MiB in all')
    roms = seen['roms']
    add('ROM in memory', bool(roms), '; '.join(f'{h["name"]} · {h["code"] or "?"} · CRC {h["game_id"]} · '
                                               f'{o} order · CIC {h.get("cic") or "unknown"} · boot code at '
                                               f'{", ".join(n64_address(x) for x in h["loads"])} · 0x{host:X}'
                                               for h, host, o, _b in roms[:4])
        or 'no ROM header with its boot code found (headers seen by order: ' +
        ', '.join(f'{k} {v}' for k, v in seen['rom_hits'].items()) + ')')
    if seen['boot'] and seen.get('how'):
        add('Found without a search', True, ', '.join(f'0x{b:X} {s >> 20} MiB {o}' for b, s, o in seen['boot'][:6]))
    elif seen['boot']:
        add('Found from the ROM boot code', True, ', '.join(f'0x{b:X} {s >> 20} MiB {o}' for b, s, o in seen['boot'][:6]))
    else:
        fp = seen['fingerprint']
        add('Boot fingerprint (0x80000300)', bool(fp), ', '.join(f'0x{b:X} {s >> 20} MiB {o}' for b, s, o in fp[:6])
            or 'none in either byte order')
    forget(pid)
    try:
        inst = locate_instance(pid, read_fn, lambda _pid: rows)
        add('N64 RAM', True, f'0x{inst.base:X} · {inst.size >> 20} MiB · {inst.order} byte order · found by '
                             f'{inst.found_by}')
        add('Game', bool(inst.game_id), f'{inst.title} · {inst.code or "?"} · CRC {inst.game_id} · from {inst.source}'
            if inst.game_id else 'not identified; values cannot be saved per game')
        import malory_n64_cpu                   # debugger step 0 (alpha.34): where the CPU state is
        for name, ok, detail in malory_n64_cpu.probe_steps(pid, inst, rows):
            add(name, ok, detail)
        import malory_n64_jit                   # alpha.42: Dynamic Recompiler writers
        for name, ok, detail in malory_n64_jit.probe_steps(pid, inst, rows):
            add(name, ok, detail)
    except RmgError as exc:
        add('N64 RAM', False, str(exc))
    config = _rmg_config(pid)
    mode = cpu_mode(config) if config else None
    add('CPU mode (RMG setting)', mode is not None, f'{mode} · {config}' if mode else
        'mupen64plus.cfg not found (the debugger plan needs this)')
    cheats = _rmg_path(pid, 'data', 'Cheats-User')
    add('RMG user cheats folder', bool(cheats), (cheats + ' · ' + (', '.join(sorted(os.listdir(cheats))[:5]) or 'empty'))
        if cheats else 'not found (Malory keeps N64 values itself for now)')
    return steps
