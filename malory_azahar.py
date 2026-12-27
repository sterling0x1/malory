"""Malory Azahar (Nintendo 3DS) search engine service. GPL-3.0-or-later.

Works on the emulator from outside, without scripts or the GDB stub:

* FCRAM is Azahar's single 256 MiB host allocation (``make_unique<u8[]>``), found by its
  glibc mmapped-chunk header and verified through the guest page table.
* The application's ``Memory::PageTable`` (2^20 host pointers, one per 4 KiB guest page)
  is found by voting on linear-heap pointers, then scored. It turns every FCRAM offset
  into the guest virtual address games and Gateway cheats use, restricts scans to pages
  the game actually maps, and lets the browser read guest memory while the game runs.
* Scans run in ``bin/azahar-scan.so`` (bitmap + snapshot, see native/azahar_scan.c).

Addresses shown to the user are guest virtual addresses (``0x08xxxxxx``); FCRAM offsets
(``+0x...``) are kept alongside for diagnostics and freezing.
"""
from __future__ import annotations

import ctypes
import math
import os
import re
import struct
import threading
import time

from malory_game_token import game_token, require
from malory_azahar_game import game_files, identify_process
from malory_guest_pointers import GuestPointerError, reverse_pointer_chains
from malory_azahar_cheats import (CheatLibrary, execute as run_gateway, format_azahar_file, guarded_undo,
                                      parse_code, read_azahar_file, targets, touches_code, uses_joker)

try:
    from malory_session import process_start
except Exception:  # pragma: no cover - tests import without Decky
    def process_start(pid):
        try:
            with open(f'/proc/{pid}/stat', encoding='ascii') as handle:
                return handle.read().rsplit(')', 1)[1].split()[19]
        except (OSError, IndexError):
            return ''

FCRAM_SIZE = 0x10000000           # FCRAM_N3DS_SIZE; Old 3DS titles use the first 128 MiB
FCRAM_CHUNK_WORD = 0x10001002     # glibc: 0x10000000 + 16 header rounded to pages, | IS_MMAPPED
# Newer glibc records the mmapped chunk size minus the 16-byte header (Deck: 0x10000FF2); also 2 MiB THP rounding.
FCRAM_CHUNK_WORDS_NEW = (0x10001000 - 16 | 2, 0x10200000 - 16 | 2)
TABLE_BYTES = (1 << 20) * 8
MAX_FCRAM_BLOCK = 2 << 30          # FCRAM may sit inside a larger block (searched up to 2 GiB)
PAGE = 0x1000
PAGE_SIZE = 10
TYPES = {1: ('i8', 1), 2: ('i16', 2), 3: ('i32', 4), 4: ('i64', 8), 5: ('f32', 4), 6: ('f64', 8)}
UNDO_BUDGET = 600 << 20          # RAM all saved 3DS Undo steps may take together (oldest dropped first)
OPS = {'exact': 0, 'not': 1, 'changed': 2, 'unchanged': 3, 'increased': 4, 'decreased': 5,
       'increased-by': 6, 'decreased-by': 7, 'greater': 8, 'less': 9, 'xor': 10}
NEEDS_VALUE = {'exact', 'not', 'increased-by', 'decreased-by', 'greater', 'less', 'xor'}
AUTO_TYPE = 7                    # Auto: one scan over 8-, 16- and 32-bit values (same rules as GBA/DS/PS1/PS2)
AUTO_OPS = ('exact', 'changed', 'unchanged', 'increased', 'decreased')
WIDTH_TYPE = {1: 1, 2: 2, 4: 3}  # row width -> value type
EMULATOR_NAMES = ('azahar', 'azahar-qt', 'lime3ds', 'lime3ds-qt', 'lime3ds-gui', 'citra', 'citra-qt')
VIEW_BYTES = 128


class AzaharError(RuntimeError):
    pass


def _maps(pid):
    regions = []
    with open(f'/proc/{pid}/maps', encoding='ascii', errors='replace') as handle:
        for line in handle:
            parts = line.split(None, 5)
            start, end = (int(x, 16) for x in parts[0].split('-'))
            regions.append((start, end, parts[1], parts[5].strip() if len(parts) > 5 else ''))
    return regions


def _comm(pid):
    try:
        with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as handle:
            return handle.read().strip()
    except OSError:
        return ''


SCRIPT_EXES = ('bash', 'sh', 'dash', 'zsh', 'python', 'python3', 'env', 'flatpak', 'bwrap', 'steam-runtime-launcher-service')


def _exe_name(pid):
    try:
        target = os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''
    return os.path.basename(target.replace(' (deleted)', ''))


SHARED_ANON = ('/memfd:', '[anon:', '[anon_shmem', '/dev/zero', '/dev/shm/', 'SYSV')


def _map_report(native, pid, limit=8):
    """Short description of the process's big mappings, for the error a user can screenshot: size, permissions,
    what backs it, and the glibc chunk-size word just before the data (shows whether it is one malloc block)."""
    try:
        rows = _maps(pid)
    except OSError:
        return 'unreadable'
    big = sorted((r for r in rows if r[1] - r[0] >= (64 << 20)), key=lambda r: r[0] - r[1])[:limit]
    parts = []
    for start, end, perms, path in big:
        what = 'anon' if not path else path.split('/')[-1][:18] if path.startswith('/') else path[:18]
        word = ''
        if perms.startswith('r'):
            try:
                word = f" h{int.from_bytes(native.read(pid, start + 8, 8), 'little'):X}"
            except OSError:
                word = ''
        parts.append(f'{(end - start) >> 20}M {perms} {what}{word} @{start & 0xFFFFFFFFF:X}')
    return ', '.join(parts) or 'no mapping of 64 MiB or more'


def _coalesce(regions):
    """Join touching read-write mappings into one run. The kernel can split one allocation into several VMAs
    (madvise, mprotect or THP on part of it): Deck report 3 Dec 2026, Azahar 2126.2 showed FCRAM as two touching
    128 MiB mappings, and every per-mapping size check missed it."""
    out = []
    for start, end, perms, path in sorted(regions):
        if out and start == out[-1][1]:
            out[-1] = (out[-1][0], end, out[-1][2], out[-1][3] or path)
        else:
            out.append((start, end, perms, path))
    return out


def _largest_anon(pid):
    """Largest anonymous/brk read-write mapping in bytes (cheap: one maps read)."""
    try:
        return max((end - start for start, end, perms, path in _maps(pid)
                    if perms.startswith('rw') and path in ('', '[heap]')), default=0)
    except (OSError, ValueError):
        return 0


def find_emulators():
    """Running Azahar (or Lime3DS / Citra / RetroArch + azahar_libretro) processes.

    Launchers also match by name (EmuDeck's azahar.sh, the AppImage runtime that keeps
    the .AppImage name, flatpak/bwrap wrappers), so each process is classified:
    kind 'azahar' / 'retroarch' are emulators; 'helper' is a launcher or wrapper.
    """
    found = []
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        pid = int(name)
        comm = _comm(pid)
        lower = comm.lower()
        exe = _exe_name(pid).lower()
        kind = None
        if exe in EMULATOR_NAMES or lower in EMULATOR_NAMES:
            kind = 'azahar'
        elif lower.startswith(('azahar', 'lime3ds')) or exe.startswith(('azahar', 'lime3ds')):
            # e.g. 'azahar.sh' (script), 'azahar.AppImag' (AppImage FUSE runtime), 'azahar-2126.2'
            script = exe in SCRIPT_EXES or lower.endswith(('.sh', '.py')) or '.appimag' in lower or '.appimage' in exe
            kind = 'helper' if script else 'azahar'
        elif lower.startswith('retroarch'):
            try:
                with open(f'/proc/{pid}/maps', encoding='ascii', errors='replace') as handle:
                    if any('azahar_libretro' in line or 'citra_libretro' in line for line in handle):
                        kind = 'retroarch'
            except OSError:
                pass
        if kind:
            largest = _largest_anon(pid)
            found.append({'pid': pid, 'name': comm, 'exe': exe, 'kind': kind,
                          'starttime': str(process_start(pid)),
                          'largest_mib': round(largest / (1 << 20)), 'has_ram': largest >= FCRAM_SIZE})
    return sorted(found, key=lambda p: p['pid'])


def _describe(proc):
    what = {'helper': 'launcher/wrapper', 'retroarch': 'RetroArch'}.get(proc['kind'], 'emulator')
    return f"PID {proc['pid']} {proc['name']} ({what}, largest block {proc['largest_mib']} MiB)"


def parse_value(text, type_id):
    """Return (iv, fv, tol) for the native engine. Floats get a tolerance of half the last
    typed decimal place, so '12.5' matches 12.46…12.54 and '100' matches 99.5…100.5."""
    if not isinstance(text, (str, int, float)):
        raise ValueError('Enter a value')
    text = str(text).strip()
    if not text:
        raise ValueError('Enter a value')
    name, width = TYPES[type_id]
    if name.startswith('f'):
        try:
            fv = float(text)
        except ValueError as exc:
            raise ValueError('Enter a decimal number') from exc
        if not math.isfinite(fv):
            raise ValueError('Enter a finite number')
        decimals = len(text.split('.', 1)[1]) if '.' in text else 0
        return 0, fv, max(0.5 * 10 ** -decimals, 1e-9)
    try:
        # Hex needs an explicit 0x; everything else is decimal. The DigitRoller pads with
        # leading zeros ('0009953323'), which int(text, 0) rejects.
        hexed = re.fullmatch(r'([+-]?)0[xX]([0-9a-fA-F]+)', text)
        iv = int(hexed.group(1) + hexed.group(2), 16) if hexed else int(text, 10)
    except ValueError as exc:
        raise ValueError('Enter a whole number') from exc
    bits = width * 8
    if not -(1 << (bits - 1)) <= iv < (1 << bits):
        raise ValueError(f'{name} values must fit in {bits} bits')
    return iv, float(iv), 0.0


def encode_value(text, type_id):
    name, width = TYPES[type_id]
    iv, fv, _ = parse_value(text, type_id)
    if name == 'f32':
        return struct.pack('<f', fv)
    if name == 'f64':
        return struct.pack('<d', fv)
    return (iv & ((1 << (width * 8)) - 1)).to_bytes(width, 'little')


def format_value(raw, type_id):
    """Raw little-endian integer bits -> display string (8/16-bit unsigned, 32/64 signed)."""
    name, width = TYPES[type_id]
    raw &= (1 << (width * 8)) - 1
    if name == 'f32':
        value = struct.unpack('<f', raw.to_bytes(4, 'little'))[0]
        return f'{value:.6g}'
    if name == 'f64':
        value = struct.unpack('<d', raw.to_bytes(8, 'little'))[0]
        return f'{value:.10g}'
    if width >= 4 and raw >= 1 << (width * 8 - 1):
        raw -= 1 << (width * 8)
    return str(raw)


def gateway_code(vaddr, type_id, raw_bytes, name='Malory'):
    """Gateway / Action Replay code (the format Azahar's cheat manager loads)."""
    _, width = TYPES[type_id]
    lines = [f'[{name}]']
    base = vaddr & 0xF0000000
    if base:
        lines.append(f'D3000000 {base:08X}')
    offset = vaddr & 0x0FFFFFFF
    if width == 8:
        low, high = struct.unpack('<II', raw_bytes)
        lines += [f'0{offset:07X} {low:08X}', f'0{offset + 4:07X} {high:08X}']
    else:
        value = int.from_bytes(raw_bytes, 'little')
        code = {4: '0', 2: '1', 1: '2'}[width]
        lines.append(f'{code}{offset:07X} {value:08X}')
    if base:
        lines.append('D2000000 00000000')
    return '\n'.join(lines)


class _Native:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        L, u64, i64, i32, vp = self.lib, ctypes.c_uint64, ctypes.c_int64, ctypes.c_int, ctypes.c_void_p
        P64, P32, P8 = ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint8)
        sig = {
            'az_read': (i64, [i32, u64, vp, u64]),
            'az_write': (i64, [i32, u64, ctypes.c_char_p, u64]),
            'az_read_many': (i64, [i32, P64, i64, i32, P64]),
            'az_find_chunk': (i64, [i32, u64, u64, u64, P64, i64]),
            'az_find_chunk_range': (i64, [i32, u64, u64, u64, u64, P64, i64]),
            'az_table_vote': (i64, [i32, u64, u64, u64, u64, P64, P32, i64]),
            'az_table_score': (i64, [i32, u64, u64, u64, P64]),
            'az_table_reverse': (i64, [i32, u64, u64, u64, ctypes.POINTER(ctypes.c_int32), P8]),
            'az_scan_open': (vp, [ctypes.c_char_p, i32, u64, u64, i32, P8]),
            'az_scan_close': (None, [vp]),
            'az_scan_first': (i64, [vp, i32, i64, ctypes.c_double, ctypes.c_double]),
            'az_scan_next': (i64, [vp, i32, i64, ctypes.c_double, ctypes.c_double]),
            'az_scan_count': (i64, [vp]),
            'az_scan_last_ms': (ctypes.c_double, [vp]),
            'az_scan_last_bytes': (i64, [vp]),
            'az_scan_page': (i64, [vp, i64, i64, P64, P64, P64]),
            'az_scan_drop': (i32, [vp, u64]),
            'az_scan_open_auto': (vp, [ctypes.c_char_p, i32, u64, u64, P8]),
            'az_scan_page_w': (i64, [vp, i64, i64, P64, P64, P64, ctypes.POINTER(ctypes.c_uint32)]),
            'az_scan_push': (i64, [vp, u64]),
            'az_scan_undo': (i64, [vp]),
            'az_scan_depth': (i32, [vp]),
            'az_scan_forget': (None, [vp]),
            'az_scan_set_be': (None, [vp, i32]),
        }
        for name, (res, args) in sig.items():
            fn = getattr(L, name)
            fn.restype, fn.argtypes = res, args

    def read(self, pid, address, length):
        buf = ctypes.create_string_buffer(length)
        got = self.lib.az_read(pid, address, buf, length)
        if got < 0:
            raise OSError(-got, os.strerror(-got))
        return buf.raw[:got]

    def write(self, pid, address, data):
        put = self.lib.az_write(pid, address, data, len(data))
        if put != len(data):
            raise OSError(-put if put < 0 else 5, 'Memory write failed')


class _GuestMemory:
    """Gateway engine memory view: guest virtual reads/writes through the page table.
    Unmapped reads return 0 and unmapped writes are dropped, like Azahar's Memory::Read.
    Writes into the process image are queued so the caller can route them through GDB
    (which flushes Azahar's JIT cache)."""

    def __init__(self, service, target):
        self.service, self.target = service, target
        self.pages = {}
        self.code_writes = []
        self.cheat_id = None

    def _host(self, vaddr):
        page = vaddr >> 12
        if page not in self.pages:
            raw = self.service.native().read(self.target['pid'], self.target['table'] + 8 * page, 8)
            self.pages[page] = int.from_bytes(raw, 'little')
        base = self.pages[page]
        return base + (vaddr & 0xFFF) if base else 0

    def read_bytes(self, vaddr, length):
        out = bytearray()
        while len(out) < length:
            at = (vaddr + len(out)) & 0xFFFFFFFF
            take = min(length - len(out), PAGE - (at & 0xFFF))
            host = self._host(at)
            out += self.service.native().read(self.target['pid'], host, take) if host else bytes(take)
        return bytes(out)

    def write_bytes(self, vaddr, data):
        if 0x00100000 <= vaddr < 0x08000000:
            # Remember what the game had here so switching the cheat off can restore it.
            if self.cheat_id:
                undo = self.service._code_undo.setdefault(self.cheat_id, {})
                original = undo[vaddr][0] if vaddr in undo else self.read_bytes(vaddr, len(data))
                undo[vaddr] = (original, bytes(data))
            if self.service._code_writer:
                self.code_writes.append((vaddr, bytes(data)))
                return
        at = 0
        while at < len(data):
            addr = (vaddr + at) & 0xFFFFFFFF
            take = min(len(data) - at, PAGE - (addr & 0xFFF))
            host = self._host(addr)
            if host:
                self.service.native().write(self.target['pid'], host, data[at:at + take])
            at += take

    def read(self, vaddr, width):
        return int.from_bytes(self.read_bytes(vaddr, width), 'little')

    def write(self, vaddr, width, value):
        self.write_bytes(vaddr, (value & ((1 << (width * 8)) - 1)).to_bytes(width, 'little'))


class AzaharService:
    """Serialized request handler; one discovery + scan session per emulator process."""

    def __init__(self, scratch_dir, library=None, cheats_dir=None, user_home=None):
        self.scratch_dir = scratch_dir
        self.cheats = CheatLibrary(cheats_dir or os.path.join(os.path.dirname(scratch_dir), 'azahar-cheats'))
        self.user_home = user_home or os.path.expanduser('~')
        self._identity = None      # (pid, starttime) -> identify_process() result
        self._peek_cache = {}     # PID -> (current open game files, read-only game metadata, timestamp)
        self._code_undo = {}      # cheat id -> {vaddr: (original bytes, written bytes)}
        self._pending_revert = []  # (vaddr, original, written), restored by the runner
        self._running_title = None
        self._code_writer = None   # optional fn(vaddr, bytes) -> bool (GDB path flushes the JIT)
        self._runtime = {}         # cheat id -> last run note
        self._library_cache = {}   # title id -> (mtime, data)
        self._enabled_check = (0.0, False)
        here = os.path.dirname(os.path.abspath(__file__))
        self.library_path = library or os.path.join(here, 'bin', 'azahar-scan.so')
        self._native = None
        self._lock = threading.RLock()
        self._selected = 0
        self._target = None       # discovery: pid, starttime, fcram, table, method
        self._reverse = None      # (timestamp, vpage list, mask bytes, mapped count)
        self._scan = None         # native handle
        self._scan_info = None
        self._freezes = {}
        self._freeze_thread = None
        self._freeze_stop = threading.Event()
        self._hint = 0

    # ---------------------------------------------------------------- plumbing
    def native(self):
        if self._native is None:
            if not os.path.isfile(self.library_path):
                raise AzaharError('bin/azahar-scan.so is missing from this install')
            self._native = _Native(self.library_path)
        return self._native

    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported Azahar request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (AzaharError, GuestPointerError, ValueError, OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        self._stop_freezer()
        with self._lock:
            self._close_scan()

    def set_code_writer(self, writer):
        self._code_writer = writer

    def start_background(self):
        """Run enabled library cheats whenever their game is running (called by main.py)."""
        self._start_freezer()

    # -------------------------------------------------------------- discovery
    def _candidates(self, hint=0):
        """Processes to try, best first: explicit choice, the process picked in Malory
        (hint), then emulators that own a 256 MiB block, then other emulators."""
        running = find_emulators()
        if self._selected:
            chosen = [p for p in running if p['pid'] == self._selected]
            if not chosen and _largest_anon(self._selected) >= FCRAM_SIZE:
                chosen = [{'pid': self._selected, 'name': _comm(self._selected), 'exe': _exe_name(self._selected),
                           'kind': 'azahar', 'starttime': str(process_start(self._selected)),
                           'largest_mib': _largest_anon(self._selected) >> 20, 'has_ram': True}]
            if not chosen:
                raise AzaharError(f'Azahar PID {self._selected} is no longer running')
            return chosen, running
        if hint and not any(p['pid'] == hint for p in running):
            largest = _largest_anon(hint)
            if largest >= FCRAM_SIZE:  # a manually chosen process under another name
                running.append({'pid': hint, 'name': _comm(hint), 'exe': _exe_name(hint), 'kind': 'azahar',
                                'starttime': str(process_start(hint)), 'largest_mib': round(largest / (1 << 20)),
                                'has_ram': True})
        order = sorted((p for p in running if p['kind'] != 'helper'),
                       key=lambda p: (p['pid'] != hint, not p['has_ram'], p['kind'] != 'azahar', -p['pid']))
        if not order:
            if running:
                raise AzaharError('Only Azahar launchers are running (' + '; '.join(map(_describe, running)) +
                                  '). Start a game so the emulator itself is running')
            raise AzaharError('Azahar is not running. Start a 3DS game in Azahar first')
        return order, running

    def _discover(self, force=False, hint=None):
        if hint is not None:
            self._hint = hint if isinstance(hint, int) and hint > 1 else 0
        cached = self._target
        if cached and not force and str(process_start(cached['pid'])) == cached['starttime'] \
                and (not self._selected or self._selected == cached['pid']):
            if self._table_still_valid(cached):
                return cached
        candidates, running = self._candidates(self._hint)
        native = self.native()
        problems = []
        for proc in candidates:
            pid, starttime = proc['pid'], proc['starttime']
            try:
                # Anonymous mmaps and the brk heap (glibc may serve big chunks from either).
                # Anonymous mmaps and the brk heap, plus memfd / named anonymous memory (a shared-memory arena
                # for FCRAM is how fastmem-style emulators lay it out).
                regions = _coalesce([r for r in _maps(pid) if r[2].startswith('rw') and
                                     (r[3] in ('', '[heap]') or r[3].startswith(SHARED_ANON))])
                fcram, method = self._find_fcram(native, pid, regions)
            except (AzaharError, OSError) as exc:
                problems.append(_describe(proc) + ': ' + str(exc))
                if proc.get('kind') == 'azahar':
                    problems.append('memory map: ' + _map_report(native, pid))
                continue
            table, votes = self._find_table(native, pid, regions, fcram)
            if cached and (cached['pid'] != pid or cached['starttime'] != starttime):
                self._close_scan()
                self._freezes.clear()  # never carry quick freezes into another process
            self._target = {'pid': pid, 'starttime': starttime, 'name': proc['name'], 'kind': proc['kind'],
                            'fcram': fcram, 'fcram_method': method, 'table': table, 'table_votes': votes,
                            'checked': [_describe(p) for p in running], 'found_at': time.monotonic()}
            self._reverse = None
            return self._target
        helpers = [_describe(p) for p in running if p['kind'] == 'helper']
        raise AzaharError('Could not find 3DS memory. Checked ' + '; '.join(problems + helpers) +
                          '. Is a game running (not just the menu)? Pick the emulator with Process ▸')

    def _find_fcram(self, native, pid, regions):
        out = (ctypes.c_uint64 * 8)()
        hits = []
        for start, end, _, _ in regions:
            if end - start < FCRAM_SIZE + PAGE:
                continue
            n = native.lib.az_find_chunk(pid, start, end - FCRAM_SIZE, FCRAM_CHUNK_WORD, out, 8)
            hits += [out[i] + 16 for i in range(max(n, 0))]
        if not hits:
            # Newer glibc (Steam Deck, 3 Dec 2026) writes the mmapped chunk's size without the 16-byte header:
            # 0x10000FF2 instead of 0x10001002 (also with THP rounding). The data is still 16 bytes in; the page
            # table must confirm it, since this word is less specific than the classic one.
            for word in FCRAM_CHUNK_WORDS_NEW:
                for start, end, _, _ in regions:
                    if end - start < FCRAM_SIZE + PAGE:
                        continue
                    n = native.lib.az_find_chunk(pid, start, end - FCRAM_SIZE, word, out, 8)
                    for base in (out[i] + 16 for i in range(max(n, 0))):
                        if self._find_table(native, pid, regions, base)[0]:
                            return base, 'glibc chunk header (newer glibc, verified by page table)'
        if not hits:
            # glibc tuned for huge pages rounds big mmaps up to 2 MiB: accept nearby sizes.
            for start, end, _, _ in regions:
                if end - start < FCRAM_SIZE + PAGE:
                    continue
                n = native.lib.az_find_chunk_range(pid, start, end - FCRAM_SIZE, FCRAM_SIZE + PAGE,
                                                   FCRAM_SIZE + (4 << 20), out, 8)
                hits += [out[i] + 16 for i in range(max(n, 0))]
        if len(hits) == 1:
            return hits[0], 'glibc chunk header'
        if hits:
            # Several 256 MiB chunks (unusual): the page table decides.
            for base in hits:
                if self._find_table(native, pid, regions, base)[0]:
                    return base, 'glibc chunk header (verified by page table)'
            return hits[0], 'glibc chunk header'
        # Other allocators: a block of (about) 256 MiB that the page table points into.
        sized = [r for r in regions if FCRAM_SIZE <= r[1] - r[0] <= FCRAM_SIZE + (4 << 20)]
        for start, _, _, _ in sorted(sized, key=lambda r: r[1] - r[0]):
            for base in (start + 16, start, start + 64, start + 4096):
                if self._find_table(native, pid, regions, base)[0]:
                    return base, 'mapping size (verified by page table)'
        # FCRAM inside a larger block at an unknown page offset (Deck report, 3 Dec 2026: a 274 MiB block and no
        # 256 MiB one). The page table gives the offset: see _fcram_inside.
        for start, end, _, _ in sorted((r for r in regions if FCRAM_SIZE < r[1] - r[0] <= MAX_FCRAM_BLOCK),
                                       key=lambda r: r[1] - r[0]):
            base = self._fcram_inside(native, pid, regions, start, end)
            if base is not None:
                return base, 'inside a larger block (offset from the page table)'
        sizes = sorted((r[1] - r[0] for r in regions), reverse=True)[:4]
        raise AzaharError('no 256 MiB FCRAM block (largest blocks ' +
                          ', '.join(f'{n >> 20}' for n in sizes) + ' MiB)')

    def _fcram_inside(self, native, pid, regions, start, end):
        """FCRAM at an unknown page offset d inside [start, end).

        Voting with the whole block as the pointer range still finds the page table, shifted: every linear-heap
        entry table[L + p] = start + d + 4096 p votes for table - 8 (d / 4096). The true table is the shifted
        candidate + 8k for the one k where the process image starts: entries 0..0xFF (below 1 MiB) are all null
        and entry 0x100 (vaddr 0x00100000) is a page pointer into the block. Any other k either puts a non-null
        code entry or the allocation's header below 1 MiB, or no page pointer at 0x100. The result is then scored
        like any page table (FCRAM pointers dominate)."""
        kmax = (end - start - FCRAM_SIZE) // PAGE
        bases = (ctypes.c_uint64 * 16)()
        votes = (ctypes.c_uint32 * 16)()
        shifted = {}
        for lo, hi, _, _ in regions:
            if hi - lo < TABLE_BYTES:
                continue
            n = native.lib.az_table_vote(pid, lo, hi, start, end - start, bases, votes, 16)
            for i in range(max(n, 0)):
                shifted[bases[i]] = max(shifted.get(bases[i], 0), votes[i])
        stats = (ctypes.c_uint64 * 5)()
        for base, count in sorted(shifted.items(), key=lambda kv: -kv[1])[:8]:
            if count < 16:
                continue
            try:
                window = native.read(pid, base, 8 * (kmax + 0x101))
            except OSError:
                continue
            words = struct.unpack(f'<{len(window) // 8}Q', window[:len(window) // 8 * 8])
            nonzero = [0]                                   # prefix counts: "0..0xFF all null" in O(1) per k
            for w in words:
                nonzero.append(nonzero[-1] + (w != 0))
            for k in range(min(kmax + 1, len(words) - 0x100)):
                code = words[k + 0x100]
                if not (start <= code < end and not (code - start) % PAGE) or nonzero[k + 0x100] - nonzero[k]:
                    continue
                fcram = start + k * PAGE
                table = base + 8 * k
                if native.lib.az_table_score(pid, table, fcram, FCRAM_SIZE, stats) < 0:
                    continue
                if stats[3] and stats[4] and stats[0] >= stats[2]:
                    return fcram
        return None

    def _find_table(self, native, pid, regions, fcram):
        bases = (ctypes.c_uint64 * 16)()
        votes = (ctypes.c_uint32 * 16)()
        candidates = {}
        for start, end, _, _ in regions:
            if end - start < TABLE_BYTES:
                continue
            # Skip the FCRAM bytes themselves (adjacent mmaps can merge into one VMA).
            for lo, hi in ((start, min(end, fcram)), (max(start, fcram + FCRAM_SIZE), end)):
                if hi - lo < TABLE_BYTES:
                    continue
                n = native.lib.az_table_vote(pid, lo, hi, fcram, FCRAM_SIZE, bases, votes, 16)
                for i in range(max(n, 0)):
                    candidates[bases[i]] = max(candidates.get(bases[i], 0), votes[i])
        best, best_score = None, (-1, -1)
        stats = (ctypes.c_uint64 * 5)()
        for base, count in sorted(candidates.items(), key=lambda kv: -kv[1])[:24]:
            if count < 16:
                continue
            if native.lib.az_table_score(pid, base, fcram, FCRAM_SIZE, stats) < 0:
                continue
            if not stats[3] or stats[2] > stats[0]:
                continue  # vaddrs below 1 MiB must be unmapped; FCRAM pointers must dominate
            score = (int(stats[4]), int(stats[0]))
            if score > best_score:
                best, best_score = base, score
        return best, candidates.get(best, 0) if best else 0

    def _table_still_valid(self, target):
        if not target.get('table'):
            # No page table yet (game still booting): look again, but not on every call.
            return time.monotonic() - target.get('found_at', 0) < 3
        stats = (ctypes.c_uint64 * 5)()
        ok = self.native().lib.az_table_score(target['pid'], target['table'], target['fcram'], FCRAM_SIZE, stats)
        return ok > 0 and stats[3]

    def _reverse_map(self, target, max_age=2.0):
        if not target.get('table'):
            return None
        now = time.monotonic()
        if self._reverse and now - self._reverse[0] < max_age:
            return self._reverse
        pages = FCRAM_SIZE // PAGE
        vpages = (ctypes.c_int32 * pages)()
        mask = (ctypes.c_uint8 * pages)()
        mapped = self.native().lib.az_table_reverse(target['pid'], target['table'], target['fcram'],
                                                    FCRAM_SIZE, vpages, mask)
        if mapped < 0:
            raise AzaharError('The game page table could not be read; press Connect again')
        self._reverse = (now, vpages, mask, mapped)
        return self._reverse

    def _vaddr(self, offset, target):
        rev = self._reverse_map(target)
        if not rev:
            return None
        vpage = rev[1][offset // PAGE]
        return None if vpage < 0 else (vpage << 12) | (offset & 0xFFF)

    def _host_of_vaddr(self, target, vaddr, length=1):
        """Translate a guest virtual range (within one page) to a host address."""
        if not target.get('table'):
            raise AzaharError('Guest addresses need the game page table; press Connect again')
        if (vaddr & 0xFFF) + length > PAGE:
            raise AzaharError('Range crosses a 4 KiB page')
        entry = self.native().read(target['pid'], target['table'] + 8 * (vaddr >> 12), 8)
        host = int.from_bytes(entry, 'little')
        if not host:
            raise AzaharError(f'Guest address 0x{vaddr:08X} is not mapped by the game')
        return host + (vaddr & 0xFFF)

    def _offset_of_vaddr(self, target, vaddr):
        host = self._host_of_vaddr(target, vaddr)
        offset = host - target['fcram']
        if not 0 <= offset < FCRAM_SIZE:
            raise AzaharError(f'0x{vaddr:08X} is not 3DS FCRAM (VRAM or I/O)')
        return offset

    # ------------------------------------------------------------- actions
    def _status_payload(self, target):
        rev = self._reverse_map(target) if target.get('table') else None
        info = self._scan_info or {}
        return {'pid': target['pid'], 'starttime': target['starttime'], 'process': target['name'],
                'kind': target['kind'], 'fcram': f"0x{target['fcram']:X}", 'fcram_method': target['fcram_method'],
                'page_table': f"0x{target['table']:X}" if target.get('table') else None,
                'mapped_mib': round(rev[3] * PAGE / (1 << 20), 1) if rev else None,
                'round': info.get('round', 0), 'count': info.get('count', 0),
                'type': info.get('type'), 'mode': info.get('mode'),
                'freezes': len(self._freezes), 'gdb_hint': target['kind'] == 'azahar',
                'selected': self._selected, 'checked': target.get('checked', []),
                'game': self._game_summary(target)}

    def _peek_game(self, proc):
        """Identify a listed 3DS title without binding, pausing or attaching."""
        try:
            key = (proc['pid'], proc['starttime'], game_files(proc['pid']))
            cached = self._peek_cache.get(proc['pid'])
            if cached and cached[0] == key and (cached[1] or time.monotonic() - cached[2] < 5):
                return cached[1]
            game = identify_process(proc['pid']).get('game')
            summary = ({k: game.get(k) for k in ('title_id', 'name', 'short_name', 'publisher', 'product_code',
                                                  'icon', 'file', 'encrypted', 'compressed', 'version')} if game else None)
            self._peek_cache[proc['pid']] = (key, summary, time.monotonic())
            return summary
        except Exception:
            return None

    def _do_processes(self, _args):
        rows = find_emulators()
        for row in rows:
            if row.get('kind') in ('azahar', 'retroarch'):
                row['game'] = self._peek_game(row)
        return {'processes': rows, 'selected': self._selected}

    def _do_select_process(self, args):
        pid = args.get('pid', 0)
        if not isinstance(pid, int) or pid < 0:
            raise ValueError('Choose an Azahar process')
        if pid and pid not in [p['pid'] for p in find_emulators()] and _largest_anon(pid) < FCRAM_SIZE:
            raise AzaharError('That process is not a running Azahar emulator')
        self._selected = pid
        self._close_scan()
        self._target = None
        return {'selected': pid}

    def _do_status(self, args):
        if args.get('force'):
            return self._do_connect(args)
        try:
            return self._status_payload(self._discover(hint=args.get('hint')))
        except AzaharError as exc:
            # Memory not found yet: still name the game. The process list could name it, so the bound card must
            # too (Deck report 3 Dec 2026: "title not identified" while the finder showed Pokémon Ultra Sun).
            # Scans report the memory problem themselves.
            pid = self._selected or (self._target or {}).get('pid')
            proc = next((p for p in find_emulators() if p.get('pid') == pid), None) if pid else None
            return {'pid': pid, 'memory': False, 'error': str(exc),
                    'game': self._peek_game(proc) if proc else None}

    def _do_connect(self, args):
        return self._status_payload(self._discover(force=bool(args.get('force')), hint=args.get('hint')))

    def _do_diagnose(self, _args):
        started = time.monotonic()
        target = self._discover(force=True)
        payload = self._status_payload(target)
        payload['discovery_ms'] = round((time.monotonic() - started) * 1000)
        payload['table_votes'] = target['table_votes']
        return payload

    def _close_scan(self):
        if self._scan:
            self.native().lib.az_scan_close(self._scan)
        self._scan, self._scan_info = None, None

    def _do_reset(self, _args):
        self._close_scan()
        return {'round': 0, 'count': 0}

    def _require_scan(self):
        if not self._scan:
            raise AzaharError('Start a first scan')
        target = self._discover()
        if target['pid'] != self._scan_info['pid'] or target['starttime'] != self._scan_info['starttime']:
            self._close_scan()
            raise AzaharError('Azahar restarted or changed game; start a new scan')
        return target

    def _do_pointer_scan(self, args):
        """Experimental read-only 3DS guest-VA pointer search (no GDB needed).

        Spread a bounded sample across mapped FCRAM instead of saturating the
        first few MiB. A complete scan requires covering all mapped pages.
        This is correctness groundwork, not a replacement for PointerMap v2.
        """
        target_address = args.get('address')
        try:
            budget_mib = int(args.get('budget_mib', 32))
            depth = int(args.get('depth', 3))
            offset = int(str(args.get('max_offset', '0x400')), 0)
        except (TypeError, ValueError) as exc:
            raise GuestPointerError('Enter a valid guest pointer depth, offset and scan budget') from exc
        if not 1 <= budget_mib <= 256:
            raise GuestPointerError('3DS pointer budget must be between 1 and 256 MiB')
        current = self._discover()
        reverse = self._reverse_map(current, max_age=0)
        if reverse is None:
            raise AzaharError('3DS page-table mapping is not available')
        pid, starttime = current['pid'], str(current['starttime'])
        all_pages = [i for i, virt in enumerate(reverse[1]) if virt >= 0]
        if not all_pages:
            raise AzaharError('No mapped 3DS game pages available for pointer scanning')
        maximum_pages = budget_mib * (1 << 20) // PAGE
        stride = max(1, (len(all_pages) + maximum_pages - 1) // maximum_pages)
        selected_pages = all_pages[::stride][:maximum_pages]
        checks = [0]

        def still_valid():
            checks[0] += 1
            if checks[0] % 128:
                return True
            return str(process_start(pid)) == starttime and self._table_still_valid(current)

        def source():
            for page in selected_pages:
                virtual = int(reverse[1][page]) << 12
                address = current['fcram'] + page * PAGE
                yield virtual, self.native().read(pid, address, PAGE)

        result = reverse_pointer_chains(
            source, target_address, width=4, max_depth=depth,
            max_offset=offset, budget_bytes=len(selected_pages) * PAGE,
            max_results=100, still_valid=still_valid)
        if str(process_start(pid)) != starttime or not self._table_still_valid(current):
            raise AzaharError('Game changed during the pointer scan; discard these results')
        result.update({'pid': pid, 'starttime': starttime, 'address_space': 'guest',
                       'mapped_mib': round(len(all_pages) * PAGE / (1 << 20), 2),
                       'selected_mib': round(len(selected_pages) * PAGE / (1 << 20), 2),
                       'coverage_percent': round(100 * len(selected_pages) / len(all_pages), 2),
                       'sample_stride': stride, 'experimental': True})
        if len(selected_pages) < len(all_pages):
            result['bounded'] = True
            result['notice'] = ('Sampled only part of mapped 3DS memory. '
                                'A missing chain does NOT mean no pointer exists.')
        return result

    def _do_first(self, args):
        type_id = args.get('type', 3)
        auto = type_id == AUTO_TYPE
        if type_id not in TYPES and not auto:
            raise ValueError('Choose a value type')
        mode = args.get('mode', 'exact')
        if mode not in ('exact', 'unknown', 'xor'):
            raise ValueError('First scan is Exact, Unknown or XOR')
        if mode == 'xor' and type_id not in (1, 2, 3, 4):
            raise ValueError('XOR works with whole-number types (8, 16, 32 or 64-bit)')
        iv, fv, tol = (0, 0.0, 0.0) if mode == 'unknown' else parse_value(args.get('value'), 3 if auto else type_id)
        xor_last = iv if mode == 'xor' else None   # XOR: the shown value now; memory is a snapshot (like Unknown)
        if auto and not 0 <= iv <= 0xFFFFFFFF:
            raise ValueError('Auto looks for whole numbers from 0 to 4294967295')
        target = self._discover()
        self._close_scan()
        rev = self._reverse_map(target, max_age=0)
        mask = rev[2] if rev and rev[3] else None
        os.makedirs(self.scratch_dir, exist_ok=True)
        lib = self.native().lib
        handle = (lib.az_scan_open_auto(self.scratch_dir.encode(), target['pid'], target['fcram'], FCRAM_SIZE, mask)
                  if auto else
                  lib.az_scan_open(self.scratch_dir.encode(), target['pid'], target['fcram'], FCRAM_SIZE, type_id, mask))
        if not handle:
            raise AzaharError('Could not create the scan files (disk full?)')
        self._scan = handle
        count = self.native().lib.az_scan_first(handle, 1 if mode in ('unknown', 'xor') else 0, iv, fv, tol)
        if count < 0:
            self._close_scan()
            raise OSError(-count, 'Reading Azahar memory failed: ' + os.strerror(-count))
        self._scan_info = {'pid': target['pid'], 'starttime': target['starttime'], 'type': type_id,
                           'mode': mode, 'round': 1, 'count': count, 'xor_last': xor_last,
                           'scope': 'game pages' if mask else 'all FCRAM'}
        return self._page_payload(target, 1, timing=True)

    def _do_next(self, args):
        target = self._require_scan()
        op = args.get('op', 'exact')
        if op not in OPS:
            raise ValueError('Unsupported refinement')
        type_id = self._scan_info['type']
        if type_id == AUTO_TYPE:
            if op not in AUTO_OPS:
                raise ValueError('Auto refines with Exact, Changed, Unchanged, Increased or Decreased')
            type_id = 3
        if (op == 'xor') != (self._scan_info.get('mode') == 'xor'):
            raise ValueError('XOR scans refine with XOR (enter the new shown value); New scan for other rules')
        iv, fv, tol = parse_value(args.get('value'), type_id) if op in NEEDS_VALUE else (0, 0.0, 0.0)
        shown = iv
        if op == 'xor':
            if iv == self._scan_info['xor_last']:
                raise ValueError('Change the value in-game first, then enter the new amount')
            iv = (self._scan_info['xor_last'] ^ iv) & ((1 << (8 * TYPES[type_id][1])) - 1)
        if self._scan_info['type'] == AUTO_TYPE and op == 'exact' and not 0 <= iv <= 0xFFFFFFFF:
            raise ValueError('Auto looks for whole numbers from 0 to 4294967295')
        lib = self.native().lib
        saved = lib.az_scan_push(self._scan, UNDO_BUDGET)          # Undo: keep this step (bounded memory)
        count = lib.az_scan_next(self._scan, OPS[op], iv, fv, tol)
        if count < 0:
            if saved == 1:
                lib.az_scan_undo(self._scan)
            raise OSError(-count, 'Reading Azahar memory failed: ' + os.strerror(-count))
        history = self._scan_info.setdefault('history', [])
        if saved == 1:
            history.append({k: v for k, v in self._scan_info.items() if k != 'history'})
            del history[:-lib.az_scan_depth(self._scan)]
        else:
            history.clear()                  # a step too big to keep breaks the chain: nothing older is reachable
            lib.az_scan_forget(self._scan)
        self._scan_info.update(round=self._scan_info['round'] + 1, count=count, last_op=op)
        if op == 'xor':
            self._scan_info['xor_last'] = shown
            self._scan_info['live_keys'] = {}
        return self._page_payload(target, 1, timing=True)

    def _do_undo(self, _args):
        target = self._require_scan()
        lib = self.native().lib
        history = self._scan_info.get('history') or []
        if not history or lib.az_scan_depth(self._scan) < 1:
            raise AzaharError('Nothing to undo')
        count = lib.az_scan_undo(self._scan)
        if count < 0:
            raise AzaharError('Nothing to undo')
        previous = history.pop()
        self._scan_info.pop('live_keys', None)
        self._scan_info.update(previous, history=history, count=count)
        return self._page_payload(target, 1)

    def _do_page(self, args):
        target = self._require_scan()
        return self._page_payload(target, args.get('page', 1))

    def _page_payload(self, target, page, timing=False):
        info = self._scan_info
        count = info['count']
        pages = max(1, -(-count // PAGE_SIZE))
        page = min(max(int(page) if isinstance(page, int) else 1, 1), pages)
        n = PAGE_SIZE
        offs, old, cur = (ctypes.c_uint64 * n)(), (ctypes.c_uint64 * n)(), (ctypes.c_uint64 * n)()
        widths = (ctypes.c_uint32 * n)()
        filled = self.native().lib.az_scan_page_w(self._scan, (page - 1) * n, n, offs, old, cur, widths)
        if filled < 0:
            raise OSError(-filled, 'Reading Azahar memory failed')
        rows = []
        type_id = info['type']
        for i in range(filled):
            vaddr = self._vaddr(offs[i], target)
            row_type = WIDTH_TYPE[widths[i]] if type_id == AUTO_TYPE else type_id
            row = {'offset': f'+0x{offs[i]:X}', 'address': f'0x{vaddr:08X}' if vaddr is not None else f'+0x{offs[i]:X}',
                   'vaddr': vaddr, 'value': format_value(cur[i], row_type),
                   'previous': format_value(old[i], row_type), 'changed': cur[i] != old[i],
                   'frozen': offs[i] in self._freezes}
            if info.get('mode') == 'xor' and info.get('xor_last') is not None:
                key = old[i] ^ info['xor_last']
                if count < 100:
                    info.setdefault('live_keys', {})[offs[i]] = key
                row.update(value=format_value(cur[i] ^ key, row_type),
                           previous=format_value(info['xor_last'], row_type), encoded=True)
            if type_id == AUTO_TYPE:
                row.update(bits=widths[i] * 8, type=row_type)
            rows.append(row)
        result = {'rows': rows, 'count': count, 'page': page, 'pages': pages, 'round': info['round'],
                  'type': type_id, 'mode': info['mode'], 'scope': info['scope'],
                  'undo_depth': len(info.get('history') or [])}
        if timing:
            lib = self.native().lib
            ms = lib.az_scan_last_ms(self._scan)
            mib = lib.az_scan_last_bytes(self._scan) / (1 << 20)
            result.update(ms=round(ms, 1), mib=round(mib, 1), mib_s=round(mib / (ms / 1000), 0) if ms > 0 else None)
        return result

    def _resolve_target_address(self, target, args):
        """Accept a guest vaddr ('0x08001234') or FCRAM offset ('+0x1234') -> FCRAM offset, vaddr."""
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'\+?0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Select a 3DS address first')
        if raw.startswith('+'):
            offset = int(raw[1:], 16)
            if offset >= FCRAM_SIZE:
                raise ValueError('FCRAM offset out of range')
            return offset, self._vaddr(offset, target)
        vaddr = int(raw, 16)
        return self._offset_of_vaddr(target, vaddr), vaddr

    def _do_edit(self, args):
        target = self._discover()
        type_id = args.get('type', (self._scan_info or {}).get('type', 3))
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        offset, vaddr = self._resolve_target_address(target, args)
        data = encode_value(args.get('value'), type_id)
        native = self.native()
        info = self._scan_info or {}
        if info.get('mode') == 'xor' and info.get('xor_last') is not None and self._scan:
            # XOR hit: memory holds shown ^ key. Keep the game's key: write new ^ key.
            if offset not in info.get('live_keys', {}) or type_id != info['type']:
                raise AzaharError('Select a current XOR result with the original width')
            mask = (1 << (8 * len(data))) - 1
            key = info['live_keys'][offset] & mask
            data = ((int.from_bytes(data, 'little') ^ key) & mask).to_bytes(len(data), 'little')
        native.write(target['pid'], target['fcram'] + offset, data)
        check = native.read(target['pid'], target['fcram'] + offset, len(data))
        if check != data:
            raise AzaharError('Write verification failed; the game may have overwritten it')
        if offset in self._freezes:
            self._freezes[offset]['data'] = data
        shown = f'0x{vaddr:08X}' if vaddr is not None else f'+0x{offset:X}'
        return {'address': shown, 'value': format_value(int.from_bytes(check, 'little'), type_id), 'verified': True}

    # ----------------------------------------------------------------- freeze
    def _do_freeze(self, args):
        target = self._discover()
        type_id = args.get('type', (self._scan_info or {}).get('type', 3))
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        offset, vaddr = self._resolve_target_address(target, args)
        width = TYPES[type_id][1]
        if args.get('value') not in (None, ''):
            data = encode_value(args['value'], type_id)
        else:
            data = self.native().read(target['pid'], target['fcram'] + offset, width)
        self._freezes[offset] = {'data': data, 'type': type_id, 'vaddr': vaddr}
        self._start_freezer()
        return {'frozen': True, 'value': format_value(int.from_bytes(data, 'little'), type_id),
                'message': f'Frozen at {format_value(int.from_bytes(data, "little"), type_id)} (100 ms refresh)'}

    def _do_unfreeze(self, args):
        target = self._discover()
        offset, _ = self._resolve_target_address(target, args)
        self._freezes.pop(offset, None)
        return {'frozen': False, 'message': 'Unfrozen'}

    def _do_freezes(self, _args):
        out = []
        for offset, item in self._freezes.items():
            v = item['vaddr']
            out.append({'address': f'0x{v:08X}' if v is not None else f'+0x{offset:X}', 'offset': f'+0x{offset:X}',
                        'type': item['type'], 'value': format_value(int.from_bytes(item['data'], 'little'), item['type'])})
        return {'freezes': out}

    def _do_unfreeze_all(self, _args):
        self._freezes.clear()
        return {'freezes': []}

    def _start_freezer(self):
        if self._freeze_thread and self._freeze_thread.is_alive():
            return
        self._freeze_stop.clear()
        self._freeze_thread = threading.Thread(target=self._runner_loop, name='azahar-cheats', daemon=True)
        self._freeze_thread.start()

    def _stop_freezer(self):
        self._freeze_stop.set()
        thread, self._freeze_thread = self._freeze_thread, None
        if thread and thread is not threading.current_thread():
            thread.join(timeout=2)

    # --------------------------------------------------------------- runner
    def _any_enabled(self):
        now = time.monotonic()
        if now - self._enabled_check[0] > 2:
            self._enabled_check = (now, self.cheats.any_enabled())
        return self._enabled_check[1]

    def _library(self, title_id):
        path = self.cheats._path(title_id)
        try:
            mtime = os.stat(path).st_mtime_ns
        except OSError:
            mtime = 0
        cached = self._library_cache.get(title_id)
        if cached and cached[0] == mtime:
            return cached[1]
        data = self.cheats.load(title_id)
        for cheat in data['cheats']:
            if cheat.get('kind') == 'gateway':
                try:
                    cheat['_lines'] = parse_code(cheat.get('code', ''))
                except ValueError:
                    cheat['_lines'] = []
        self._library_cache[title_id] = (mtime, data)
        return data

    def _note_title(self, title):
        """Track the running 3DS title; only a switch to another identified game drops the old game's state."""
        if title is None or title == self._running_title:
            return False
        changed = self._running_title is not None
        if changed:
            self._freezes.clear()
            self._close_scan()
            self._code_undo.clear()
            self._pending_revert = []
        self._running_title = title
        return changed

    def _runner_loop(self):
        last_discover = 0.0
        while not self._freeze_stop.wait(0.1):
            code_writes = []
            with self._lock:
                want = bool(self._freezes) or self._any_enabled() or bool(self._pending_revert)
                if not want:
                    continue
                target = self._target
                if target and str(process_start(target['pid'])) != target['starttime']:
                    self._freezes.clear()  # never write into a different process
                    self._target = target = None
                # Re-check every 2 s even with a target: a game restart inside the same Azahar
                # rebuilds the page table, and at boot the table may not exist yet.
                if target is None or time.monotonic() - last_discover >= 2:
                    if target is None and time.monotonic() - last_discover < 2:
                        continue
                    last_discover = time.monotonic()
                    try:
                        target = self._discover()
                    except (AzaharError, OSError):
                        continue
                for offset, item in list(self._freezes.items()):
                    try:
                        self.native().write(target['pid'], target['fcram'] + offset, item['data'])
                    except OSError:
                        pass
                game = self._game(target)
                title = game.get('title_id') if game else None
                # Only a DIFFERENT identified game drops the old one's state. "No title" happens for a moment
                # while Azahar opens or closes game files during play; it used to wipe the user's scan.
                # (Another process or a restart is caught by _discover through pid/starttime.)
                self._note_title(title)
                if title and target.get('table'):
                    code_writes = self._run_library(target, title)
                    code_writes += self._due_reverts(target)
            for vaddr, data in code_writes:  # outside our lock: the GDB path reads through us
                writer = self._code_writer
                try:
                    if not (writer and writer(vaddr, data)):
                        with self._lock:
                            self._guest_write(self._target, vaddr, data)
                except (OSError, AzaharError):
                    pass

    def _run_library(self, target, title_id):
        library = self._library(title_id)
        mem = _GuestMemory(self, target)
        for cheat in library['cheats']:
            if not cheat.get('enabled'):
                continue
            mem.cheat_id = cheat.get('id')
            try:
                if cheat.get('kind') == 'value':
                    data = cheat.get('_bytes')
                    if data is None:
                        data = cheat['_bytes'] = encode_value(cheat['value'], cheat['type'])
                    vaddr = int(cheat['address'], 16)
                    if mem.read_bytes(vaddr, len(data)) != data:
                        mem.write_bytes(vaddr, data)
                else:
                    run_gateway(cheat.get('_lines') or [], mem)
                self._runtime[cheat['id']] = {'ok': True, 'time': time.time()}
            except (OSError, AzaharError, ValueError, KeyError) as exc:
                self._runtime[cheat['id']] = {'ok': False, 'error': str(exc)}
        return mem.code_writes

    def _due_reverts(self, target):
        """Original code to write back for cheats just switched off, only where our bytes are
        still in place (never overwrite a game update or another tool's change)."""
        if not self._pending_revert:
            return []
        pending, self._pending_revert = self._pending_revert, []
        mem, out = _GuestMemory(self, target), []
        for vaddr, original, written in pending:
            try:
                if mem.read_bytes(vaddr, len(written)) == written:
                    out.append((vaddr, original))
            except OSError:
                pass
        return out

    def _queue_revert(self, cheat):
        """Schedule restoring the game code a cheat changed; returns how many places."""
        undo = {}
        if cheat.get('kind') == 'gateway':
            try:
                undo.update(guarded_undo(parse_code(cheat.get('code', ''))))
            except ValueError:
                pass
        undo.update(self._code_undo.pop(cheat.get('id'), {}))
        for vaddr, (original, written) in undo.items():
            self._pending_revert.append((vaddr, original, written))
        if undo:
            self._start_freezer()
        return len(undo)

    def _guest_write(self, target, vaddr, data):
        if not target:
            return
        at = 0
        while at < len(data):
            take = min(len(data) - at, PAGE - ((vaddr + at) & 0xFFF))
            self.native().write(target['pid'], self._host_of_vaddr(target, vaddr + at, take), data[at:at + take])
            at += take

    # -------------------------------------------------------------- game identity
    def _game(self, target):
        # Re-identify when Azahar opens a different game file (another game or a restart in
        # the same window), not just when the process changes. Listing fds is cheap; parsing
        # the ROM is not, so it only happens on a change.
        key = (target['pid'], target['starttime'], game_files(target['pid']))
        if not self._identity or self._identity[0] != key or (self._identity[1]['game'] is None and
                                                             time.monotonic() - self._identity[2] > 5):
            self._identity = (key, identify_process(target['pid']), time.monotonic())
        return self._identity[1]['game']

    def _game_summary(self, target):
        game = self._game(target)
        if not game:
            return None
        return {k: game.get(k) for k in ('title_id', 'name', 'short_name', 'publisher', 'product_code',
                                          'icon', 'file', 'encrypted', 'compressed', 'version')}

    def _azahar_cheats_dir(self, target):
        """Azahar's cheats folder, seen through the emulator's own mount namespace when possible."""
        dirs = []
        user = self._identity[1].get('user_dir') if self._identity and target else None
        if user and target:
            dirs.append(f"/proc/{target['pid']}/root{user}")
        dirs += [os.path.join(self.user_home, '.local/share/azahar-emu'),
                 os.path.join(self.user_home, '.var/app/org.azahar_emu.Azahar/data/azahar-emu')]
        for d in dirs:
            if os.path.isdir(d):
                return os.path.join(d, 'cheats'), d
        return None, None

    def _current_title(self, args):
        tid = args.get('title_id')
        if isinstance(tid, str) and re.fullmatch(r'[0-9A-Fa-f]{16}', tid):
            return tid.upper(), None
        target = self._discover()
        game = self._game(target)
        if not game or not game.get('title_id'):
            raise AzaharError('Could not identify the running 3DS game, so cheats cannot be saved for it')
        return game['title_id'], game

    def _public(self, cheat):
        out = {k: v for k, v in cheat.items() if not k.startswith('_')}
        if cheat.get('kind') == 'gateway':
            lines = cheat.get('_lines')
            if lines is None:
                try:
                    lines = parse_code(cheat.get('code', ''))
                except ValueError:
                    lines = []
            out['lines'] = len(lines)
            out['joker'] = uses_joker(lines)
            out['code_patch'] = touches_code(lines)
            out['targets'] = targets(lines)
            out['revertible'] = bool(guarded_undo(lines))
        out['runtime'] = self._runtime.get(cheat.get('id'))
        return out

    # ------------------------------------------------------------------ cheat API
    def _do_game(self, _args):
        target = self._discover()
        return {'game': self._game_summary(target)}

    def _do_cheats(self, args):
        title_id, game = self._current_title(args)
        data = self._library(title_id)
        target = self._target
        cheats_dir, _ = self._azahar_cheats_dir(target)
        azahar_file = os.path.join(cheats_dir, title_id + '.txt') if cheats_dir else None
        azahar = read_azahar_file(azahar_file) if azahar_file and os.path.isfile(azahar_file) else []
        summary = self._game_summary(target) if game and target else None
        return {'title_id': title_id, 'game': summary or {'title_id': title_id, 'name': data.get('name') or title_id},
                'cheats': [self._public(c) for c in data['cheats']],
                'others': [t for t in self.cheats.titles() if t['title_id'] != title_id],
                'azahar_file': azahar_file, 'azahar_count': len(azahar), 'running': bool(summary)}

    def _mutate(self, title_id, game, fn):
        data = self.cheats.load(title_id)
        if game and game.get('name'):
            data['name'] = game['name']
        if game and game.get('version'):
            data['game_version'] = game['version']            # recorded with saved patches (alpha.54)
        result = fn(data)
        self.cheats.save(title_id, data)
        self._library_cache.pop(title_id, None)
        self._enabled_check = (0.0, False)
        if any(c.get('enabled') for c in data['cheats']):
            self._start_freezer()
        return result

    def _do_cheat_from_address(self, args):
        title_id, game = self._current_title(args)
        target = self._discover()
        type_id = args.get('type', (self._scan_info or {}).get('type', 3))
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        _, vaddr = self._resolve_target_address(target, args)
        if vaddr is None:
            raise AzaharError('This value has no guest address, so it cannot become a cheat')
        width = TYPES[type_id][1]
        if args.get('value') not in (None, ''):
            data = encode_value(args['value'], type_id)
        else:
            data = self.native().read(target['pid'], self._host_of_vaddr(target, vaddr, width), width)
        value = format_value(int.from_bytes(data, 'little'), type_id)
        cheat = {'id': self.cheats.new_id(), 'kind': 'value', 'name': args.get('name') or f'0x{vaddr:08X} = {value}',
                 'address': f'0x{vaddr:08X}', 'type': type_id, 'value': value, 'enabled': bool(args.get('enabled', True)),
                 'created': int(time.time())}
        self._mutate(title_id, game, lambda d: d['cheats'].append(cheat))
        return {'cheat': self._public(cheat), 'title_id': title_id}

    def _do_cheat_add_gateway(self, args):
        title_id, game = self._current_title(args)
        lines = parse_code(args.get('code', ''))
        bad = [line.text for line in lines if not line.valid]
        if bad:
            raise ValueError('Invalid code line: ' + bad[0])
        code = '\n'.join(line.text for line in lines)
        cheat = {'id': self.cheats.new_id(), 'kind': 'gateway', 'name': (args.get('name') or 'New cheat').strip()[:80],
                 'code': code, 'notes': args.get('notes', ''), 'enabled': bool(args.get('enabled', False)),
                 'created': int(time.time())}
        self._mutate(title_id, game, lambda d: d['cheats'].append(cheat))
        return {'cheat': self._public(cheat), 'title_id': title_id}

    def _find(self, data, cheat_id):
        for cheat in data['cheats']:
            if cheat.get('id') == cheat_id:
                return cheat
        raise AzaharError('That cheat no longer exists')

    def _do_cheat_toggle(self, args):
        title_id, game = self._current_title(args)
        enabled = bool(args.get('enabled'))

        def change(data):
            cheat = self._find(data, args.get('id'))
            was = bool(cheat.get('enabled'))
            cheat['enabled'] = enabled
            return cheat, was
        cheat, was = self._mutate(title_id, game, change)
        restored = self._queue_revert(cheat) if was and not enabled else 0
        return {'cheat': self._public(cheat), 'restored': restored}

    def _do_cheat_update(self, args):
        title_id, game = self._current_title(args)

        def change(data):
            cheat = self._find(data, args.get('id'))
            if 'name' in args and str(args['name']).strip():
                cheat['name'] = str(args['name']).strip()[:80]
            if cheat.get('kind') == 'value' and 'value' in args:
                raw = encode_value(args['value'], cheat['type'])  # validates and normalises
                cheat['value'] = format_value(int.from_bytes(raw, 'little'), cheat['type'])
                cheat.pop('_bytes', None)
            if cheat.get('kind') == 'gateway' and 'code' in args:
                lines = parse_code(args['code'])
                new_code = '\n'.join(line.text for line in lines)
                if new_code != cheat.get('code') and cheat.get('enabled'):
                    self._queue_revert(dict(cheat))  # undo the old code before the new one runs
                cheat['code'] = new_code
            if 'notes' in args:
                cheat['notes'] = str(args['notes'])[:2000]
            return cheat
        cheat = self._mutate(title_id, game, change)
        return {'cheat': self._public(cheat)}

    def _do_cheat_delete(self, args):
        title_id, game = self._current_title(args)

        def change(data):
            gone = [c for c in data['cheats'] if c.get('id') == args.get('id')]
            if not gone:
                raise AzaharError('That cheat no longer exists')
            data['cheats'] = [c for c in data['cheats'] if c.get('id') != args.get('id')]
            return gone[0]
        gone = self._mutate(title_id, game, change)
        restored = self._queue_revert(gone) if gone.get('enabled') else 0
        return {'deleted': args.get('id'), 'restored': restored}

    def _do_cheats_import(self, args):
        title_id, game = self._current_title(args)
        cheats_dir, _ = self._azahar_cheats_dir(self._target)
        path = os.path.join(cheats_dir, title_id + '.txt') if cheats_dir else None
        if not path or not os.path.isfile(path):
            raise AzaharError('Azahar has no cheats file for this game yet')
        found = read_azahar_file(path)

        def merge(data):
            have = {(c.get('name'), c.get('code')) for c in data['cheats'] if c.get('kind') == 'gateway'}
            added = 0
            for item in found:
                try:
                    code = '\n'.join(line.text for line in parse_code(item['code']))
                except ValueError:
                    continue
                if (item['name'], code) in have:
                    continue
                data['cheats'].append({'id': self.cheats.new_id(), 'kind': 'gateway', 'name': item['name'] or 'Imported cheat',
                                       'code': code, 'notes': item.get('notes', ''), 'enabled': False,
                                       'source': 'azahar', 'created': int(time.time())})
                added += 1
            return added
        added = self._mutate(title_id, game, merge)
        return {'imported': added, 'found': len(found), 'path': path}

    def _do_cheats_export(self, args):
        title_id, game = self._current_title(args)
        cheats_dir, user_dir = self._azahar_cheats_dir(self._target)
        if not cheats_dir:
            raise AzaharError("Could not find Azahar's user folder. Start the game in Azahar once, then export")
        data = self._library(title_id)
        path = os.path.join(cheats_dir, title_id + '.txt')
        existing = read_azahar_file(path) if os.path.isfile(path) else []
        ours = []
        for cheat in data['cheats']:
            if cheat.get('kind') == 'value':
                vaddr = int(cheat['address'], 16)
                code = gateway_code(vaddr, cheat['type'], encode_value(cheat['value'], cheat['type'])).split('\n', 1)[1]
            else:
                code = cheat.get('code', '')
            # Off in Azahar by default so the same cheat is not applied twice.
            ours.append({'name': cheat['name'], 'code': code, 'notes': (cheat.get('notes') or 'Exported from Malory'),
                         'enabled': bool(args.get('enable_in_azahar')) and bool(cheat.get('enabled'))})
        names = {c['name'] for c in ours}
        merged = [c for c in existing if c['name'] not in names] + ours
        os.makedirs(cheats_dir, exist_ok=True)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(format_azahar_file(merged))
        try:  # keep the file editable by Azahar (the plugin runs as root)
            owner = os.stat(user_dir)
            for p in (cheats_dir, path):
                os.chown(p, owner.st_uid, owner.st_gid)
        except OSError:
            pass
        return {'exported': len(ours), 'kept': len(merged) - len(ours), 'path': path}

    # ---------------------------------------------------------- browser + misc
    def _do_browser_read(self, args):
        target = self._discover()
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Enter a 3DS guest address such as 0x08000000')
        address = int(raw, 16)
        length = args.get('length', VIEW_BYTES)
        if not isinstance(length, int) or not 1 <= length <= VIEW_BYTES:
            raise ValueError('Memory browser pages are limited to 128 bytes')
        token = args.get('starttime')
        if token and str(token) != target['starttime']:
            raise AzaharError('Azahar restarted; refresh before editing')
        data = bytearray()
        at = address
        while len(data) < length:
            take = min(length - len(data), PAGE - (at & 0xFFF))
            data += self.native().read(target['pid'], self._host_of_vaddr(target, at, take), take)
            at += take
        region = ('heap' if 0x08000000 <= address < 0x10000000 else 'code' if address < 0x08000000 else
                  'linear heap' if 0x14000000 <= address < 0x1C000000 or 0x30000000 <= address < 0x40000000 else
                  'VRAM' if 0x1F000000 <= address < 0x1F600000 else 'guest')
        return {'pid': target['pid'], 'starttime': target['starttime'], 'address': f'0x{address:08X}',
                'length': length, 'bytes': list(data), 'region': '3DS ' + region, 'permissions': 'rw-',
                'game': self._game_token(target)}

    def _game_token(self, target):
        game = self._game(target) or {}
        return game_token(target['pid'], target['starttime'], target['fcram'], game.get('title_id'))

    def _do_browser_write(self, args):
        target = self._discover()
        token = args.get('starttime')
        if not token:
            raise AzaharError('Read this address before editing')
        if str(token) != target['starttime']:
            raise AzaharError('Azahar restarted; refresh before editing')
        require(args, self._game_token(target), AzaharError)
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Invalid 3DS address')
        address = int(raw, 16)
        try:
            expected = bytes.fromhex(args.get('expected_hex', ''))
            replacement = bytes.fromhex(args.get('new_hex', ''))
        except (TypeError, ValueError) as exc:
            raise ValueError('Bytes must be hexadecimal') from exc
        if not expected or len(expected) != len(replacement) or len(replacement) > 8:
            raise ValueError('Original and replacement must contain the same 1–8 bytes')
        host = self._host_of_vaddr(target, address, len(replacement))
        native = self.native()
        if native.read(target['pid'], host, len(expected)) != expected:
            raise AzaharError('Original bytes changed; edit refused. Refresh before trying again')
        native.write(target['pid'], host, replacement)
        checked = native.read(target['pid'], host, len(replacement))
        if checked != replacement:
            raise AzaharError('Write verification failed; refresh to inspect the actual memory')
        return {'pid': target['pid'], 'starttime': target['starttime'], 'address': f'0x{address:08X}',
                'before': expected.hex().upper(), 'after': checked.hex().upper(),
                'length': len(replacement), 'verified': True}

    def _do_resolve(self, args):
        target = self._discover()
        offset, vaddr = self._resolve_target_address(target, args)
        return {'offset': f'+0x{offset:X}', 'vaddr': f'0x{vaddr:08X}' if vaddr is not None else None,
                'host': f"0x{target['fcram'] + offset:X}", 'pid': target['pid']}

    def _do_gateway(self, args):
        target = self._discover()
        type_id = args.get('type', (self._scan_info or {}).get('type', 3))
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        offset, vaddr = self._resolve_target_address(target, args)
        if vaddr is None:
            raise AzaharError('No guest address for this value, so no cheat code can be made')
        width = TYPES[type_id][1]
        if args.get('value') not in (None, ''):
            data = encode_value(args['value'], type_id)
        else:
            data = self.native().read(target['pid'], target['fcram'] + offset, width)
        return {'code': gateway_code(vaddr, type_id, data, args.get('name') or f'Malory 0x{vaddr:08X}')}
