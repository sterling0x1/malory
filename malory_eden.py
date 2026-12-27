"""Eden (Switch emulator) memory discovery and guarded numeric scans for Malory.

Linux Eden normally backs Switch DRAM with a memfd named ``HostMemory`` and
aliases portions of it into a very large fastmem reservation.  Neither a
memfd filename nor a binary header alone proves that a mapping is guest RAM.
Numeric scans use physical backing offsets, not invented guest virtual addresses.
All scans are bounded and edits require a matching, previously found candidate.
No ptrace attach is performed.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import struct
import sys
import threading
import time
import math

from malory_game_token import game_token, require
from malory_mgba_direct import read_process, write_process, start_time, DirectUnavailable
from malory_eden_xor import XORBaseline, XORMatcher, XORStorageError, NativeCaptureUnavailable
from malory_eden_scan import NativeExactScanner, NativeScanUnavailable
from malory_eden_memscan import EdenMemscan
from malory_eden_fastscan import EdenFastScan, FastScanUnavailable, EdenAutoScan, auto_span_reference
from malory_eden_candidates import ExactCandidates, CandidateStorageError
from malory_eden_compare import EdenComparator
from malory_game_identity import detect_switch_game

FASTMEM_BYTES = 1 << 39  # Eden x86-64: 512 GiB *virtual* reservation, not RAM.
FASTMEM_PADDING = 2 << 20
CHUNK_BYTES = 256 * 1024
MAX_SEARCH_BYTES = 32 * 1024 * 1024
MAX_MATCHES = 24
HEADER_PRESETS = {'NSO0': '4E 53 4F 30', 'NRO0': '4E 52 4F 30',
                  'MOD0': '4D 4F 44 30', 'KIP1': '4B 49 50 31'}
ANCHORS = {'MOD0': b'MOD0', 'NSO0': b'NSO0', 'NRO0': b'NRO0',
           'Pikachu UTF-8': b'Pikachu', 'Pikachu UTF-16': 'Pikachu'.encode('utf-16le'),
           'Game Freak': b'GAME FREAK', 'Nintendo': b'Nintendo'}
NUMERIC_CHUNK = 256 * 1024
NUMERIC_MAX_BUDGET = 256 * 1024 * 1024
NUMERIC_MAX_CANDIDATES = 40000
AUTO_SPAN = 64 << 20               # Auto (8/16/32-bit together): bytes per native call
AUTO_MODES = ('exact', 'changed', 'unchanged', 'increased', 'decreased')
NUMERIC_UNDO_DEPTH = 4             # Undo steps kept for Switch scans (their stores stay on disk until dropped)
# This is the native Exact helper's per-call output capacity, not a limit on
# retained candidates. All scan kinds use disk-backed, uncapped candidates.
NUMERIC_PREVIEW = 24
NUMERIC_VISIBLE_BELOW = 100
WIDTH_FORMATS = {1: '<B', 2: '<H', 4: '<I', 8: '<Q'}


class EdenUnavailable(Exception):
    pass


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    perms: str
    offset: int
    device: str
    inode: str
    name: str

    @property
    def size(self):
        return self.end - self.start


def parse_maps(text: str):
    regions = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        try:
            begin, end = (int(item, 16) for item in parts[0].split('-', 1))
            offset = int(parts[2], 16)
        except (ValueError, IndexError):
            continue
        if begin < end:
            regions.append(Region(begin, end, parts[1], offset,
                                  parts[3], parts[4], parts[5] if len(parts) > 5 else ''))
    return sorted(regions, key=lambda region: region.start)


def process_maps(pid):
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        return parse_maps(stream.read())


def _is_eden_name(name):
    base = os.path.basename(name).lower().removesuffix(' (deleted)')
    return base in ('eden', 'eden-qt', 'eden-emu', 'eden.appimage') or bool(
        re.fullmatch(r'eden[-_][a-z0-9._-]+', base))


def running_eden():
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            exe = os.readlink(f'/proc/{pid}/exe')
            with open(f'/proc/{pid}/cmdline', 'rb') as stream:
                first_arg = stream.read(512).split(b'\0', 1)[0].decode('utf-8', 'replace')
            if not (_is_eden_name(exe) or _is_eden_name(first_arg)):
                continue
            found.append((pid, start_time(pid)))
        except (OSError, ValueError):
            continue
    return sorted(found, reverse=True)


def _memory_groups(maps):
    groups = {}
    for region in maps:
        if 'memfd:HostMemory' in region.name and region.inode != '0':
            groups.setdefault((region.device, region.inode), []).append(region)
    return list(groups.values())


def _contiguous_runs(maps):
    runs = []
    for region in maps:
        if runs and region.start == runs[-1][-1].end:
            runs[-1].append(region)
        else:
            runs.append([region])
    return runs


def _adjacent_fastmem(maps, memory, backing):
    """Verify the Linux Yuzu/Eden placement seen in an active guest process.

    HostMemory allocates its backing memfd first, then a 512-GiB anonymous
    arena with 2 MiB of alignment slack. Linux can place the second mmap
    immediately *below* the backing. Adjacent unrelated VMAs often merge
    into the same contiguous run, so its total size is not a useful test.

    Do not infer addresses from adjacency alone: require an exact reservation
    boundary and every page in the reservation to be either anonymous arena
    memory or an alias of the very same HostMemory fd.
    """
    reservation_size = FASTMEM_BYTES + FASTMEM_PADDING
    if backing.size < (4 << 30) or backing.start < reservation_size:
        return None
    reservation_start = backing.start - reservation_size
    if reservation_start % FASTMEM_PADDING:
        # This check is intentionally conservative: the verified Linux case
        # has a huge-page-aligned initial mmap, so no base shift is needed.
        return None
    arena_end = reservation_start + reservation_size
    base = (reservation_start + FASTMEM_PADDING - 1) & ~(FASTMEM_PADDING - 1)
    guest_end = base + FASTMEM_BYTES
    if guest_end > arena_end:
        return None

    by_start = {region.start: i for i, region in enumerate(maps)}
    first_index = by_start.get(reservation_start)
    if first_index is None:
        return None
    first = maps[first_index]
    if first.name or first.perms not in ('rw-p', '---p'):
        return None
    aliases = []
    position = reservation_start
    for region in maps[first_index:]:
        if region.start != position or region.end > arena_end:
            return None
        if (region.device, region.inode) == (backing.device, backing.inode):
            if 'memfd:HostMemory' not in region.name or not region.perms.endswith('s'):
                return None
            if region.start < base or region.end > guest_end:
                return None
            if region.perms.startswith('r') and region.start >= base and region.end <= guest_end:
                aliases.append(region)
        elif region.name or region.perms not in ('rw-p', '---p'):
            return None
        position = region.end
        if position == arena_end:
            break
    if position != arena_end or not aliases:
        return None
    # There must not be a second physical backing or an alias outside the
    # identified reservation. A new layout must be separately verified.
    if any(region is not backing and not (reservation_start <= region.start
              and region.end <= arena_end) for region in memory):
        return None
    return base, aliases


def discover(maps):
    """Return conservative regions; only expose virtual addresses when verified.

    On x86-64 Eden reserves 512 GiB plus 2 MiB for fastmem alignment. Verify
    either a uniquely bounded reservation or the Linux adjacent-backing
    layout. If neither can be proved, only physical offsets are exposed.
    """
    groups = _memory_groups(maps)
    if not groups:
        raise EdenUnavailable('No memfd:HostMemory mappings. Start a Switch game in Eden; or this build uses the anonymous-memory fallback.')
    if len(groups) != 1:
        raise EdenUnavailable(f'{len(groups)} different HostMemory files found; cannot safely choose one')
    memory = groups[0]
    backing_candidates = [r for r in memory if r.offset == 0 and r.perms.startswith('rw')]
    if not backing_candidates:
        raise EdenUnavailable('HostMemory found, but no readable offset-zero backing region')
    backing = max(backing_candidates, key=lambda region: region.size)
    arena_candidates = []
    adjacent = _adjacent_fastmem(maps, memory, backing)
    if adjacent is not None:
        arena_candidates.append(adjacent)
    for run in _contiguous_runs(maps):
        total = run[-1].end - run[0].start
        if not FASTMEM_BYTES <= total <= FASTMEM_BYTES + FASTMEM_PADDING + (2 << 20):
            continue
        if not any(r in memory and r is not backing for r in run):
            continue
        aligned_base = (run[0].start + FASTMEM_PADDING - 1) & ~(FASTMEM_PADDING - 1)
        aliases = [r for r in run if r in memory and r is not backing
                   and r.perms.startswith('r') and r.start >= aligned_base
                   and r.end - aligned_base <= FASTMEM_BYTES]
        if aliases:
            arena_candidates.append((aligned_base, aliases))
    # Identical evidence from the two verifiers is one candidate; conflicting
    # possible bases must always fail closed.
    bases = {base for base, _ in arena_candidates}
    arena = arena_candidates[0] if len(bases) == 1 else None
    if arena:
        base, aliases = arena
        # Same physical pages may occur at several different guest addresses.
        return {'kind': 'guest-virtual', 'base': base, 'backing': backing,
                'regions': aliases, 'confirmed': True}
    # This is a physical backing offset, NOT a Switch game virtual address.
    return {'kind': 'backing-offset', 'base': None, 'backing': backing,
            'regions': [backing], 'confirmed': False}


def _encode_query(kind, value, encoding):
    if kind == 'text':
        if not value or len(value) > 128:
            raise EdenUnavailable('Enter a text pattern (1-128 characters)')
        if encoding not in ('utf8', 'utf16le'):
            raise EdenUnavailable('Unsupported text encoding')
        return value.encode('utf-8' if encoding == 'utf8' else 'utf-16le'), None
    if kind in ('hex', 'header'):
        if kind == 'header':
            value = HEADER_PRESETS.get(value.upper(), '')
        tokens = value.strip().split()
        if not 1 <= len(tokens) <= 64:
            raise EdenUnavailable('Hex signature must contain 1-64 space-separated bytes')
        if any(not re.fullmatch(r'(?:[0-9A-Fa-f]{2}|\?\?)', token) for token in tokens):
            raise EdenUnavailable('Use two-digit bytes and ?? wildcards, e.g. 4D 4F ?? 30')
        if all(token == '??' for token in tokens):
            raise EdenUnavailable('A signature cannot contain only wildcards')
        return bytes(int(t, 16) if t != '??' else 0 for t in tokens), bytes(
            0 if t == '??' else 255 for t in tokens)
    raise EdenUnavailable('Choose Text, Hex or Header search')


def _match_offsets(data, pattern, mask=None):
    """Anchor wildcard matching on its longest non-wildcard byte run."""
    if mask is None or 0 not in mask:
        at = 0
        while True:
            at = data.find(pattern, at)
            if at < 0:
                return
            yield at
            at += 1
    else:
        runs = [(m.start(), m.end()) for m in re.finditer(b'\xff+', mask)]
        lo, hi = max(runs, key=lambda span: span[1] - span[0])
        anchor = pattern[lo:hi]
        at = 0
        while True:
            at = data.find(anchor, at)
            if at < 0:
                return
            candidate = at - lo
            if 0 <= candidate <= len(data) - len(pattern) and all(
                not flag or data[candidate + i] == expected
                for i, (flag, expected) in enumerate(zip(mask, pattern))):
                yield candidate
            at += 1


class EdenService:
    def __init__(self, read_fn=read_process, maps_fn=process_maps,
                 processes_fn=running_eden, start_fn=start_time, write_fn=write_process,
                 xor_scratch_dir=None):
        self.read_fn, self.maps_fn = read_fn, maps_fn
        self.processes_fn, self.start_fn = processes_fn, start_fn
        self.write_fn = write_fn
        self.selected = 0
        self.selected_start = None
        self.lock = threading.Lock()
        self.numeric = None
        self.numeric_history = []          # Undo: earlier numeric sessions (shallow copies), newest last
        # Exact full scans run on one backend worker. The UI observes state
        # without submitting one Decky RPC for each 256 MiB internal window.
        self.auto_exact = None
        self.xor_scratch_dir = xor_scratch_dir
        self.xor_matcher = XORMatcher(os.path.join(os.path.dirname(__file__), 'bin', 'eden-xor.so'))
        self.compare_matcher = EdenComparator(os.path.join(os.path.dirname(__file__), 'bin', 'eden-compare.so'))
        # Synthetic tests/injected readers intentionally retain the Python
        # reference implementation. Only real process_vm_readv scans use C.
        self.native_exact = (NativeExactScanner(os.path.join(os.path.dirname(__file__),
                             'bin', 'eden-scan.so')) if read_fn is read_process else None)
        self.memscan_exact = (EdenMemscan(os.path.join(os.path.dirname(__file__),
                              'bin', 'eden-memscan')) if read_fn is read_process else None)
        # The isolated mmap/AVX2 worker is only used for auto Exact scans of
        # real Eden processes. Injected readers retain deterministic tests.
        self.fast_exact = (EdenFastScan(os.path.join(os.path.dirname(__file__),
                           'bin', 'eden-fastscan')) if read_fn is read_process else None)
        # Auto value type: one native pass finds 8-, 16- and 32-bit hits together (Python reference for tests).
        self.auto_scan = (EdenAutoScan(os.path.join(os.path.dirname(__file__), 'bin', 'eden-auto.so'))
                          if read_fn is read_process else None)

    _RESOURCES = ('xor_baseline', 'candidates', 'xor_keys', 'xor_refine_candidates', 'xor_refine_keys',
                  'unknown_refine_candidates')

    @staticmethod
    def _closeable(obj):
        return obj is not None and hasattr(obj, 'close') and not isinstance(obj, dict)

    def _stores(self, entry):
        """Every candidate/baseline store a session (or an Auto session's width lanes) holds."""
        if not entry:
            return
        for name in self._RESOURCES:
            yield entry.get(name)
        for lane in (entry.get('lanes') or {}).values():
            for name in self._RESOURCES:
                yield lane.get(name)

    def _held_by_history(self, obj):
        return any(o is obj for entry in getattr(self, 'numeric_history', ()) for o in self._stores(entry))

    def _release(self, obj):
        """Close a candidate/baseline store unless an Undo step still needs it (then it closes when that step goes)."""
        if self._closeable(obj) and not self._held_by_history(obj):
            obj.close()

    def _drop_history_entry(self, entry):
        for obj in list(self._stores(entry)):
            if self._closeable(obj) and not self._held_by_history(obj) and \
                    not any(o is obj for o in self._stores(self.numeric)):
                obj.close()

    def _clear_numeric(self):
        history, self.numeric_history = getattr(self, 'numeric_history', []), []
        seen = set()
        for entry in history + ([self.numeric] if self.numeric else []):
            for obj in self._stores(entry):
                if self._closeable(obj) and id(obj) not in seen:
                    seen.add(id(obj))
                    obj.close()
        self.numeric = None

    def _numeric_push(self, session):
        """Remember the session before a refinement (only at the start of a multi-call step)."""
        if session.get('xor_refine_value') is not None or session.get('unknown_refine_mode'):
            return False
        entry = dict(session)
        if 'lanes' in entry:                     # Auto: each width lane is refined in place, keep copies
            entry['lanes'] = {w: dict(lane) for w, lane in entry['lanes'].items()}
        self.numeric_history.append(entry)
        while len(self.numeric_history) > NUMERIC_UNDO_DEPTH:
            self._drop_history_entry(self.numeric_history.pop(0))
        return True

    def _numeric_undo(self, pid, before, info):
        session = self._assert_numeric(pid, before, info)
        if not self.numeric_history:
            raise EdenUnavailable('Nothing to undo')
        restored = self.numeric_history.pop()
        keep = [o for o in self._stores(restored)]
        for obj in list(self._stores(session)):   # stores only the undone step used
            if self._closeable(obj) and not any(o is obj for o in keep) and not self._held_by_history(obj):
                obj.close()
        self.numeric = dict(restored)
        self.numeric['page'] = 1
        result = self._numeric_result(self.numeric)
        result['scan_failures'] = self.numeric.get('failures', 0)
        return result

    @staticmethod
    def _number(value, width):
        raw = str(value).strip()
        try:
            number = int(raw, 16 if raw.lower().startswith('0x') else 10)
        except ValueError as error:
            raise EdenUnavailable('Enter an unsigned integer (decimal or 0x hex)') from error
        if not 0 <= number < 1 << (8 * width):
            raise EdenUnavailable(f'Value exceeds unsigned {width * 8}-bit range')
        return number

    @staticmethod
    def _width(args):
        width = int(args.get('width', 4))
        if width not in WIDTH_FORMATS:
            raise EdenUnavailable('Choose an unsigned 8, 16, 32 or 64-bit type')
        return width

    @staticmethod
    def _scan_type(args, width):
        value = str(args.get('type', f'u{width * 8}')).lower()
        if value not in (f'u{width * 8}', 'f32' if width == 4 else 'f64' if width == 8 else ''):
            raise EdenUnavailable('Numeric type does not match its byte width')
        return value

    @staticmethod
    def _value_input(value, width, scan_type):
        if not scan_type.startswith('f'):
            return EdenService._number(value, width)
        try:
            number = float(str(value).strip())
            if not math.isfinite(number):
                raise ValueError('non-finite')
            return int.from_bytes(struct.pack('<f' if width == 4 else '<d', number), 'little')
        except (ValueError, OverflowError, struct.error) as error:
            raise EdenUnavailable('Enter a finite Float32/Float64 number') from error

    @staticmethod
    def _display_value(bits, width, scan_type):
        if scan_type.startswith('f'):
            return str(struct.unpack('<f' if width == 4 else '<d',
                                     int(bits).to_bytes(width, 'little'))[0])
        return str(bits)

    @staticmethod
    def _compare_values(old, new, width, scan_type, mode, target=None):
        if scan_type.startswith('f'):
            fmt = '<f' if width == 4 else '<d'
            old, new = (struct.unpack(fmt, n.to_bytes(width, 'little'))[0]
                        for n in (old, new))
            if target is not None:
                target = struct.unpack(fmt, target.to_bytes(width, 'little'))[0]
        return ((new == target) if mode == 'exact' else
                (new != old) if mode == 'changed' else
                (new == old) if mode == 'unchanged' else
                (new > old) if mode == 'increased' else new < old)

    def _backing_fd(self, pid, backing):
        """Use the verified HostMemory fd (Exact's fast path), when available."""
        if self.read_fn is not read_process:
            return -1
        try:
            return EdenMemscan._validated_fd(pid, backing)
        except (OSError, ValueError):
            return -1

    def _backing_read(self, pid, backing, offset, length, fd=-1):
        if fd >= 0:
            return os.pread(fd, length, offset)
        return self.read_fn(pid, backing.start + offset, length)

    def _browser_memory(self, pid, before, info, action, args):
        """Bounded, independent HostMemory backing browser; never scans RAM."""
        backing = info['backing']
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'\+0[xX][0-9a-fA-F]{1,16}', raw):
            raise EdenUnavailable('Backing addresses must start with +0x (not a guest VA)')
        offset = int(raw[1:], 16)
        token = f'{pid}:{before}:{backing.device}:{backing.inode}:{backing.start:X}:{backing.end:X}'
        game = detect_switch_game(pid) or {}
        current_game = game_token(token, game.get('file'), game.get('name'))
        if action == 'browser-read':
            count = args.get('length', 128)
            if type(count) is not int or not 1 <= count <= 128:
                raise EdenUnavailable('Backing pages are limited to 128 bytes')
        else:
            previous = args.get('expected_hex')
            replacement = args.get('new_hex')
            if not isinstance(previous, str) or not isinstance(replacement, str):
                raise EdenUnavailable('Original and replacement hex bytes required')
            previous, replacement = re.sub(r'\s+', '', previous), re.sub(r'\s+', '', replacement)
            if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', previous) or \
                    len(previous) != len(replacement) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', replacement):
                raise EdenUnavailable('Backing edits require matching 1–8 complete hex bytes')
            count = len(previous) // 2
            if args.get('starttime') != token:
                raise EdenUnavailable('Eden mapping changed; refresh before editing')
            require(args, current_game, EdenUnavailable)
            if 'w' not in backing.perms[:2]:
                raise EdenUnavailable('Backing mapping is not writable')
        if offset + count > backing.size:
            raise EdenUnavailable('Backing memory request crosses the HostMemory limit')
        current = self.read_fn(pid, backing.start + offset, count)
        if len(current) != count:
            raise EdenUnavailable('Short HostMemory read')
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted during the memory read')
        if action == 'browser-read':
            return {'pid': pid, 'starttime': token, 'address': f'+0x{offset:X}',
                    'length': count, 'bytes': list(current), 'region': 'HostMemory backing offset',
                    'permissions': backing.perms, 'space': 'backing', 'game': current_game}
        if current != bytes.fromhex(previous):
            raise EdenUnavailable('HostMemory bytes changed; refresh before editing')
        # Revalidate the mapping immediately before editing, as for numeric scan writes.
        current_info = discover(self.maps_fn(pid))
        if self.start_fn(pid) != before or self._identity(pid, before, current_info) != self._identity(pid, before, info):
            raise EdenUnavailable('HostMemory mapping changed before write; refused')
        self.write_fn(pid, backing.start + offset, bytes.fromhex(replacement))
        checked = self.read_fn(pid, backing.start + offset, count)
        if checked != bytes.fromhex(replacement):
            raise EdenUnavailable('Backing write did not verify')
        return {'address': f'+0x{offset:X}', 'before': previous.upper(),
                'after': replacement.upper(), 'length': count, 'verified': True, 'space': 'backing'}

    def _browser_watch_target(self, pid, before, info, args):
        """Resolve a browser-selected physical byte range to verified host aliases.

        x86 hardware watchpoints use process virtual addresses. The backing
        offset itself is never an attach/watch address, and this path must not
        depend on a numeric scan session being active.
        """
        address = args.get('address')
        expected_hex = args.get('expected_hex')
        if not isinstance(address, str) or not re.fullmatch(r'\+0[xX][0-9a-fA-F]{1,16}', address):
            raise EdenUnavailable('Select a physical HostMemory +0x address first')
        if not isinstance(expected_hex, str):
            raise EdenUnavailable('Fresh expected memory bytes are required')
        expected_hex = re.sub(r'\s+', '', expected_hex)
        if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,8}', expected_hex):
            raise EdenUnavailable('Watchpoint length must be 1, 2, 4 or 8 bytes')
        expected = bytes.fromhex(expected_hex)
        width = len(expected)
        if width not in (1, 2, 4, 8):
            raise EdenUnavailable('Watchpoint length must be 1, 2, 4 or 8 bytes')
        backing = info['backing']
        offset = int(address[1:], 16)
        token = f'{pid}:{before}:{backing.device}:{backing.inode}:{backing.start:X}:{backing.end:X}'
        if args.get('starttime') != token:
            raise EdenUnavailable('Eden mapping changed; refresh memory before watching')
        if offset + width > backing.size:
            raise EdenUnavailable('Watchpoint crosses the physical HostMemory backing')
        if offset % width:
            raise EdenUnavailable('Watchpoint is unaligned. Select a smaller memory value type.')
        original = self.read_fn(pid, backing.start + offset, width)
        if original != expected:
            raise EdenUnavailable('Value changed since the memory page was read; refresh before watching')
        current_info = discover(self.maps_fn(pid))
        if (self.start_fn(pid) != before or
                self._identity(pid, before, current_info) != self._identity(pid, before, info)):
            raise EdenUnavailable('Eden process or HostMemory backing changed; watchpoint refused')
        aliases = []
        guest_regions = set(current_info.get('regions') or [])
        mapped = [region for region in self.maps_fn(pid)
                  if region.start != backing.start and region.device == backing.device
                  and region.inode == backing.inode and region.perms.startswith('rw')
                  and region.offset <= offset
                  and offset + width <= region.offset + region.size]
        mapped.sort(key=lambda region: (region not in guest_regions, region.start))
        for region in mapped:
            alias = region.start + offset - region.offset
            if alias % width:
                continue
            try:
                if self.read_fn(pid, alias, width) != expected:
                    continue
            except (OSError, DirectUnavailable):
                continue
            aliases.append(f'0x{alias:X}')
            if len(aliases) == 16:
                break
        if not aliases:
            raise EdenUnavailable('No readable writable host alias maps this HostMemory offset. '
                                  'Try another memory value or access it in-game first.')
        if (self.start_fn(pid) != before or
                self._identity(pid, before, discover(self.maps_fn(pid))) !=
                self._identity(pid, before, info)):
            raise EdenUnavailable('Eden mapping changed while verifying watchpoint aliases')
        return {'pid': pid, 'starttime': str(before), 'backing_offset': f'+0x{offset:X}',
                'width': width, 'watch_addresses': aliases, 'guest_watch_addresses': [],
                'live_raw_hex': expected.hex(), 'watch_address': aliases[0],
                'guest_pc_known': False}

    @staticmethod
    def _identity(pid, before, info):
        backing = info['backing']
        return pid, before, backing.start, backing.end, backing.device, backing.inode

    def _assert_numeric(self, pid, before, info):
        if not self.numeric:
            raise EdenUnavailable('Start an Eden numeric scan first')
        if self.numeric['identity'] != self._identity(pid, before, info):
            self._clear_numeric()
            raise EdenUnavailable('Eden memory mapping changed; scan discarded for safety')
        return self.numeric

    def _numeric_result(self, session):
        if session.get('kind') == 'auto':
            return self._auto_result(session)
        candidates = session['candidates']
        exact = session['kind'] == 'exact'
        unknown_baseline = session['kind'] == 'unknown' and session['round'] == 1
        count = (session.get('captured_bytes', 0) // session['width']
                 if unknown_baseline else len(candidates))
        if unknown_baseline and session.get('multi_unknown'):
            count = sum(session['captured_bytes'] // w for w in (1, 2, 4))
        # The only display threshold is the number of surviving candidates;
        # never silently discard hits because an intermediate page was large.
        visible = not unknown_baseline and count < NUMERIC_VISIBLE_BELOW
        page_count = max(1, (count + NUMERIC_PREVIEW - 1) // NUMERIC_PREVIEW) if visible else 1
        session['page'] = min(session['page'], page_count)
        page = session['page']
        first = (page - 1) * NUMERIC_PREVIEW
        baseline = session.get('xor_baseline')
        refining = session.get('xor_refine_value') is not None
        xor_kind = session['kind'] == 'xor'
        result = {'scan_active': True, 'undo_depth': len(getattr(self, 'numeric_history', ())),
                  'scan_kind': session['kind'], 'scan_width': session['width'],
                'scan_type': session.get('scan_type', f"u{session['width'] * 8}"),
                'scan_round': session['round'],
                'scan_engine': session.get('engine', 'python'),
                'scan_elapsed_ms': round(session.get('scan_elapsed_ms', 0), 1),
                'scan_last_ms': round(session.get('scan_last_ms', 0), 1),
                'scan_last_mib': round(session.get('scan_last_mib', 0), 2),
                'scan_last_mib_s': round(session.get('scan_last_mib_s', 0), 1),
                'scan_native_capture_mib': round(session.get('scan_native_capture_bytes', 0)/(1 << 20), 2),
                'scan_fallback_capture_mib': round(session.get('scan_fallback_capture_bytes', 0)/(1 << 20), 2),
                'scan_skipped_mib': round(session.get('scan_skipped_mib', 0), 2),
                'scan_native_total_ms': round(session.get('scan_native_total_ms', 0), 1),
                'scan_native_read_mib': round(session.get('scan_native_read_bytes', 0)/(1 << 20), 1),
                'scan_native_skip_mib': round(session.get('scan_native_skip_bytes', 0)/(1 << 20), 1),
                'scan_fallback_reason': session.get('scan_fallback_reason', ''),
                'scan_count': count, 'scan_cursor_mib': round(session['cursor'] / (1 << 20), 2),
                'scan_total_mib': round(session['size'] / (1 << 20), 2),
                'scan_more': session['round'] == 1 and not refining
                             and not session.get('unknown_refine_mode')
                             and session['cursor'] < session['size']
                             and not (baseline and baseline.storage_limit),
                'scan_limit_hit': False,
                'scan_hits_hidden': not visible,
                'scan_visible_below': NUMERIC_VISIBLE_BELOW,
                'scan_page': page, 'scan_pages': page_count,
                'scan_matches': [{'address': f'+0x{offset:X}',
                                  'value': self._display_value(value, session['width'], session.get('scan_type', f"u{session['width'] * 8}"))}
                                 for offset, value in (candidates.page(first, NUMERIC_PREVIEW)
                                    if isinstance(candidates, ExactCandidates) and visible else
                                    list(candidates.items())[first:first+NUMERIC_PREVIEW]
                                    if visible else [])],
                'scan_label': 'HostMemory backing offset (NOT guest VA)',
                'scan_hint': ('XOR baseline stored. Change the displayed value, enter the new amount and Next scan.'
                              if xor_kind and session['round'] == 1 else
                              'Baseline captured. Change the game value, then refine.'
                              if unknown_baseline else
                              'Little-endian values; candidates are not verified as game data. '
                              'Change a value in-game and refine before editing.')}
        if xor_kind:
            result.update({'scan_xor_awaiting': session['round'] == 1 and not refining,
                           'scan_xor_storage_limit': bool(baseline and baseline.storage_limit),
                           'scan_xor_spool_mib': round(baseline.bytes_used/(1 << 20), 1) if baseline else 0,
                           'scan_xor_refining': refining,
                           'scan_xor_refine_mib': session.get('xor_refine_cursor', session['start'])/(1 << 20),
                           'scan_xor_refine_more': refining})
        if unknown_baseline:
            if session.get('multi_unknown'):
                result.update(scan_type='auto', scan_width=0, scan_auto_widths=[8, 16, 32])
            result.update({'scan_unknown_refining': bool(session.get('unknown_refine_mode')),
                           'scan_unknown_refine_mib': round(session.get('unknown_refine_cursor', session['start'])/(1 << 20), 2),
                           'scan_baseline_storage_limit': bool(baseline and baseline.storage_limit),
                           'scan_baseline_spool_mib': round(baseline.bytes_used/(1 << 20), 1) if baseline else 0})
        return result

    def _numeric_live(self, pid, before, info):
        """Read only displayed candidate values, without advancing a scan.

        Saved candidates remain their original refinement/write baseline.
        The UI must not mistake these live previews for verified matches.
        """
        session = self._assert_numeric(pid, before, info)
        if session.get('kind') == 'auto':
            return self._auto_live(pid, before, info, session)
        candidates = session['candidates']
        if len(candidates) >= NUMERIC_VISIBLE_BELOW:
            return {'scan_live_values': [], 'scan_page': session['page'],
                    'scan_count': len(candidates), 'scan_round': session['round']}
        width = session['width']
        scan_type = session.get('scan_type', f'u{width*8}')
        start = (session['page'] - 1) * NUMERIC_PREVIEW
        if isinstance(candidates, ExactCandidates):
            items = candidates.page(start, NUMERIC_PREVIEW)
        else:
            items = list(candidates.items())[start:start + NUMERIC_PREVIEW]
        keys = session.get('xor_keys')
        live = []
        for offset, _ in items:
            if offset < 0 or offset + width > info['backing'].size:
                live.append({'address': f'+0x{offset:X}', 'value': None})
                continue
            try:
                raw = self.read_fn(pid, info['backing'].start + offset, width)
                if len(raw) != width:
                    raise EdenUnavailable('Short live read')
                number = struct.unpack(WIDTH_FORMATS[width], raw)[0]
                if session['kind'] == 'xor':
                    number ^= keys.get(offset, 0) if keys else 0
                live.append({'address': f'+0x{offset:X}',
                             'value': self._display_value(number, width, session.get('scan_type', f'u{width*8}'))})
            except (DirectUnavailable, OSError, EdenUnavailable):
                live.append({'address': f'+0x{offset:X}', 'value': None})
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted during live preview; values discarded')
        return {'scan_live_values': live, 'scan_page': session['page'],
                'scan_count': len(candidates), 'scan_round': session['round']}

    def _auto_exact_state(self):
        job = self.auto_exact
        result = self._numeric_result(self.numeric) if self.numeric else {'scan_active': False}
        result.update({'scan_auto_running': bool(job and job['running']),
                       'scan_auto_stopped': bool(job and job['stopped']),
                       'scan_auto_error': job['error'] if job else '',
                       'scan_auto_elapsed_ms': round(1000 *
                           ((time.monotonic() if job['running'] else job['ended']) -
                            job['started']), 1) if job else 0})
        return result

    def _auto_exact_worker(self, job, restart, args):
        first = restart
        if args.get('type') == 'auto':
            return self._auto_multi_worker(job, args)
        try:
            # One validated HostMemory descriptor and one native worker for
            # the whole auto scan. The old bounded Go/C/Python path survives
            # as an automatic fallback and for non-auto searches.
            if self.fast_exact is not None and self.fast_exact.available:
                try:
                    self._auto_exact_fast_run(job, restart, args)
                    return
                except FastScanUnavailable as error:
                    # A scanner startup/OS failure must not strand a usable
                    # existing session. Resume at the last completed range.
                    with self.lock:
                        job['fallback_reason'] = str(error)[:180]
                        first = restart and self.numeric is None
                        if self.numeric:
                            self.numeric['scan_fallback_reason'] = job['fallback_reason']
            while not job['stop'].is_set():
                with self.lock:
                    # A stopped/replaced worker must never resurrect a scan.
                    if self.auto_exact is not job or job['stop'].is_set():
                        break
                    pid, before, info = self._inspect()
                    if first:
                        self._numeric_first(pid, before, info, args)
                        first = False
                    else:
                        self._numeric_more(pid, before, info, {'budget_mib': 256})
                    current = self._numeric_result(self.numeric)
                    if not current['scan_more']:
                        break
            if job.get('fallback_reason') and self.numeric:
                with self.lock:
                    self.numeric['scan_fallback_reason'] = job['fallback_reason']
                # Stop can interrupt between bounded native scans, never in
                # the middle of one process-memory read.
        except (EdenUnavailable, XORStorageError, DirectUnavailable, OSError, ValueError) as error:
            with self.lock:
                job['error'] = str(error)[:320]
        except Exception as error:
            with self.lock:
                job['error'] = f'Exact scan worker failed: {error}'[:320]
        finally:
            with self.lock:
                job['stopped'] = job['stop'].is_set()
                job['ended'] = time.monotonic()
                job['running'] = False

    def _auto_exact_fast_run(self, job, restart, args):
        """Stream bounded native progress; never hold the service lock on I/O."""
        with self.lock:
            if self.auto_exact is not job or job['stop'].is_set():
                return
            pid, before, info = self._inspect()
            backing = info['backing']
            if restart:
                width = self._width(args)
                scan_type = self._scan_type(args, width)
                value = self._value_input(args.get('value', ''), width, scan_type)
                if not backing.perms.startswith('rw'):
                    raise EdenUnavailable('Eden HostMemory is not read/write')
                start = 0
            else:
                session = self._assert_numeric(pid, before, info)
                width, value, start = session['width'], session['target'], session['cursor']
                scan_type = session.get('scan_type', f'u{width*8}')
            fd = EdenMemscan._validated_fd(pid, backing)
            if fd < 0:
                raise FastScanUnavailable('No verified HostMemory FD; using Kayon memscan')
            if restart:
                session = {'identity': self._identity(pid, before, info),
                           'kind': 'exact', 'width': width, 'scan_type': scan_type, 'target': value,
                           'size': backing.size, 'start': 0, 'cursor': 0,
                           'candidates': ExactCandidates(width, directory=self.xor_scratch_dir),
                           'snapshot': None, 'failures': 0,
                           'round': 1, 'page': 1, 'xor_value': None,
                           'xor_keys': None, 'xor_refine_value': None,
                           'engine': 'native fast (starting)', 'scan_elapsed_ms': 0.,
                           'scan_last_ms': 0., 'scan_last_mib': 0.,
                           'scan_last_mib_s': 0., 'scan_fallback_reason': '',
                           'scan_skipped_mib': 0., 'scan_native_total_ms': 0.,
                           'scan_native_read_bytes': 0, 'scan_native_skip_bytes': 0}
                self._clear_numeric()
                self.numeric = session
        try:
            while not job['stop'].is_set() and session['cursor'] < backing.size:
                cursor = session['cursor']
                # One 256-MiB progress window per scanner invocation. Native
                # helpers return at most 40k offsets *per invocation*; when
                # that fills, re-read the complete window ourselves so even
                # the 40,001st address can survive subsequent refinements.
                length = min(256 << 20, backing.size - cursor)
                reader = self.fast_exact.scan(fd, cursor, length, width, value,
                                              NUMERIC_MAX_CANDIDATES, job['stop'])
                try:
                    for batch in reader:
                        with self.lock:
                            if self.auto_exact is not job or job['stop'].is_set():
                                break
                            if self.start_fn(pid) != before:
                                self._clear_numeric()
                                raise EdenUnavailable('Eden restarted during fast scan; results discarded')
                            scanned = batch['processed']
                            saturated = len(batch['offsets']) >= NUMERIC_MAX_CANDIDATES
                            if not saturated:
                                for offset in batch['offsets']:
                                    session['candidates'].add(offset, value)
                                session['cursor'] = cursor + scanned
                        if saturated:
                            # Recheck each bounded page while releasing the
                            # service lock so Stop and progress stay responsive.
                            self._scan_dense_exact(pid, backing, session, cursor,
                                                   cursor + scanned, fd=fd,
                                                   stop=job['stop'], lock_chunks=True)
                        with self.lock:
                            elapsed = batch['elapsed_ms']
                            session['engine'] = ('native fast mmap AVX2' if batch['avx2']
                                                 else 'native fast mmap') + f" x{batch['workers']}"
                            session['scan_elapsed_ms'] += elapsed
                            session['scan_native_total_ms'] += elapsed
                            session['scan_last_ms'] = elapsed
                            session['scan_last_mib'] = scanned / (1 << 20)
                            session['scan_last_mib_s'] = scanned / (1 << 20) * 1000 / elapsed if elapsed else 0.
                            session['scan_skipped_mib'] = batch['skipped_bytes'] / (1 << 20)
                            session['scan_native_read_bytes'] += batch['read_bytes']
                            session['scan_native_skip_bytes'] += batch['skipped_bytes']
                finally:
                    reader.close()
            # Validate the address space has not been replaced mid-run. This
            # check is done ONCE rather than rediscovering maps 32+ times.
            if not job['stop'].is_set():
                with self.lock:
                    pid_now, stamp_now, info_now = self._inspect()
                    if self._identity(pid_now, stamp_now, info_now) != session['identity']:
                        self._clear_numeric()
                        raise EdenUnavailable('Eden memory mapping changed during scan; discarded')
        finally:
            os.close(fd)

    def _auto_exact_start(self, action, args):
        if self.auto_exact and self.auto_exact['running']:
            raise EdenUnavailable('Eden full scan already running')
        if action == 'numeric-auto-start' and str(args.get('type', '')).lower() == 'auto':
            if args.get('kind', 'exact') != 'exact':
                raise EdenUnavailable('Use numeric-first for Auto Unknown. XOR requires a single width.')
            self._auto_value(args.get('value', ''))
            self._inspect()
            self._clear_numeric()
            args = {'kind': 'exact', 'type': 'auto', 'value': args.get('value', '')}
        elif action == 'numeric-auto-start':
            if args.get('kind', 'exact') != 'exact':
                raise EdenUnavailable('Continuous full scanning supports Exact values only')
            width = self._width(args)
            scan_type = self._scan_type(args, width)
            self._value_input(args.get('value', ''), width, scan_type)
            # Fail immediately when Eden is absent, before creating the worker.
            self._inspect()
            self._clear_numeric()
            args = {'kind': 'exact', 'width': width, 'type': scan_type,
                    'value': args.get('value', ''), 'start_mib': 0, 'budget_mib': 256}
        else:
            session = self.numeric
            if not session or session['kind'] != 'exact' or session['round'] != 1 or \
                    session['cursor'] >= session['size']:
                raise EdenUnavailable('No unfinished Eden Exact scan to resume')
            pid, before, info = self._inspect()
            self._assert_numeric(pid, before, info)
        now = time.monotonic()
        job = {'stop': threading.Event(), 'running': True, 'stopped': False,
               'error': '', 'started': now, 'ended': now}
        self.auto_exact = job
        worker = threading.Thread(target=self._auto_exact_worker,
                                  args=(job, action == 'numeric-auto-start', args),
                                  daemon=True, name='MaloryEdenExact')
        worker.start()
        return self._auto_exact_state()

    # ---------------------------------------------------------------- Auto (8/16/32-bit together)
    @staticmethod
    def _auto_value(value):
        try:
            from malory_values import parse_int
            number = parse_int(value)
        except (TypeError, ValueError):
            raise EdenUnavailable('Enter a whole number for Auto') from None
        if not 0 <= number <= 0xFFFFFFFF:
            raise EdenUnavailable('Auto looks for whole numbers from 0 to 4294967295')
        return number

    def _auto_lane_session(self, identity, width, value, size):
        return {'identity': identity, 'kind': 'exact', 'width': width, 'scan_type': f'u{width * 8}',
                'target': value, 'size': size, 'start': 0, 'cursor': 0,
                'candidates': ExactCandidates(width, directory=self.xor_scratch_dir),
                'snapshot': None, 'failures': 0, 'round': 1, 'page': 1, 'xor_value': None,
                'xor_keys': None, 'xor_refine_value': None, 'engine': 'auto lane'}

    def _auto_multi_worker(self, job, args):
        try:
            self._auto_multi_run(job, args)
        except (EdenUnavailable, XORStorageError, CandidateStorageError, DirectUnavailable, OSError, ValueError) as error:
            with self.lock:
                job['error'] = str(error)[:320]
        except Exception as error:
            with self.lock:
                job['error'] = f'Auto scan worker failed: {error}'[:320]
        finally:
            with self.lock:
                job['stopped'] = job['stop'].is_set()
                job['ended'] = time.monotonic()
                job['running'] = False

    def _auto_multi_run(self, job, args):
        """One pass over HostMemory; each 64 MiB span is checked as 8-, 16- and 32-bit at once."""
        with self.lock:
            if self.auto_exact is not job or job['stop'].is_set():
                return
            pid, before, info = self._inspect()
            backing = info['backing']
            value = self._auto_value(args.get('value', ''))
            widths = [w for w in (1, 2, 4) if value < 1 << (8 * w)]
            identity = self._identity(pid, before, info)
            session = {'identity': identity, 'kind': 'auto', 'width': 0, 'scan_type': 'auto', 'target': value,
                       'size': backing.size, 'start': 0, 'cursor': 0, 'round': 1, 'page': 1, 'failures': 0,
                       'snapshot': None, 'lanes': {w: self._auto_lane_session(identity, w, value, backing.size)
                                                   for w in widths},
                       'engine': 'auto (starting)', 'scan_elapsed_ms': 0., 'scan_last_ms': 0.,
                       'scan_last_mib': 0., 'scan_last_mib_s': 0., 'scan_skipped_mib': 0.,
                       'scan_native_read_bytes': 0, 'scan_native_skip_bytes': 0}
            self._clear_numeric()
            self.numeric = session
            native = self.auto_scan is not None and self.auto_scan.available
            fd = EdenMemscan._validated_fd(pid, backing) if native else -1
        try:
            if native and fd < 0:
                raise EdenUnavailable('No verified Eden HostMemory descriptor for the Auto scan')
            chunk = EdenAutoScan.CHUNK
            cursor = 0
            while not job['stop'].is_set() and cursor < backing.size:
                length = min(AUTO_SPAN, backing.size - cursor)
                started = time.perf_counter()
                if native:
                    lanes, read, skipped = self.auto_scan.span(fd, cursor, length, value, widths)
                else:
                    lanes, read, skipped = auto_span_reference(
                        lambda o, n: self.read_fn(pid, backing.start + o, n), cursor, length, value, widths)
                elapsed = (time.perf_counter() - started) * 1000
                with self.lock:
                    if self.auto_exact is not job or self.numeric is not session:
                        return
                    if self.start_fn(pid) != before:
                        self._clear_numeric()
                        raise EdenUnavailable('Eden restarted during the Auto scan; results discarded')
                    for w, (bitmap, counts) in lanes.items():
                        lane, size = session['lanes'][w], chunk // w // 8
                        for k, count in enumerate(counts):
                            if count:
                                lane['candidates'].add_bitmap_chunk(cursor + k * chunk,
                                                                    bitmap[k * size:(k + 1) * size], count, value)
                        lane['cursor'] = cursor + length
                    cursor += length
                    session['cursor'] = cursor
                    session['engine'] = ('native auto' + (' AVX2' if native and self.auto_scan.avx2 else '')
                                         if native else 'python auto')
                    session['scan_elapsed_ms'] += elapsed
                    session['scan_last_ms'] = elapsed
                    session['scan_last_mib'] = length / (1 << 20)
                    session['scan_last_mib_s'] = length / (1 << 20) * 1000 / elapsed if elapsed else 0.
                    session['scan_native_read_bytes'] += read
                    session['scan_native_skip_bytes'] += skipped
                    session['scan_skipped_mib'] = session['scan_native_skip_bytes'] / (1 << 20)
            if not job['stop'].is_set():
                with self.lock:
                    pid_now, stamp_now, info_now = self._inspect()
                    if self._identity(pid_now, stamp_now, info_now) != identity:
                        self._clear_numeric()
                        raise EdenUnavailable('Eden memory mapping changed during scan; discarded')
        finally:
            if fd >= 0:
                os.close(fd)

    def _auto_rows(self, session):
        rows = []
        for w, lane in session['lanes'].items():
            rows.extend((off, w, val) for off, val in lane['candidates'].items())
        rows.sort()
        return rows

    def _auto_result(self, session):
        lanes = session['lanes']
        count = sum(len(lane['candidates']) for lane in lanes.values())
        visible = count < NUMERIC_VISIBLE_BELOW
        page_count = max(1, (count + NUMERIC_PREVIEW - 1) // NUMERIC_PREVIEW) if visible else 1
        session['page'] = min(max(1, session['page']), page_count)
        first = (session['page'] - 1) * NUMERIC_PREVIEW
        rows = self._auto_rows(session)[first:first + NUMERIC_PREVIEW] if visible else []
        return {'scan_active': True, 'undo_depth': len(getattr(self, 'numeric_history', ())),
                'scan_kind': 'unknown' if session.get('multi_unknown') else 'exact', 'scan_width': 0, 'scan_type': 'auto',
                'scan_auto_widths': sorted(w * 8 for w in lanes),
                'scan_round': session['round'], 'scan_engine': session.get('engine', 'auto'),
                'scan_elapsed_ms': round(session.get('scan_elapsed_ms', 0), 1),
                'scan_last_ms': round(session.get('scan_last_ms', 0), 1),
                'scan_last_mib': round(session.get('scan_last_mib', 0), 2),
                'scan_last_mib_s': round(session.get('scan_last_mib_s', 0), 1),
                'scan_skipped_mib': round(session.get('scan_skipped_mib', 0), 2),
                'scan_native_read_mib': round(session.get('scan_native_read_bytes', 0) / (1 << 20), 1),
                'scan_native_skip_mib': round(session.get('scan_native_skip_bytes', 0) / (1 << 20), 1),
                'scan_fallback_reason': '',
                'scan_count': count, 'scan_cursor_mib': round(session['cursor'] / (1 << 20), 2),
                'scan_total_mib': round(session['size'] / (1 << 20), 2),
                'scan_more': False, 'scan_limit_hit': False, 'scan_hits_hidden': not visible,
                'scan_visible_below': NUMERIC_VISIBLE_BELOW,
                'scan_page': session['page'], 'scan_pages': page_count,
                'scan_matches': [{'address': f'+0x{off:X}', 'bits': w * 8,
                                  'value': self._display_value(val, w, f'u{w * 8}')} for off, w, val in rows],
                'scan_label': 'HostMemory backing offset (NOT guest VA)',
                'scan_hint': 'Auto: each hit shows its own width (8, 16 or 32-bit). Change the value in-game and refine.'}

    def _auto_next(self, pid, before, info, args):
        session = self.numeric
        mode = str(args.get('mode', 'changed')).lower()
        if mode not in AUTO_MODES:
            raise EdenUnavailable('Auto refines with Exact, Changed, Unchanged, Increased or Decreased')
        value = self._auto_value(args.get('value', '')) if mode == 'exact' else None
        failures = 0
        try:
            for w, lane in session['lanes'].items():
                if value is not None and value >= 1 << (8 * w):
                    self._release(lane['candidates'])     # this width cannot hold the new value
                    lane['candidates'] = ExactCandidates(w, directory=self.xor_scratch_dir)
                    lane['round'] += 1
                    continue
                self.numeric = lane
                failures += self._numeric_next_step(pid, before, info, args).get('scan_failures', 0)
        finally:
            cleared = self.numeric is None
            self.numeric = session
            if cleared:                                  # Eden restarted inside a lane: drop everything
                self._clear_numeric()
        session['round'] += 1
        session['page'] = 1
        session['failures'] = failures
        result = self._auto_result(session)
        result['scan_failures'] = failures
        return result

    def _in_lane(self, session, args, call):
        """Run a per-hit action (edit, debugger target) on the width lane that holds the address."""
        addr = str(args.get('address', ''))
        if not re.fullmatch(r'\+0x[0-9a-fA-F]+', addr):
            raise EdenUnavailable('Select a HostMemory +0x scan result first')
        offset = int(addr[1:], 16)
        lanes = session['lanes']
        try:
            asked = int(args.get('width', 0))
        except (TypeError, ValueError):
            asked = 0
        order = ([asked] if asked in lanes else []) + [w for w in (4, 2, 1) if w in lanes and w != asked]
        lane = next((lanes[w] for w in order if offset in lanes[w]['candidates']), None)
        if lane is None:
            raise EdenUnavailable('Address is not in the current numeric candidate list')
        self.numeric = lane
        try:
            return call()
        finally:
            cleared = self.numeric is None
            self.numeric = session
            if cleared:
                self._clear_numeric()

    def _auto_live(self, pid, before, info, session):
        count = sum(len(lane['candidates']) for lane in session['lanes'].values())
        if count >= NUMERIC_VISIBLE_BELOW:
            return {'scan_live_values': [], 'scan_page': session['page'], 'scan_count': count,
                    'scan_round': session['round']}
        first = (session['page'] - 1) * NUMERIC_PREVIEW
        live = []
        for off, w, _ in self._auto_rows(session)[first:first + NUMERIC_PREVIEW]:
            try:
                raw = self.read_fn(pid, info['backing'].start + off, w)
                live.append({'address': f'+0x{off:X}', 'bits': w * 8,
                             'value': str(int.from_bytes(raw, 'little')) if len(raw) == w else None})
            except (DirectUnavailable, OSError, EdenUnavailable):
                live.append({'address': f'+0x{off:X}', 'bits': w * 8, 'value': None})
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted during live preview; values discarded')
        return {'scan_live_values': live, 'scan_page': session['page'], 'scan_count': count,
                'scan_round': session['round']}

    def _numeric_first(self, pid, before, info, args):
        multi = str(args.get('type', '')).lower() == 'auto'
        if multi:
            if args.get('kind') != 'unknown':
                raise EdenUnavailable('Use numeric-auto-start for Auto Exact')
            # Capture one baseline for all widths. Compare each chunk once read.
            args = {**args, 'width': 4, 'type': 'u32'}
        width = self._width(args)
        scan_type = self._scan_type(args, width)
        kind = str(args.get('kind', 'exact'))
        if kind not in ('exact', 'unknown', 'xor'):
            raise EdenUnavailable('Numeric scan must be Exact, Unknown or XOR')
        if kind == 'xor' and scan_type.startswith('f'):
            raise EdenUnavailable('XOR discovery uses unsigned integer types; select U32 or U64')
        value = self._value_input(args.get('value', ''), width, scan_type) if kind in ('exact', 'xor') else None
        backing = info['backing']
        if not backing.perms.startswith('rw'):
            raise EdenUnavailable('Backing mapping is not read/write')
        start_mib = int(args.get('start_mib', 0))
        if start_mib < 0 or start_mib * (1 << 20) >= backing.size:
            raise EdenUnavailable('Window start is outside the HostMemory mapping')
        start = start_mib * (1 << 20)
        budget_mib = max(1, min(256, int(args.get('budget_mib', 64))))
        budget = budget_mib * (1 << 20)
        end = min(backing.size, start + budget)
        session = {'identity': self._identity(pid, before, info), 'kind': kind,
                   'width': width, 'scan_type': scan_type,
                   'target': value, 'size': backing.size, 'start': start,
                   'cursor': start, 'candidates': ExactCandidates(width, directory=self.xor_scratch_dir),
                   'snapshot': None, 'captured_bytes': 0, 'failures': 0, 'round': 1,
                   'page': 1, 'xor_value': value if kind == 'xor' else None,
                   'xor_keys': None, 'xor_refine_value': None,
                   'engine': 'python', 'scan_elapsed_ms': 0.0,
                   'scan_last_ms': 0.0, 'scan_last_mib': 0.0,
                   'scan_last_mib_s': 0.0, 'scan_fallback_reason': '',
                   'scan_native_capture_bytes': 0, 'scan_fallback_capture_bytes': 0,
                   'scan_skipped_mib': 0.0}
        if kind in ('unknown', 'xor'):
            # Anonymous compressed baseline, bounded by actual free disk space
            # with a safety reserve rather than an arbitrary 16/512-MiB cap.
            baseline = XORBaseline(directory=self.xor_scratch_dir, max_bytes=1 << 40)
            session['xor_baseline'] = baseline
            try:
                self._scan_xor_capture(pid, backing, session, end)
            except Exception:
                baseline.close()
                raise
        else:
            self._scan_exact(pid, backing, session, end)
        if self.start_fn(pid) != before:
            if session.get('xor_baseline'):
                session['xor_baseline'].close()
            if isinstance(session['candidates'], ExactCandidates):
                session['candidates'].close()
            raise EdenUnavailable('Eden restarted during numeric scan; results discarded')
        self._clear_numeric()
        session['multi_unknown'] = multi
        self.numeric = session
        result = self._numeric_result(session)
        result['scan_failures'] = session['failures']
        result['scan_window_mib'] = round((end - start) / (1 << 20), 2)
        return result

    def _scan_xor_capture(self, pid, backing, session, end):
        baseline = session['xor_baseline']
        fd = self._backing_fd(pid, backing)
        started = time.perf_counter()
        initial = session['cursor']
        engine = 'Python/zlib fallback'
        try:
            # Exact's native scanner already uses the verified HostMemory FD.
            # Capture Unknown/XOR baselines through the same mmap path, in C:
            # two compression workers, anonymous spool, no Python bytes copy.
            # Each RPC is at most 256 MiB, so failures can fall back safely.
            if fd >= 0 and baseline.native is not None and end > initial:
                try:
                    if baseline.capture_native(fd, initial, end - initial,
                                               session['width'], workers=2):
                        session['captured_bytes'] += end - initial
                        session['scan_native_capture_bytes'] += end - initial
                        session['cursor'] = end
                        engine = 'native mmap x2 / Zstd snapshot'
                        session['scan_fallback_reason'] = ''
                    else:
                        # Low disk space: native window rolled back; never
                        # imply that its uncaptured addresses were scanned.
                        engine = 'native mmap x2 / disk limit'
                    return
                except NativeCaptureUnavailable as error:
                    session['scan_fallback_reason'] = str(error)
            elif fd < 0:
                session['scan_fallback_reason'] = 'No verified HostMemory fd accessible; using process reader'
            elif baseline.native is None:
                session['scan_fallback_reason'] = baseline.native_error
            for off in range(initial, end, NUMERIC_CHUNK):
                length = min(NUMERIC_CHUNK, end - off)
                try:
                    block = self._backing_read(pid, backing, off, length, fd)
                    if len(block) != length:
                        raise EdenUnavailable('Short read')
                except (DirectUnavailable, OSError, EdenUnavailable):
                    session['failures'] += 1
                    session['cursor'] = off + length
                    continue
                if not baseline.add(off, block, width=session['width']):
                    session['cursor'] = off
                    return
                session['captured_bytes'] += length
                session['scan_fallback_capture_bytes'] += length
                session['cursor'] = off + length
        finally:
            if fd >= 0:
                os.close(fd)
            elapsed = max(time.perf_counter() - started, 1e-9)
            session['engine'] = engine
            session['scan_elapsed_ms'] += elapsed * 1000
            session['scan_last_ms'] = elapsed * 1000
            session['scan_last_mib'] = (session['cursor'] - initial) / (1 << 20)
            session['scan_last_mib_s'] = session['scan_last_mib'] / elapsed

    def _scan_dense_exact(self, pid, backing, session, start, end, fd=None,
                          stop=None, lock_chunks=False):
        """Complete every byte of a native window that reached its output cap.

        Sparse or uniform game memory compresses into small bitmap records;
        splitting the 40k native result into another 40k is not enough.
        """
        width = session['width']
        target = session['target']
        pattern = struct.pack(WIDTH_FORMATS[width], target)
        candidates = session['candidates']
        for off in range(start, end, NUMERIC_CHUNK):
            if stop is not None and stop.is_set():
                return
            length = min(NUMERIC_CHUNK, end-off)
            try:
                block = (os.pread(fd, length, off) if fd is not None else
                         self.read_fn(pid, backing.start+off, length))
                if len(block) != length:
                    raise EdenUnavailable('Short read')
            except (DirectUnavailable, OSError, EdenUnavailable):
                session['failures'] += 1
                session['cursor'] = off + length
                continue
            if lock_chunks:
                self.lock.acquire()
            try:
                if off % NUMERIC_CHUNK == 0 and block == pattern * (length // width):
                    candidates.add_uniform_chunk(off, length, target)
                else:
                    at = block.find(pattern)
                    while at >= 0:
                        absolute = off + at
                        if absolute % width == 0:
                            candidates.add(absolute, target)
                        at = block.find(pattern, at + 1)
                session['cursor'] = off + length
            finally:
                if lock_chunks:
                    self.lock.release()

    def _scan_exact(self, pid, backing, session, end):
        width = session['width']
        cursor = session['cursor']
        candidates = session['candidates']
        started = time.perf_counter()
        try:
            reasons = []
            memscan = self.memscan_exact
            if memscan is not None and memscan.available:
                try:
                    found, processed, failures, engine, skipped = memscan.scan(
                        pid, backing, cursor, end - cursor, width,
                        session['target'], NUMERIC_MAX_CANDIDATES)
                    if len(found) >= NUMERIC_MAX_CANDIDATES:
                        # The Go helper only emitted its first 40k; rescan the
                        # complete range without any output ceiling.
                        self._scan_dense_exact(pid, backing, session, cursor, cursor + processed)
                    else:
                        for offset in found:
                            candidates.add(offset, session['target'])
                        session['cursor'] = cursor + processed
                    session['failures'] += failures
                    session['engine'] = engine
                    session['scan_skipped_mib'] = skipped / (1 << 20)
                    session['scan_fallback_reason'] = ''
                    return
                except NativeScanUnavailable as error:
                    reasons.append(str(error))
            elif memscan is not None:
                reasons.append(memscan.load_error or 'Kayon memscan unavailable')
            scanner = self.native_exact
            if scanner is not None and scanner.available:
                try:
                    found, processed, failures = scanner.scan(
                        pid, backing.start, cursor, end - cursor, width,
                        session['target'], NUMERIC_MAX_CANDIDATES)
                    if len(found) >= NUMERIC_MAX_CANDIDATES:
                        self._scan_dense_exact(pid, backing, session, cursor, cursor + processed)
                    else:
                        for offset in found:
                            candidates.add(offset, session['target'])
                        session['cursor'] = cursor + processed
                    session['failures'] += failures
                    session['engine'] = 'native C'
                    session['scan_skipped_mib'] = 0.0
                    session['scan_fallback_reason'] = '; '.join(reasons)[:180]
                    return
                except NativeScanUnavailable as error:
                    # Don't make an otherwise-working installation unusable
                    # when the optional .so is missing or process_vm_readv is
                    # denied; retry using the validated existing reader.
                    reasons.append(str(error))
            elif scanner is not None:
                reasons.append(getattr(scanner, 'load_error', None) or 'Native C library unavailable')
            session['engine'] = 'python fallback' if reasons else 'python'
            session['scan_skipped_mib'] = 0.0
            session['scan_fallback_reason'] = '; '.join(reasons)[:180]
            self._scan_dense_exact(pid, backing, session, cursor, end)
        finally:
            elapsed = time.perf_counter() - started
            session['scan_elapsed_ms'] = session.get('scan_elapsed_ms', 0.0) + elapsed * 1000
            session['scan_last_ms'] = elapsed * 1000
            session['scan_last_mib'] = (session['cursor'] - cursor) / (1 << 20)
            session['scan_last_mib_s'] = session['scan_last_mib'] / elapsed if elapsed > 0 else 0

    def _numeric_more(self, pid, before, info, args):
        session = self._assert_numeric(pid, before, info)
        if session['round'] != 1:
            raise EdenUnavailable('Finish covering ranges before refining; restart to search additional ranges')
        if session.get('xor_refine_value') is not None or session.get('unknown_refine_mode'):
            raise EdenUnavailable('Finish the current refinement before extending the baseline')
        if session['kind'] != 'exact' and session['xor_baseline'].storage_limit:
            raise EdenUnavailable('Temporary baseline storage limit reached. Refine the captured portion or free disk space.')
        budget = max(1, min(256, int(args.get('budget_mib', 64)))) * (1 << 20)
        end = min(session['size'], session['cursor'] + budget)
        if session['kind'] in ('xor', 'unknown'):
            self._scan_xor_capture(pid, info['backing'], session, end)
        else:
            self._scan_exact(pid, info['backing'], session, end)
        if self.start_fn(pid) != before:
            self._clear_numeric()
            raise EdenUnavailable('Eden restarted; scan discarded')
        result = self._numeric_result(session)
        result['scan_failures'] = session['failures']
        return result

    def _numeric_next(self, pid, before, info, args):
        session = self._assert_numeric(pid, before, info)
        pushed = self._numeric_push(session)
        try:
            return self._numeric_next_step(pid, before, info, args)
        except Exception:
            if pushed and self.numeric_history and self.numeric is session:
                entry = self.numeric_history.pop()
                del entry
            raise

    def _numeric_next_step(self, pid, before, info, args):
        session = self._assert_numeric(pid, before, info)
        if session.get('kind') == 'auto':
            return self._auto_next(pid, before, info, args)
        mode = str(args.get('mode', 'changed')).lower()
        if session['kind'] == 'xor':
            if mode != 'xor':
                raise EdenUnavailable('XOR scan must use XOR refinement; Reset to use ordinary value comparisons')
            return self._numeric_xor_next(pid, before, info, args)
        if mode not in ('exact', 'changed', 'unchanged', 'increased', 'decreased'):
            raise EdenUnavailable('Choose Exact, Changed, Unchanged, Increased or Decreased')
        width = session['width']
        scan_type = session.get('scan_type', f'u{width*8}')
        target = self._value_input(args.get('value', ''), width, scan_type) if mode == 'exact' else None
        if session['kind'] == 'unknown' and session['round'] == 1:
            return self._numeric_unknown_next(pid, before, info, mode, target, args)
        backing = info['backing']
        candidates = {}
        failures = 0
        fmt = WIDTH_FORMATS[width]

        def matches(old, new):
            return self._compare_values(old, new, width, scan_type, mode, target)

        if session['snapshot'] is not None:
            for off, previous in session['snapshot'].items():
                try:
                    block = self.read_fn(pid, backing.start + off, len(previous))
                    if len(block) != len(previous):
                        raise EdenUnavailable('Short read')
                except (DirectUnavailable, OSError, EdenUnavailable):
                    failures += 1
                    continue
                for at in range(0, len(block) - width + 1, width):
                    old = struct.unpack_from(fmt, previous, at)[0]
                    new = struct.unpack_from(fmt, block, at)[0]
                    if matches(old, new):
                        candidates[off + at] = new
                        if len(candidates) >= NUMERIC_MAX_CANDIDATES:
                            break
                if len(candidates) >= NUMERIC_MAX_CANDIDATES:
                    break
        elif isinstance(session['candidates'], ExactCandidates):
            prior = session['candidates']
            candidates = ExactCandidates(width, directory=self.xor_scratch_dir)
            try:
                prior.flush()
                for index, (off, _, _, _, uniform) in enumerate(prior.index):
                    length = min(NUMERIC_CHUNK, backing.size-off)
                    try:
                        block = self.read_fn(pid, backing.start+off, length)
                        if len(block) != length:
                            raise EdenUnavailable('Short read')
                    except (DirectUnavailable, OSError, EdenUnavailable):
                        failures += 1
                        continue
                    # Common dense case: the entire memory page still has a
                    # single value. Preserve the bitmap without materialising
                    # millions of identical candidates as Python objects.
                    if uniform is not None and len(block) % width == 0:
                        first = struct.unpack_from(fmt, block)[0]
                        if block == struct.pack(fmt, first) * (len(block)//width):
                            if matches(uniform, first):
                                candidates.copy_chunk(prior, index, uniform_override=first)
                            continue
                    for offset, old in prior._entries(index):
                        new = struct.unpack_from(fmt, block, offset-off)[0]
                        if matches(old, new):
                            candidates.add(offset, new)
                candidates.flush()
            except Exception:
                candidates.close()
                raise
        else:
            # Group sparse candidates into single 256 KiB reads. One ioctl per
            # candidate makes 40k matches prohibitively slow on the Deck.
            groups = {}
            for offset, old in session['candidates'].items():
                groups.setdefault(offset // NUMERIC_CHUNK, []).append((offset, old))
            for page, items in sorted(groups.items()):
                off = page * NUMERIC_CHUNK
                length = min(NUMERIC_CHUNK, backing.size - off)
                try:
                    block = self.read_fn(pid, backing.start + off, length)
                    if len(block) != length:
                        raise EdenUnavailable('Short read')
                except (DirectUnavailable, OSError, EdenUnavailable):
                    failures += 1
                    continue
                for offset, old in items:
                    new = struct.unpack_from(fmt, block, offset - off)[0]
                    if matches(old, new):
                        candidates[offset] = new
        if self.start_fn(pid) != before:
            if isinstance(candidates, ExactCandidates):
                candidates.close()
            self._clear_numeric()
            raise EdenUnavailable('Eden restarted; refine discarded')
        if isinstance(session['candidates'], ExactCandidates):
            self._release(session['candidates'])
        session['candidates'] = candidates
        session['snapshot'] = None
        session['failures'] = failures
        session['round'] += 1
        session['page'] = 1
        result = self._numeric_result(session)
        result['scan_failures'] = failures
        return result

    def _numeric_unknown_next(self, pid, before, info, mode, target, args):
        """Refine a full Unknown baseline incrementally into uncapped candidates."""
        session = self._assert_numeric(pid, before, info)
        baseline = session.get('xor_baseline')
        if baseline is None:
            raise EdenUnavailable('Unknown baseline missing; restart the scan')
        pending = session.get('unknown_refine_mode')
        if pending is None:
            session['unknown_refine_mode'] = mode
            session['unknown_refine_target'] = target
            session['unknown_refine_index'] = 0
            session['unknown_refine_cursor'] = session['start']
            if session.get('multi_unknown'):
                session['lanes'] = {w: self._auto_lane_session(session['identity'], w, target, session['size'])
                                    for w in (1, 2, 4)}
            else:
                session['unknown_refine_candidates'] = ExactCandidates(session['width'], directory=self.xor_scratch_dir)
            session['unknown_refine_failures'] = 0
        elif pending != mode or session['unknown_refine_target'] != target:
            raise EdenUnavailable('Unknown refinement underway; keep the same mode/value until finished')
        budget = max(1, min(256, int(args.get('budget_mib', 256)))) * (1 << 20)
        width = session['width']
        kind = session['scan_type']
        stores = ({w: lane['candidates'] for w, lane in session['lanes'].items()}
                  if session.get('multi_unknown') else {width: session['unknown_refine_candidates']})
        fd = self._backing_fd(pid, info['backing'])
        failures = 0
        consumed = 0
        try:
            while session['unknown_refine_index'] < len(baseline.index) and consumed < budget:
                index = session['unknown_refine_index']
                off, old = baseline.read_entry(index)
                consumed += len(old)
                try:
                    now = self._backing_read(pid, info['backing'], off, len(old), fd)
                    if len(now) != len(old):
                        raise EdenUnavailable('Short read')
                except (OSError, DirectUnavailable, EdenUnavailable):
                    failures += 1
                    session['unknown_refine_index'] += 1
                    session['unknown_refine_cursor'] = off + len(old)
                    continue
                for w, candidates in stores.items():
                    if mode == 'exact' and session.get('multi_unknown') and target >= 1 << (8*w):
                        continue
                    lane_type = f'u{w*8}' if session.get('multi_unknown') else kind
                    # Preserve the compact representation of constant chunks.
                    if off % NUMERIC_CHUNK == 0 and len(old) % w == 0:
                        old_word, new_word = old[:w], now[:w]
                        if old == old_word * (len(old)//w) and now == new_word * (len(now)//w):
                            a, b = int.from_bytes(old_word, 'little'), int.from_bytes(new_word, 'little')
                            if self._compare_values(a, b, w, lane_type, mode, target):
                                candidates.add_uniform_chunk(off, len(old), b)
                            continue
                    for at in self.compare_matcher.find(old, now, w, lane_type, mode, target):
                        candidates.add(off + at, int.from_bytes(now[at:at+w], 'little'))
                session['unknown_refine_index'] += 1
                session['unknown_refine_cursor'] = off + len(old)
        finally:
            if fd >= 0:
                os.close(fd)
        session['unknown_refine_failures'] += failures
        if self.start_fn(pid) != before:
            self._clear_numeric()
            raise EdenUnavailable('Eden restarted; Unknown refinement discarded')
        if session['unknown_refine_index'] >= len(baseline.index):
            old = session['candidates']
            self._release(old)
            if session.get('multi_unknown'):
                for lane in session['lanes'].values():
                    lane['candidates'].flush()
                    lane.update(round=2, cursor=session['cursor'])
                session.update(kind='auto', scan_type='auto', width=0)
                session.pop('candidates')
            else:
                session['candidates'] = session.pop('unknown_refine_candidates')
                session['candidates'].flush()
            session['failures'] = session.pop('unknown_refine_failures')
            session['unknown_refine_mode'] = None
            session['round'] = 2
            session['page'] = 1
            self._release(baseline)
            session.pop('xor_baseline')
        result = self._numeric_result(session)
        result['scan_failures'] = session['failures']
        return result

    def _numeric_xor_next(self, pid, before, info, args):
        """Compare two raw samples: old_encoded XOR new_encoded == old_user XOR new_user.

        Before narrowing, this progresses through the compressed baseline in
        bounded 256-MiB steps. After narrowing, every candidate has a stable
        inferred key and subsequent scans only read those candidate pages.
        """
        session = self._assert_numeric(pid, before, info)
        width = session['width']
        value = self._number(args.get('value', ''), width)
        baseline = session.get('xor_baseline')
        budget = max(1, min(256, int(args.get('budget_mib', 256)))) * (1 << 20)
        failures = 0
        if session['round'] == 1:
            if value == session['xor_value']:
                raise EdenUnavailable('Change the in-game amount before XOR Next scan')
            if baseline is None:
                raise EdenUnavailable('XOR baseline missing. Restart the scan.')
            if not self.xor_matcher.native and session['cursor'] - session['start'] > 16 * (1 << 20):
                raise EdenUnavailable('Fast Eden XOR matcher is unavailable on this device. Use a 16 MiB window to avoid a very slow Python comparison.')
            pending = session.get('xor_refine_value')
            if pending is None:
                session['xor_refine_value'] = value
                session['xor_refine_index'] = 0
                session['xor_refine_cursor'] = session['start']
                session['xor_refine_candidates'] = ExactCandidates(width, directory=self.xor_scratch_dir)
                session['xor_refine_keys'] = ExactCandidates(width, directory=self.xor_scratch_dir)
                session['xor_refine_failures'] = 0
            elif pending != value:
                raise EdenUnavailable('XOR refinement underway; keep the same new amount until it finishes')
            delta = session['xor_value'] ^ value
            consumed = 0
            fd = self._backing_fd(pid, info['backing'])
            try:
                while session['xor_refine_index'] < len(baseline.index) and consumed < budget:
                    entry = session['xor_refine_index']
                    off, old = baseline.read_entry(entry)
                    consumed += len(old)
                    try:
                        current = self._backing_read(pid, info['backing'], off, len(old), fd)
                        if len(current) != len(old):
                            raise EdenUnavailable('Short read')
                    except (DirectUnavailable, OSError, EdenUnavailable):
                        failures += 1
                        session['xor_refine_index'] += 1
                        session['xor_refine_cursor'] = off + len(old)
                        continue
                    if off % NUMERIC_CHUNK == 0 and len(old) % width == 0:
                        prior_word, current_word = old[:width], current[:width]
                        if (old == prior_word * (len(old)//width) and
                                current == current_word * (len(current)//width)):
                            prior_bits = int.from_bytes(prior_word, 'little')
                            now_bits = int.from_bytes(current_word, 'little')
                            if prior_bits ^ now_bits == delta:
                                session['xor_refine_candidates'].add_uniform_chunk(off, len(old), value)
                                session['xor_refine_keys'].add_uniform_chunk(
                                    off, len(old), prior_bits ^ session['xor_value'])
                            session['xor_refine_index'] += 1
                            session['xor_refine_cursor'] = off + len(old)
                            continue
                    # Native matcher may return every aligned slot of a dense
                    # window. Store values and inferred keys on disk, not in
                    # a 40,000-entry dictionary.
                    for at in self.xor_matcher.find(old, current, width, delta, len(old)//width):
                        key = int.from_bytes(old[at:at+width], 'little') ^ session['xor_value']
                        offset = off + at
                        session['xor_refine_candidates'].add(offset, value)
                        session['xor_refine_keys'].add(offset, key)
                    session['xor_refine_index'] += 1
                    session['xor_refine_cursor'] = off + len(old)
            finally:
                if fd >= 0:
                    os.close(fd)
            session['xor_refine_failures'] += failures
            if self.start_fn(pid) != before:
                self._clear_numeric()
                raise EdenUnavailable('Eden restarted; XOR refinement discarded')
            finished = session['xor_refine_index'] >= len(baseline.index)
            if finished:
                self._release(session['candidates'])
                session['candidates'] = session.pop('xor_refine_candidates')
                session['xor_keys'] = session.pop('xor_refine_keys')
                session['candidates'].flush()
                session['xor_keys'].flush()
                session['xor_value'] = value
                session['round'] = 2
                session['page'] = 1
                session['failures'] = session.pop('xor_refine_failures')
                session['xor_refine_value'] = None
                self._release(baseline)
                session.pop('xor_baseline')
            result = self._numeric_result(session)
            result['scan_failures'] = session['failures']
            return result

        # The key discovered in round 2 must keep decoding the same address.
        if value == session['xor_value']:
            raise EdenUnavailable('Change the in-game amount before another XOR refinement')
        previous = session['candidates']
        old_keys = session['xor_keys']
        candidates = ExactCandidates(width, directory=self.xor_scratch_dir)
        keys = ExactCandidates(width, directory=self.xor_scratch_dir)
        fmt = WIDTH_FORMATS[width]
        fd = self._backing_fd(pid, info['backing'])
        try:
            previous.flush()
            old_keys.flush()
            if len(previous.index) != len(old_keys.index):
                raise EdenUnavailable('XOR key index mismatch; refine aborted')
            for index, (off, _, _, _, _) in enumerate(previous.index):
                length = min(NUMERIC_CHUNK, info['backing'].size - off)
                try:
                    data = self._backing_read(pid, info['backing'], off, length, fd)
                    if len(data) != length:
                        raise EdenUnavailable('Short read')
                except (DirectUnavailable, OSError, EdenUnavailable):
                    failures += 1
                    continue
                for (offset, _), (key_offset, key) in zip(previous._entries(index), old_keys._entries(index)):
                    if offset != key_offset:
                        raise EdenUnavailable('XOR candidate/key alignment mismatch')
                    raw = struct.unpack_from(fmt, data, offset - off)[0]
                    if raw ^ key == value:
                        candidates.add(offset, value)
                        keys.add(offset, key)
            candidates.flush()
            keys.flush()
        except Exception:
            candidates.close()
            keys.close()
            raise
        finally:
            if fd >= 0:
                os.close(fd)
        if self.start_fn(pid) != before:
            candidates.close()
            keys.close()
            self._clear_numeric()
            raise EdenUnavailable('Eden restarted; XOR refinement discarded')
        self._release(previous)
        self._release(old_keys)
        session['candidates'] = candidates
        session['xor_keys'] = keys
        session['xor_value'] = value
        session['round'] += 1
        session['page'] = 1
        session['failures'] = failures
        result = self._numeric_result(session)
        result['scan_failures'] = failures
        return result

    def _numeric_edit(self, pid, before, info, args):
        session = self._assert_numeric(pid, before, info)
        if session.get('kind') == 'auto':
            out = self._in_lane(session, args, lambda: self._numeric_edit(pid, before, info, args))
            return {**self._auto_result(session), 'edited': out.get('edited')}
        addr = str(args.get('address', ''))
        if not re.fullmatch(r'\+0x[0-9a-fA-F]+', addr):
            raise EdenUnavailable('Edit requires a selected +0x backing-offset result')
        offset = int(addr[1:], 16)
        width = session['width']
        scan_type = session.get('scan_type', f'u{width*8}')
        if offset not in session['candidates']:
            raise EdenUnavailable('Address is not in the current numeric candidate list')
        if offset % width or offset + width > info['backing'].size:
            raise EdenUnavailable('Unaligned or out-of-bounds backing offset')
        expected = self._value_input(args.get('expected', ''), width, scan_type)
        value = self._value_input(args.get('value', ''), width, scan_type)
        # A live preview can differ from the scan snapshot. Check both the
        # original candidate here and the displayed value against RAM below.
        baseline = self._value_input(args['scan_value'], width, scan_type) if 'scan_value' in args else expected
        if session['candidates'][offset] != baseline:
            raise EdenUnavailable('Result changed since selection; refresh candidates')
        # Re-read the actual memory immediately before writing. Dynamic game
        # values are expected to move; never silently overwrite a stale match.
        absolute = info['backing'].start + offset
        key = 0
        if session['kind'] == 'xor':
            if not session['xor_keys'] or offset not in session['xor_keys']:
                raise EdenUnavailable('XOR candidate has not been verified in a second snapshot')
            key = session['xor_keys'][offset]
        encoded = struct.pack(WIDTH_FORMATS[width], value ^ key)
        old = self.read_fn(pid, absolute, width)
        if len(old) != width or struct.unpack(WIDTH_FORMATS[width], old)[0] != (expected ^ key):
            raise EdenUnavailable('Value changed in-game; refine again before editing')
        if self.start_fn(pid) != before or self._identity(pid, before, discover(self.maps_fn(pid))) != session['identity']:
            self._clear_numeric()
            raise EdenUnavailable('Mapping changed before edit; write blocked')
        self.write_fn(pid, absolute, encoded)
        actual = self.read_fn(pid, absolute, width)
        if actual != encoded:
            raise EdenUnavailable('Write was attempted but readback did not match. Game may have overwritten it.')
        session['candidates'][offset] = value
        result = self._numeric_result(session)
        result['edited'] = {'address': addr, 'value': self._display_value(value, width, scan_type), 'readback': True}
        return result

    def _numeric_target(self, pid, before, info, args):
        """Resolve an exact Eden scan hit to its Linux host address for Tools.

        The result is *not* a Switch guest address or an executable RIP. Keep
        the scan session intact and reject stale/changed candidates before
        offering a ptrace debugger handoff.
        """
        session = self._assert_numeric(pid, before, info)
        if session.get('kind') == 'auto':
            return self._in_lane(session, args, lambda: self._numeric_target(pid, before, info, args))
        addr = str(args.get('address', ''))
        if not re.fullmatch(r'\+0x[0-9a-fA-F]+', addr):
            raise EdenUnavailable('Select a HostMemory +0x scan result first')
        offset = int(addr[1:], 16)
        width = session['width']
        if offset not in session['candidates'] or offset % width or offset + width > info['backing'].size:
            raise EdenUnavailable('Address is no longer a valid aligned scan candidate')
        value = session['candidates'][offset]
        key = 0
        if session['kind'] == 'xor':
            keys = session.get('xor_keys') or {}
            if offset not in keys:
                raise EdenUnavailable('XOR result needs a verified second scan before debugging')
            key = keys[offset]
        absolute = info['backing'].start + offset
        current = self.read_fn(pid, absolute, width)
        expected = struct.pack(WIDTH_FORMATS[width], value ^ key)
        changed = current != expected
        if changed and not args.get('allow_changed', False):
            raise EdenUnavailable('This hit changed in-game; refine again before opening Tools')
        live_maps = self.maps_fn(pid)
        if self.start_fn(pid) != before or self._identity(pid, before, discover(live_maps)) != session['identity']:
            self._clear_numeric()
            raise EdenUnavailable('Eden process or backing changed; debugger handoff blocked')
        # Eden can access HostMemory through mmap aliases. x86 hardware watchpoints
        # are VIRTUAL-address based: a watchpoint on backing.start+offset does
        # not trap writes through an alias of the very same physical page.
        # Offer writable, exact-file-offset aliases; never mistake a 512 GiB
        # reservation for 512 GiB of allocated physical RAM.
        backing = info['backing']
        mapped = [r for r in live_maps if r is not backing
                  and r.start != backing.start and r.device == backing.device
                  and r.inode == backing.inode and r.perms.startswith('rw')
                  and r.offset <= offset and offset + width <= r.offset + r.size]
        guest = set(info['regions']) if info['confirmed'] else set()
        mapped.sort(key=lambda r: (r not in guest, r.start))
        aliases = [f'0x{r.start + offset - r.offset:X}' for r in mapped]
        # Only use validated guest-fastmem mappings. A HostMemory offset itself
        # is a physical backing location and must never be sent to guest GDB.
        virtual = []
        if info['confirmed'] and info['base'] is not None:
            for region in mapped:
                if region not in guest:
                    continue
                guest_va = region.start + offset - region.offset - info['base']
                if 0 <= guest_va < FASTMEM_BYTES:
                    candidate = f'0x{guest_va:X}'
                    if candidate not in virtual:
                        virtual.append(candidate)
        scan_type = session.get('scan_type', f'u{width*8}')
        return {'pid': pid, 'starttime': str(before), 'address': f'0x{absolute:X}',
                'backing_offset': addr, 'value': self._display_value(value, width, scan_type), 'width': width,
                'raw_value': str(value ^ key), 'live_value': self._display_value(struct.unpack(WIDTH_FORMATS[width], current)[0] ^ key, width, scan_type),
                # GDB guest-VA resolution must match the actual bytes currently
                # in HostMemory, including for XOR-coded values.
                'live_raw_hex': current.hex(),
                'changed': changed, 'guest_address': False,
                'watch_addresses': aliases[:16], 'watch_alias_count': len(aliases),
                'watch_address': aliases[0] if aliases else f'0x{absolute:X}',
                'guest_watch_addresses': virtual[:8],
                'guest_address_confirmed': bool(virtual)}

    def _choose(self):
        candidates = self.processes_fn()
        if self.selected:
            match = next((item for item in candidates if item[0] == self.selected
                          and item[1] == self.selected_start), None)
            if not match:
                raise EdenUnavailable('Selected Eden process exited or restarted. Refresh process selection.')
            return match
        if not candidates:
            raise EdenUnavailable('No running Eden process detected. Start an Eden game first.')
        # An AppImage wrapper may also look like Eden. Prefer the process that
        # actually owns a HostMemory allocation; never guess among two games.
        with_memory = []
        for candidate in candidates:
            try:
                if _memory_groups(self.maps_fn(candidate[0])):
                    with_memory.append(candidate)
            except OSError:
                continue
        if len(with_memory) == 1:
            return with_memory[0]
        if len(with_memory) > 1:
            raise EdenUnavailable('Multiple Eden processes have guest memory. Select the intended PID.')
        if len(candidates) == 1:
            return candidates[0]
        raise EdenUnavailable('Multiple Eden processes detected. Select the game PID.')

    def _inspect(self):
        pid, before = self._choose()
        maps = self.maps_fn(pid)
        info = discover(maps)
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted during mapping discovery')
        return pid, before, info

    @staticmethod
    def _summary(pid, info):
        regions = info['regions']
        base = info['base']
        label = 'Guest VA' if base is not None else 'Backing offset'
        return {'pid': pid, 'kind': info['kind'], 'confirmed': info['confirmed'],
                'game': detect_switch_game(pid),
                'base': f'0x{base:X}' if base is not None else None,
                'coverage_mib': round(sum(r.size for r in regions) / (1 << 20), 1),
                'regions': [{'address': f'0x{r.start - base:X}' if base is not None else f'+0x{r.offset:X}',
                             'size_mib': round(r.size / (1 << 20), 2), 'perms': r.perms}
                            for r in regions[:10]],
                'region_count': len(regions), 'label': label,
                'hint': ('Guest VA inferred from validated fastmem reservation. '
                         'Real Deck/game validation is still required.' if base is not None
                         else 'Found backing memory only; guest virtual addresses not yet resolved.')}

    def _search(self, pid, before, info, args):
        pattern, mask = _encode_query(str(args.get('kind', 'text')),
                                      str(args.get('value', '')),
                                      str(args.get('encoding', 'utf8')))
        budget_mib = max(1, min(32, int(args.get('budget_mib', 8))))
        budget = min(MAX_SEARCH_BYTES, budget_mib * (1 << 20))
        scanned, failures, matches = 0, 0, []
        base = info['base']
        for region in info['regions']:
            if scanned >= budget or len(matches) >= MAX_MATCHES:
                break
            # Each VMA is scanned once. Duplicate backing aliases are
            # suppressed when guest-virtual mappings are resolved.
            pos, overlap = region.start, b''
            while pos < region.end and scanned < budget and len(matches) < MAX_MATCHES:
                size = min(CHUNK_BYTES, region.end - pos, budget - scanned)
                try:
                    block = self.read_fn(pid, pos, size)
                    if len(block) != size:
                        raise EdenUnavailable('Short read')
                except (DirectUnavailable, EdenUnavailable, OSError):
                    failures += 1
                    scanned += size
                    pos += size
                    overlap = b''
                    continue
                combined = overlap + block
                for at in _match_offsets(combined, pattern, mask):
                    absolute = pos - len(overlap) + at
                    if absolute + len(pattern) > region.end:
                        continue
                    addr = (f'0x{absolute - base:X}' if base is not None
                            else f'+0x{region.offset + absolute - region.start:X}')
                    matches.append({'address': addr,
                                    'preview': combined[at:at + min(len(pattern), 16)].hex(' ').upper()})
                    if len(matches) == MAX_MATCHES:
                        break
                overlap = combined[-(len(pattern) - 1):] if len(pattern) > 1 else b''
                scanned += size
                pos += size
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted while searching; results discarded')
        return {'matches': matches, 'scanned_mib': round(scanned / (1 << 20), 2),
                'failures': failures, 'truncated': scanned >= budget or len(matches) >= MAX_MATCHES,
                'label': 'Guest VA' if base is not None else 'Backing offset',
                'hint': 'Read-only, budget-limited search. No match does not prove absence.'}

    def _anchors(self, pid, before, info, args):
        """Use header and game-name strings as *hints* within bounded backing windows.

        A hit is not proof of a guest virtual address or an allocated game heap.
        This is helpful for picking a nearby numeric window on an 8 GiB memfd.
        """
        backing = info['backing']
        start_mib = int(args.get('start_mib', 0))
        if start_mib < 0 or start_mib * (1 << 20) >= backing.size:
            raise EdenUnavailable('Anchor window is outside HostMemory')
        start = start_mib * (1 << 20)
        end = min(backing.size, start + MAX_SEARCH_BYTES)
        matches, failures = [], 0
        for off in range(start, end, CHUNK_BYTES):
            length = min(CHUNK_BYTES, end - off)
            try:
                block = self.read_fn(pid, backing.start + off, length)
                if len(block) != length:
                    raise EdenUnavailable('Short read')
            except (DirectUnavailable, OSError, EdenUnavailable):
                failures += 1
                continue
            for name, pattern in ANCHORS.items():
                at = block.find(pattern)
                if at >= 0:
                    offset = off + at
                    matches.append({'name': name, 'address': f'+0x{offset:X}',
                                    'window_mib': offset // (1 << 20)})
            if len(matches) >= MAX_MATCHES:
                break
        if self.start_fn(pid) != before:
            raise EdenUnavailable('Eden restarted during anchor probe')
        return {'anchors': matches[:MAX_MATCHES], 'anchor_failures': failures,
                'anchor_scanned_mib': round((end-start)/(1<<20), 2),
                'anchor_hint': 'String/header anchors are location clues, not proof of a guest RAM address.'}

    def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        if action == 'numeric-auto-stop':
            # Set the event without acquiring self.lock; a 256 MiB read may
            # currently own the lock, but Stop must still be responsive.
            job = self.auto_exact
            if job and job['running']:
                job['stop'].set()
            return {'ok': True, 'result': {'scan_auto_stopping': bool(job and job['running'])}}
        with self.lock:
            try:
                if action == 'numeric-auto-status':
                    return {'ok': True, 'result': self._auto_exact_state()}
                if action in ('numeric-auto-start', 'numeric-auto-resume'):
                    return {'ok': True, 'result': self._auto_exact_start(action, args)}
                if self.auto_exact and self.auto_exact['running'] and action not in \
                        ('status', 'processes'):
                    raise EdenUnavailable('Eden Exact scan running; Stop before changing the scan')
                if action == 'processes':
                    candidates = self.processes_fn()
                    result = {'processes': [{'pid': pid, 'name': f'Eden PID {pid}',
                                             'game': detect_switch_game(pid)}   # read-only open-file lookup
                                            for pid, _ in candidates], 'selected': self.selected}
                elif action == 'select-process':
                    pid = int(args.get('pid', 0))
                    if pid:
                        candidate = next((p for p in self.processes_fn() if p[0] == pid), None)
                        if not candidate:
                            raise EdenUnavailable('PID is not a running Eden executable')
                        self.selected, self.selected_start = candidate
                    else:
                        self.selected, self.selected_start = 0, None
                    self._clear_numeric()
                    result = {'selected': self.selected}
                elif action in ('status', 'diagnose', 'search', 'anchors', 'browser-read', 'browser-write', 'browser-watch-target', 'numeric-first',
                                'numeric-more', 'numeric-next', 'numeric-page', 'numeric-live', 'numeric-edit',
                                'numeric-target', 'numeric-reset', 'numeric-undo'):
                    pid, before, info = self._inspect()
                    result = self._summary(pid, info)
                    if self.numeric and self.numeric['identity'] != self._identity(pid, before, info):
                        self._clear_numeric()
                    if action == 'diagnose':
                        samples = []
                        for region in info['regions'][:8]:
                            try:
                                sample = self.read_fn(pid, region.start, min(64, region.size))
                                samples.append({'ok': True, 'hex': sample[:16].hex(' ').upper()})
                            except (DirectUnavailable, OSError) as error:
                                samples.append({'ok': False, 'error': str(error)[:140]})
                        result['samples'] = samples
                        result['readable_samples'] = sum(s['ok'] for s in samples)
                    if action in ('browser-read', 'browser-write'):
                        result = self._browser_memory(pid, before, info, action, args)
                    if action == 'browser-watch-target':
                        result = {'target': self._browser_watch_target(pid, before, info, args)}
                    if action == 'search':
                        result.update(self._search(pid, before, info, args))
                    if action == 'anchors':
                        result.update(self._anchors(pid, before, info, args))
                    if action == 'numeric-first':
                        result.update(self._numeric_first(pid, before, info, args))
                    if action == 'numeric-more':
                        result.update(self._numeric_more(pid, before, info, args))
                    if action == 'numeric-next':
                        result.update(self._numeric_next(pid, before, info, args))
                    if action == 'numeric-undo':
                        result.update(self._numeric_undo(pid, before, info))
                    if action == 'numeric-page':
                        session = self._assert_numeric(pid, before, info)
                        session['page'] = max(1, int(args.get('page', 1)))
                        result.update(self._numeric_result(session))
                    if action == 'numeric-live':
                        result.update(self._numeric_live(pid, before, info))
                    if action == 'numeric-edit':
                        result.update(self._numeric_edit(pid, before, info, args))
                    if action == 'numeric-target':
                        result.update({'target': self._numeric_target(pid, before, info, args)})
                    if action == 'numeric-reset':
                        self._clear_numeric()
                        result['scan_active'] = False
                    if action in ('status', 'diagnose', 'search') and self.numeric:
                        result.update(self._numeric_result(self.numeric))
                else:
                    raise EdenUnavailable('Unsupported Eden action')
                return {'ok': True, 'result': result}
            except (EdenUnavailable, XORStorageError, CandidateStorageError,
                    DirectUnavailable, OSError, ValueError) as error:
                return {'ok': False, 'error': str(error)[:320]}
