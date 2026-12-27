"""Malory melonDS guest RAM adapter (Nintendo DS / DSi).

melonDS on Linux backs guest memory with one POSIX shared-memory file
(``/dev/shm/melondsfastmem<pid>``, unlinked right after creation) that it maps
into its own address space. Malory reads that mapping directly through
process_vm_readv; no emulator plug-in, Lua script or GDB stub is involved, so
scanning works while the debugger is not attached and the JIT is on.

Layout of that mapping (src/ARMJIT_Memory.cpp, MemoryBase):

    0x0000000  main RAM            (0x1000000 bytes; the DS only uses 4 MiB, DSi 16 MiB)
    0x1000000  shared WRAM         (0x8000)    guest 0x03000000 view
    0x1008000  ARM7 WRAM           (0x10000)   guest 0x03800000 view
    0x1018000  DTCM                (0x4000)    (not scanned: its guest address is software-configured)
    ...        DSi NWRAM A/B/C

Safety rules (fail closed, like the GBA adapters):
  * the mapping is only trusted when a valid DS cartridge header (header CRC16 and
    Nintendo-logo CRC) is found at the fixed place the firmware copies it to;
  * more than one candidate DS instance in a process is refused as ambiguous;
  * a changed process, shm base, or game resets the scan session.
"""
from __future__ import annotations

import array
import struct
import malory_autoscan as autoscan
from malory_scan_history import ScanHistory
import os
import re
import socket
import threading
from dataclasses import dataclass

from malory_eden_compare import EdenComparator
from malory_eden_xor import XORMatcher
from malory_mgba_direct import (DirectUnavailable, read_process, start_time,
                                    write_process)

SHM_NAME = re.compile(r'/dev/shm/melondsfastmem\d+')
MIN_MAPPING = 0x10DC000          # MemoryBase total on every supported build
MAIN_BASE = 0x02000000
SWRAM_OFFSET, SWRAM_SIZE, SWRAM_GUEST = 0x1000000, 0x8000, 0x03000000
A7WRAM_OFFSET, A7WRAM_SIZE, A7WRAM_GUEST = 0x1008000, 0x10000, 0x03800000
HEADER_NDS = 0x3FFE00            # guest 0x027FFE00
HEADER_DSI = 0xFFFE00            # guest 0x02FFFE00
MAX_ROWS = 12
READ_CHUNK = 1 << 20
EXE_NAMES = ('melonds',)          # substring match, case-insensitive (melonDS, melonDS-qt, melonDS.AppImage)
WIDTHS = {8: 1, 16: 2, 32: 4}
_FIRST_MODES = ('exact', 'unknown', 'xor', 'xor-money')
_NEXT_MODES = ('exact', 'changed', 'unchanged', 'increased', 'decreased', 'xor', 'xor-money')


class MelonError(Exception):
    pass


# ------------------------------------------------------------------ identity
def crc16(data: bytes, crc: int = 0xFFFF) -> int:
    """CRC-16/MODBUS, the checksum used by the NDS cartridge header."""
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc & 0xFFFF


def parse_header(raw: bytes):
    """Return {'title','code','unit'} for a valid DS header, else None."""
    if len(raw) < 0x160:
        return None
    if int.from_bytes(raw[0x15C:0x15E], 'little') != 0xCF56:
        return None
    if int.from_bytes(raw[0x15E:0x160], 'little') != crc16(raw[:0x15E]):
        return None
    title = raw[0:12].split(b'\0', 1)[0].decode('ascii', 'replace').strip()
    code = raw[12:16].decode('ascii', 'replace')
    if not re.fullmatch(r'[0-9A-Za-z]{4}', code):
        return None
    return {'title': title or code, 'code': code, 'unit': raw[0x12], 'version': f'Rev {raw[0x1E]}'}


# ------------------------------------------------------------------ discovery
@dataclass(frozen=True)
class Instance:
    pid: int
    base: int            # host address of main RAM (file offset 0 of the shm mapping)
    size: int            # mapping size
    console: str         # 'NDS' or 'DSi'
    main_size: int       # bytes of main RAM that exist for this console
    title: str
    code: str
    version: str = ''    # cartridge header revision (0x1E), recorded with saved patches

    def regions(self):
        """(name, host_offset, size, guest_base) in snapshot order."""
        return (('main', 0, self.main_size, MAIN_BASE),
                ('swram', SWRAM_OFFSET, SWRAM_SIZE, SWRAM_GUEST),
                ('arm7wram', A7WRAM_OFFSET, A7WRAM_SIZE, A7WRAM_GUEST))

    @property
    def ram_size(self):
        return self.main_size + SWRAM_SIZE + A7WRAM_SIZE

    def index_to_address(self, index):
        for _name, _off, size, guest in self._layout():
            if index < size:
                return guest + index
            index -= size
        raise ValueError('RAM index out of range')

    def _layout(self):
        return tuple((n, o, s, g) for n, o, s, g in self.regions())

    def address_to_index(self, address, width):
        at = 0
        for _name, _off, size, guest in self._layout():
            if guest <= address and address + width <= guest + size:
                if (address - guest) % width:
                    raise ValueError('Address must be aligned to the value width')
                return at + address - guest
            at += size
        raise ValueError('Address must be inside DS main RAM, shared WRAM or ARM7 WRAM')

    def host_address(self, index):
        for _name, off, size, _guest in self._layout():
            if index < size:
                return self.base + off + index
            index -= size
        raise ValueError('RAM index out of range')


def _parse_maps(pid):
    out = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            out.append((start, end, parts[1], int(parts[2], 16), parts[5] if len(parts) > 5 else ''))
    return out


def find_instances(pid, read_fn=read_process):
    """Every valid DS instance in the process; usually exactly one."""
    found = []
    seen = set()
    for start, end, perms, offset, name in _parse_maps(pid):
        if offset != 0 or perms[:2] != 'rw' or not SHM_NAME.search(name):
            continue
        if end - start < MIN_MAPPING or start in seen:
            continue
        seen.add(start)
        for console, header_at, main_size in (('DSi', HEADER_DSI, 0x1000000), ('NDS', HEADER_NDS, 0x400000)):
            try:
                info = parse_header(read_fn(pid, start + header_at, 0x200))
            except (DirectUnavailable, OSError):
                continue
            if info is None:
                continue
            if console == 'DSi' and not (info['unit'] & 2):
                continue            # DSi-sized header copy only counts for DSi-capable carts
            found.append(Instance(pid, start, end - start, console, main_size, info['title'], info['code'],
                                  info.get('version', '')))
            break
    return found


def locate_instance(pid, read_fn=read_process):
    found = find_instances(pid, read_fn)
    if not found:
        raise MelonError('No melonDS guest RAM found: the shared-memory mapping with a valid DS header is '
                         'missing. Start a game (not just the menu) in a Linux melonDS build with fast memory '
                         '(JIT) support, or an AppImage/native build that runs in this session.')
    if len(found) > 1:
        raise MelonError('This melonDS process hosts several DS instances; refusing to guess which one to scan. '
                         'Close the extra windows.')
    return found[0]


def running_melonds(extra_names=()):
    """[(pid, start_time)] of processes that look like melonDS (name match only; RAM is verified later)."""
    needles = tuple(n.lower() for n in EXE_NAMES + tuple(extra_names))
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            exe = os.path.basename(os.readlink(f'/proc/{pid}/exe')).lower().split(' (deleted)')[0]
            with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
                comm = stream.read().strip().lower()
            if not any(n in exe or n in comm for n in needles):
                continue
            found.append((pid, start_time(pid)))
        except (OSError, ValueError, PermissionError):
            continue
    return found


def running_melonds_details(extra_names=()):
    out = []
    for pid, started in running_melonds(extra_names):
        try:
            name = os.path.basename(os.readlink(f'/proc/{pid}/exe')).split(' (deleted)')[0]
        except OSError:
            name = 'melonDS'
        out.append({'pid': pid, 'start': started, 'name': name})
    return out


# ------------------------------------------------------------------- memory
class MelonBridge:
    """One bound melonDS process: identity, snapshots and verified edits."""

    transport = 'Native melonDS (shared guest RAM)'

    def __init__(self, selected=None, extra_names=(), read_fn=read_process, write_fn=write_process):
        self.selected = selected
        self.extra_names = tuple(extra_names)
        self.read_fn, self.write_fn = read_fn, write_fn
        self.instance = None

    def __enter__(self):
        games = running_melonds(self.extra_names)
        if not games:
            raise DirectUnavailable('No melonDS process detected')
        if self.selected is not None:
            if self.selected not in games:
                raise DirectUnavailable('Selected melonDS process exited or restarted. Refresh the process list.')
            candidates = [self.selected]
        else:
            candidates = games
        bound = []
        for pid, started in candidates:
            try:
                bound.append((locate_instance(pid, self.read_fn), started))
            except (MelonError, DirectUnavailable, OSError):
                continue
        if not bound:
            if self.selected is not None:
                locate_instance(self.selected[0], self.read_fn)     # raises the specific reason
            raise MelonError('melonDS is running but no game RAM was found. Start a game first.')
        if len(bound) > 1:
            raise MelonError('Several melonDS games are running; select one in the process list.')
        self.instance, self.started = bound[0]
        return self

    def __exit__(self, *_):
        return False

    # identity -----------------------------------------------------------
    def identity(self):
        inst = self.instance
        # Re-read the header now so a different cartridge in the same process is noticed.
        info = parse_header(self.read_fn(inst.pid, inst.base + (HEADER_DSI if inst.console == 'DSi' else HEADER_NDS), 0x200))
        if info is None:
            raise MelonError('The DS cartridge header is not readable right now (game booting or resetting).')
        return (info['code'], info['title'], inst.pid, self.started, inst.base)

    def game_info(self):
        return {'name': self.instance.title, 'product_code': self.instance.code, 'version': self.instance.version}

    # data ---------------------------------------------------------------
    def snapshot(self):
        inst = self.instance
        parts = []
        for _name, off, size, _guest in inst.regions():
            data = bytearray()
            for at in range(0, size, READ_CHUNK):
                data += self.read_fn(inst.pid, inst.base + off + at, min(READ_CHUNK, size - at))
            if len(data) != size:
                raise MelonError('Incomplete DS RAM snapshot')
            parts.append(bytes(data))
        return b''.join(parts)

    def write(self, address, bits, value):
        inst = self.instance
        width = bits // 8
        index = inst.address_to_index(address, width)
        host = inst.host_address(index)
        data = value.to_bytes(width, 'little')
        self.write_fn(inst.pid, host, data)
        if self.read_fn(inst.pid, host, width) != data:
            # The game may legitimately overwrite the value within microseconds; report honestly.
            raise MelonError('melonDS did not keep the edited value (the game overwrote it immediately).')


# -------------------------------------------------------------------- scans
def format_f32(raw):
    """Keep common values short without changing bits when a result is reused."""
    packed = raw.to_bytes(4, 'little')
    number = struct.unpack('<f', packed)[0]
    for digits in range(6, 10):
        text = format(number, f'.{digits}g')
        try:
            if struct.pack('<f', float(text)) == packed:
                return text
        except OverflowError:
            continue
    return text


@dataclass
class Session:
    identity: tuple | None = None
    width: int = 1
    candidates: object = None            # range (every aligned offset) or array('I') of byte offsets
    previous: bytes | None = None
    round: int = 0
    xor_value: int | None = None
    xor_keys: dict | None = None
    scan_mode: str = 'exact'
    auto: bool = False                   # Auto type: candidates are packed (width, offset) keys
    floating: bool = False               # alpha.72: 32-bit float values (PS2 / Xbox)


def parse_int(v):
    if isinstance(v, bool):
        raise ValueError('Enter an unsigned integer')
    text = str(v).strip()
    try:
        return int(text, 16) if text.lower().startswith('0x') else int(text, 10)
    except (ValueError, TypeError):
        raise ValueError('Enter a decimal integer or 0x hex')


def _as_array(offsets):
    out = array.array('I')
    out.extend(offsets)
    return out


class MelonDS(ScanHistory):
    """MGBA-style request contract: request(action, args) -> {'ok', 'result'|'error'}."""

    def __init__(self, extra_names=(), native_dir=None, read_fn=read_process, write_fn=write_process):
        native_dir = native_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin')
        self.compare = EdenComparator(os.path.join(native_dir, 'eden-compare.so'))
        self.xor = XORMatcher(os.path.join(native_dir, 'eden-xor.so'))
        self.extra_names = tuple(extra_names)
        self.read_fn, self.write_fn = read_fn, write_fn
        self.session = Session()
        self.lock = threading.RLock()
        self.selected = None
        self._peek_cache = {}

    def _reset(self):
        self.session = Session()

    # listing ------------------------------------------------------------
    def _peek_game(self, pid):
        """Read-only title for a LISTED process; nothing is bound or attached."""
        try:
            inst = locate_instance(pid, self.read_fn)
        except (MelonError, DirectUnavailable, OSError):
            return None
        return {'name': inst.title, 'product_code': inst.code, 'source': 'melonds', 'console': inst.console}

    # scanning -----------------------------------------------------------
    def _filter(self, mode, old, new, width, value, candidates, floating=False):
        """Positions (byte offsets) among `candidates` for which the comparison holds. `floating`: 32-bit floats
        (`value` is then the float's bits; Exact compares the float value)."""
        every = isinstance(candidates, range) and candidates.step == width and len(candidates) * width == len(new)
        if every:
            return _as_array(self.compare.find(old or new, new, width, 'f32' if floating else 'int', mode, value))
        code = 'f' if floating else {1: 'B', 2: 'H', 4: 'I'}[width]
        if floating:
            value = struct.unpack('<f', int(value or 0).to_bytes(4, 'little'))[0]
        view_new = memoryview(new).cast(code)
        view_old = memoryview(old).cast(code) if old is not None else None
        out = array.array('I')
        for at in candidates:
            i = at // width
            cur = view_new[i]
            if mode == 'exact':
                hit = cur == value
            else:
                prev = view_old[i]
                hit = (cur != prev if mode == 'changed' else cur == prev if mode == 'unchanged'
                       else cur > prev if mode == 'increased' else cur < prev)
            if hit:
                out.append(at)
        return out

    def _filter_xor(self, old, new, width, delta, candidates):
        every = isinstance(candidates, range) and candidates.step == width and len(candidates) * width == len(new)
        if every:
            return _as_array(self.xor.find(old, new, width, delta, len(new) // width))
        mask = (1 << (width * 8)) - 1
        view_new = memoryview(new).cast({1: 'B', 2: 'H', 4: 'I'}[width])
        view_old = memoryview(old).cast({1: 'B', 2: 'H', 4: 'I'}[width])
        out = array.array('I')
        for at in candidates:
            i = at // width
            if (view_old[i] ^ view_new[i]) & mask == delta:
                out.append(at)
        return out

    def _preview_page(self, inst, bridge, args):
        page = int(args.get('page', 1))
        if not args.get('live'):
            return self._rows(inst, bridge.snapshot(), page)
        return self._rows(inst, None, page, read=bridge.read_fn)

    def _rows(self, inst, memory, page=1, read=None):
        ses = self.session
        positions = ses.candidates if ses.candidates is not None else []
        if ses.xor_value is not None and not ses.xor_keys and ses.round == 1:
            return {'count': 0, 'page': 1, 'pages': 1, 'rows': [], 'round': 1, 'bits': ses.width * 8,
                    'game': ses.identity[1] if ses.identity else '', 'mode': ses.scan_mode, 'awaiting': True,
                    'hint': 'XOR snapshot saved. Change the in-game value, then Next scan.'}
        total = len(positions)
        maxpage = max(1, (total + MAX_ROWS - 1) // MAX_ROWS)
        page = min(max(1, page), maxpage)
        rows = []
        for index in positions[(page - 1) * MAX_ROWS:page * MAX_ROWS]:
            index = int(index)
            width = ses.width
            if ses.auto:
                index, width = autoscan.unpack(index)
            # Shared by DS, PS1, PS2 and Xbox. Only read candidates from this
            # page, using the instance layout for non-contiguous guest RAM.
            if read is not None:
                data = read(inst.pid, inst.host_address(index), width)
                if len(data) != width:
                    raise OSError('Incomplete live result read')
            else:
                data = memory[index:index + width]
            raw = int.from_bytes(data, 'little')
            row = {'address': f'0x{inst.index_to_address(index):08X}', 'value': raw}
            if ses.floating:
                row['value'] = format_f32(raw)
                row['type'] = 'f32'
            if ses.auto:
                row['bits'] = width * 8
            if ses.xor_keys is not None and index in ses.xor_keys:
                row['value'] = raw ^ ses.xor_keys[index]
                row['rawValue'] = raw
            rows.append(row)
        return {'count': total, 'page': page, 'pages': maxpage, 'rows': rows, 'round': ses.round,
                'bits': 0 if ses.auto else ses.width * 8, 'mode': ses.scan_mode, 'float': ses.floating,
                'game': ses.identity[1] if ses.identity else ''}

    def _scan_auto(self, bridge, inst, identity, same, action, args):
        ses = self.session
        mode = str(args.get('mode', 'exact'))
        if mode not in (autoscan.FIRST_MODES if action == 'first' else autoscan.NEXT_MODES):
            raise ValueError('Auto supports Exact or Unknown with normal comparison rules')
        value = 0
        if mode == 'exact':
            value = parse_int(args.get('value', ''))
            if not 0 <= value < 1 << 32:
                raise ValueError('Value outside unsigned 32-bit range')
        snapshot = bridge.snapshot()
        if action == 'next':
            if ses.candidates is None or not same:
                raise ValueError('Run a first scan before refining')
            if not ses.auto:
                raise ValueError('Value type changed. Reset first.')
            keys = autoscan.refine(ses.candidates, ses.previous, snapshot, mode, value)
            round_no, scan_mode = ses.round + 1, ses.scan_mode
        elif mode == 'unknown':
            keys = autoscan.MultiWidthMask(len(snapshot))
            round_no, scan_mode = 1, 'unknown'
        else:
            keys = autoscan.first(lambda w: self._filter('exact', None, snapshot, w, value,
                                                          range(0, len(snapshot), w)), value)
            round_no, scan_mode = 1, 'exact'
        self.session = Session(identity, 1, keys, snapshot, round_no, None, None, scan_mode, True)
        result = self._rows(inst, snapshot)
        result['diagnostics'] = 'Auto: 8, 16 and 32-bit'
        if not len(keys):
            result['hint'] = ('No raw match at 8, 16 or 32-bit. The game may store the value scaled or encoded; '
                              'try Unknown and Decreased/Increased while the value changes.')
        return result

    def _diagnostics(self, bridge, memory, native_check=True):
        inst = bridge.instance
        if len(memory) != inst.ram_size:
            raise MelonError('Incomplete guest RAM; no scan attempted')
        counts, at = [], 0
        for name, _off, size, _guest in inst.regions():
            counts.append(f'{name} {size - memory.count(0, at, at + size)}')
            at += size
        text = (f'{inst.console} RAM {inst.ram_size // 1024} KiB; nonzero {", ".join(counts)}; '
                f'header CRC16 verified')
        if native_check:
            probe = next((i for i in range(0, len(memory) - 3, 4) if any(memory[i:i + 4])), None)
            if probe is not None:
                value = int.from_bytes(memory[probe:probe + 4], 'little')
                hit = self._filter('exact', None, memory, 4, value, range(0, len(memory), 4))
                if probe not in hit:
                    raise MelonError('Native self-test failed: a known RAM value was not found')
                text += '; native self-test passed'
        return text

    def _perform(self, action, args):
        with self.lock:
            if action == 'reset':
                self._reset()
                return {'count': 0, 'rows': [], 'round': 0, 'page': 1, 'pages': 1}
            if action == 'processes':
                return {'processes': [{'pid': p['pid'], 'name': p['name'], 'game': self._peek_game(p['pid'])}
                                      for p in running_melonds_details(self.extra_names)],
                        'selected': self.selected[0] if self.selected else 0}
            if action == 'select-process':
                pid = int(args.get('pid', 0))
                if pid < 0:
                    raise ValueError('Invalid emulator PID')
                selected = None
                if pid:
                    matches = [e for e in running_melonds(self.extra_names) if e[0] == pid]
                    if not matches:
                        raise MelonError('Selected melonDS process is no longer running. Refresh.')
                    selected = matches[0]
                if selected != self.selected:
                    self.selected = selected
                    self._reset()
                return {'selected': pid, 'count': 0, 'rows': [], 'round': 0, 'page': 1, 'pages': 1}
            with MelonBridge(self.selected, self.extra_names, self.read_fn, self.write_fn) as bridge:
                inst = bridge.instance
                identity = bridge.identity()
                if action == 'poke':   # 0.9.4-alpha.73: the value keeper (Freeze / saved values), no scan needed
                    bridge.write(int(str(args['address']), 0), int(args['bits']), int(args['value']))
                    return {'written': True, 'game': identity[1], 'code': identity[0]}
                if self.session.identity and self.session.identity != identity:
                    self._reset()
                    if action not in ('status', 'first'):
                        raise MelonError('DS game changed. Start a new scan.')
                ses = self.session
                if action == 'status':
                    info = bridge.game_info()
                    return {'connected': True, 'game': identity[1], 'code': identity[0],
                            'transport': bridge.transport, 'console': inst.console,
                            'rom_title': info['name'], 'rom_code': info['product_code'],
                            'rom_version': info.get('version'),
                            'count': len(ses.candidates) if ses.candidates is not None else 0,
                            'round': ses.round, 'mode': ses.scan_mode, 'bits': ses.width * 8}
                if action == 'edit':
                    if ses.identity != identity:
                        raise MelonError('Start a scan before editing')
                    addr = parse_int(args['address'])
                    bits = int(args.get('bits', ses.width * 8))
                    if bits != ses.width * 8 and not (ses.auto and bits in (8, 16, 32)):
                        raise ValueError('Value type changed. Start a new scan.')
                    value = parse_int(args['value'])
                    if not 0 <= value < 1 << bits:
                        raise ValueError(f'Value outside unsigned {bits}-bit range')
                    if ses.xor_value is not None:
                        index = inst.address_to_index(addr, bits // 8)
                        if not ses.xor_keys or index not in ses.xor_keys:
                            raise ValueError('Select a verified XOR candidate first')
                        bridge.write(addr, bits, value ^ ses.xor_keys[index])
                        ses.previous = bridge.snapshot()
                        ses.xor_value = value
                    else:
                        bridge.write(addr, bits, value)
                    return {'address': f'0x{addr:08X}', 'value': value, 'verified': True}
                if action == 'diagnose':
                    return {'diagnostics': self._diagnostics(bridge, bridge.snapshot())}
                if action == 'page':
                    if ses.identity != identity or ses.candidates is None:
                        raise MelonError('Start a new scan first')
                    return self._preview_page(inst, bridge, args)
                if action == 'undo':
                    if ses.identity != identity:
                        raise MelonError('Start a new scan first')
                    self._undo_session()
                    return {**self._rows(inst, bridge.snapshot()), 'undo_depth': self.undo_depth()}
                if action not in ('first', 'next'):
                    raise ValueError('Unknown melonDS operation')
                bits = int(args.get('bits', 8))
                if bits == autoscan.AUTO_BITS:
                    return self._scan_auto(bridge, inst, identity, ses.identity == identity, action, args)
                if bits not in WIDTHS:
                    raise ValueError('Use 8, 16 or 32 bits')
                width = bits // 8
                mode = str(args.get('mode', 'exact'))
                if mode not in (_FIRST_MODES if action == 'first' else _NEXT_MODES):
                    raise ValueError('Unsupported scan mode')
                value = 0
                if mode in ('exact', 'xor', 'xor-money'):
                    value = parse_int(args.get('value', ''))
                    if not 0 <= value < 1 << bits:
                        raise ValueError(f'Value outside unsigned {bits}-bit range')
                if action == 'next' and (ses.candidates is None or ses.identity != identity):
                    raise ValueError('Run a first scan before refining')
                if action == 'next' and (width != ses.width or ses.auto):
                    raise ValueError('Value type changed. Reset first.')
                if mode in ('xor', 'xor-money'):
                    if mode == 'xor-money' and bits != 32:
                        raise ValueError('XOR money requires 32-bit unsigned')
                    if action == 'next':
                        if ses.xor_value is None or mode != ses.scan_mode:
                            raise ValueError('Start with a matching First: XOR scan')
                        if value == ses.xor_value:
                            raise ValueError('Change money in-game before Next scan' if mode == 'xor-money'
                                             else 'Change the in-game value before Next scan')
                elif action == 'next' and ses.xor_value is not None:
                    raise ValueError('XOR session: select the same XOR mode or Reset')
                snapshot = bridge.snapshot()
                every = range(0, len(snapshot), width)
                diagnostics = (self._diagnostics(bridge, snapshot) if action == 'first'
                               else f'RAM snapshot {len(snapshot) // 1024} KiB')
                if mode in ('xor', 'xor-money') and action == 'first':
                    self.session = Session(identity, width, every, snapshot, 1, value, {}, mode)
                    return {'count': 0, 'page': 1, 'pages': 1, 'rows': [], 'round': 1, 'bits': bits,
                            'game': identity[1], 'mode': mode, 'awaiting': True,
                            'hint': 'XOR snapshot saved. Change the in-game value, enter the new amount, '
                                    'then Next scan.',
                            'diagnostics': diagnostics}
                if mode in ('xor', 'xor-money'):
                    delta = ses.xor_value ^ value
                    possible = self._filter_xor(ses.previous, snapshot, width, delta, ses.candidates)
                    keys = {}
                    for pos in possible:
                        pos = int(pos)
                        key = int.from_bytes(ses.previous[pos:pos + width], 'little') ^ ses.xor_value
                        if ses.xor_keys and ses.xor_keys.get(pos) != key:
                            continue
                        keys[pos] = key
                    positions = array.array('I', keys.keys())
                    self.session = Session(identity, width, positions, snapshot, ses.round + 1, value, keys, mode)
                else:
                    if action == 'first':
                        positions = (self._filter('exact', None, snapshot, width, value, every)
                                     if mode == 'exact' else every)
                        round_no, scan_mode = 1, mode
                    else:
                        positions = self._filter(mode, ses.previous, snapshot, width, value, ses.candidates)
                        round_no, scan_mode = ses.round + 1, ses.scan_mode
                    self.session = Session(identity, width, positions, snapshot, round_no, None, None, scan_mode)
                result = self._rows(inst, snapshot)
                result['diagnostics'] = diagnostics
                if mode in ('xor', 'xor-money') and not len(self.session.candidates):
                    result['hint'] = ('No XOR candidates. Confirm the width and amounts, and avoid save-state '
                                      'loads or key changes between scans.')
                if mode == 'exact' and not len(self.session.candidates):
                    result['hint'] = ('No raw matches in DS RAM at aligned addresses. Try Unknown, another width '
                                      'or a value stored in encoded form.')
                return result

    def request(self, action, args=None):
        try:
            return {'ok': True, 'result': self._perform(action, args if isinstance(args, dict) else {})}
        except (MelonError, ValueError, KeyError, TypeError, OSError, socket.timeout, DirectUnavailable) as exc:
            return {'ok': False, 'error': str(exc)}
