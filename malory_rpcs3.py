"""Malory RPCS3 adapter (Sony PlayStation 3, Cell PPU). GPL-3.0-or-later.

Works with a stock RPCS3 (AppImage, Flatpak, EmuDeck or distro build). Nothing is injected:

  * RPCS3's IPC server speaks PINE (Configuration menu > IPC > "Enable IPC Server", default port 28012). It gives the
    title, serial, app version, the PPU executable hash and trusted reads of guest memory.
  * RPCS3 keeps the whole 32-bit PS3 address space in one 4 GiB host reservation (``vm::g_base_addr``): guest address
    A lives at host base + A. Malory finds the base by matching what PINE reads, then reads and writes guest memory
    directly with process_vm_readv / process_vm_writev (fast, no per-read IPC).
  * Values are big-endian. The shared scan engine (bin/azahar-scan.so) byte-swaps while it compares.

Scanned: every mapped part of the guest window except RSX video memory (0xC0000000-0xCFFFFFFF) and the SPU areas
(0xE0000000 and up), which hold graphics and SPU local stores rather than game state.

NOT verified on a real RPCS3: the PINE socket name, the IPC reply byte order (taken from RPCS3's IPC_socket.h, where
16/32/64-bit reads return be_t values) and the guest window layout. tests/test_rpcs3_v0106.py models them.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass

from malory_game_token import game_token, require
from malory_azahar import TYPES, AUTO_TYPE, WIDTH_TYPE, format_value  # noqa: F401
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_pc_scan import PcScan, PcScanError
from malory_pine import PineClient, PineError, PineUnavailable, UUID

GUEST_SPAN = 1 << 32
SKIP_GUEST = ((0xC0000000, 0xD0000000), (0xE0000000, GUEST_SPAN))     # RSX local memory, SPU / raw SPU
ANCHORS = (0x00010000, 0x00010200, 0x00011000, 0x00020000, 0x00040000, 0x00100000)
ANCHOR_LEN = 256
SEARCH_BUDGET = 1 << 31
READ_CHUNK = 1 << 20
UNKNOWN_LIMIT = 3 << 30
VIEW_BYTES = 128
EXE_NEEDLES = ('rpcs3',)
HASH_RE = re.compile(r'^(?:PPU-)?([0-9a-fA-F]{40})$')
LOG_HASH_RE = re.compile(r'PPU executable hash:\s*(PPU-[0-9a-f]{40})')


class Rpcs3Error(Exception):
    pass


class Rpcs3Pine(PineClient):
    label = 'RPCS3'
    pattern = re.compile(r'(?:^|/)rpcs3\.sock(?:\.(\d+))?$')
    off_hint = ('RPCS3 is running but its IPC server is off. In RPCS3 (desktop window) open the '
                'Configuration menu > IPC, tick "Enable IPC Server" (keep port 28012), then try again.')

    def executable_hash(self):
        """RPCS3 answers PINE's UUID request with the PPU executable hash (the key RPCS3 patches use)."""
        return self._string(UUID)


# ------------------------------------------------------------------ process discovery
def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def running_rpcs3(extra_names=()):
    """[(pid, start)] of RPCS3 emulator processes (AppImage wrappers and shells are skipped)."""
    needles = tuple(n.lower() for n in EXE_NEEDLES + tuple(extra_names))
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            exe = os.path.basename(_exe(pid)).lower()
            with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
                comm = stream.read().strip().lower()
        except OSError:
            continue
        if exe in ('bash', 'sh', 'apprun', 'python3', 'python'):
            continue
        if any(n in exe for n in needles) or comm.startswith('rpcs3'):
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


def _maps(pid):
    rows = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            rows.append((start, end, parts[1], parts[5].strip() if len(parts) > 5 else ''))
    return rows


def guest_regions(rows, base, skip=SKIP_GUEST):
    """[(guest start, guest end)] readable inside the guest window, merged, minus the skipped areas."""
    spans = []
    for start, end, perms, _name in rows:
        if not perms.startswith('r'):
            continue
        lo, hi = max(start, base), min(end, base + GUEST_SPAN)
        if lo < hi:
            spans.append((lo - base, hi - base))
    out = []
    for lo, hi in sorted(spans):
        for s_lo, s_hi in skip:
            if lo < s_hi and hi > s_lo:
                if lo < s_lo:
                    out.append((lo, s_lo))
                lo = max(lo, s_hi)
        if lo >= hi:
            continue
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def region_name(address):
    if address < 0x10000000:
        return 'main memory (ELF)'
    if address < 0x20000000:
        return 'main memory'
    if address < 0x30000000:
        return 'user memory'
    if address < 0x40000000:
        return 'user memory (64K pages)'
    if address < 0xC0000000:
        return 'mapped memory'
    if address < 0xD0000000:
        return 'RSX video memory'
    if address < 0xE0000000:
        return 'stack'
    return 'SPU'


# ------------------------------------------------------------------ guest window location
def _anchor(pine):
    for address in ANCHORS:
        try:
            block = pine.read_raw(address, ANCHOR_LEN)
        except PineError:
            continue
        if len(set(block)) >= 24:
            return address, block
    raise Rpcs3Error('The IPC server answered, but PS3 memory looks empty. Boot a game (past the loading screen) '
                     'and try again.')


def _verify(pid, base, pine, rows, read_fn, anchor):
    """Compare PINE with host memory at up to 24 spread guest addresses (mapped ones only)."""
    regions = guest_regions(rows, base)
    picks = [anchor]
    total_bytes = sum(hi - lo for lo, hi in regions)
    if total_bytes:
        step = max(4096, total_bytes // 24)
        at = 0
        for lo, hi in regions:
            while at < hi - lo:
                picks.append(lo + at)
                at += step
            at -= hi - lo
    good = total = 0
    for address in picks[:25]:
        address &= ~7
        try:
            expected = pine.read_raw(address, 8)
            actual = read_fn(pid, base + address, 8)
        except (PineError, OSError, DirectUnavailable):
            continue
        total += 1
        good += expected == actual
    return total >= 1 and good >= max(1, total - max(2, total // 6)), good, total


def locate_base(pid, pine, read_fn=read_process, maps_fn=_maps):
    """Host address of guest address 0 (vm::g_base_addr). Raises Rpcs3Error."""
    anchor, block = _anchor(pine)
    rows = maps_fn(pid)
    readable = [r for r in rows if r[2].startswith('r')]
    candidates = []
    for start, end, _perms, _name in readable:        # the row holding the ELF usually starts at base + anchor page
        for base in (start - (anchor & ~0xFFF), (start - anchor) & ~0xFFFFFFFF, start & ~0xFFFFFFFF):
            if base > 0:
                candidates.append(base)
    tried = set()
    hits = []
    for base in candidates:
        if base in tried:
            continue
        tried.add(base)
        try:
            if read_fn(pid, base + anchor, len(block)) == block:
                hits.append(base)
        except (OSError, DirectUnavailable):
            continue
    if not hits:                                       # fall back: search page starts of readable mappings
        budget = SEARCH_BUDGET
        page_off = anchor & 0xFFF
        for start, end, _perms, _name in readable:
            at = start
            while at < end and budget > 0:
                size = min(READ_CHUNK, end - at)
                try:
                    data = read_fn(pid, at, size)
                except (OSError, DirectUnavailable):
                    at += size
                    continue
                budget -= size
                for pos in range(page_off, len(data) - len(block) + 1, 4096):
                    if data[pos:pos + len(block)] == block:
                        hits.append(at + pos - anchor)
                at += size
            if budget <= 0:
                break
    verified = []
    for base in dict.fromkeys(hits):
        ok, _good, _total = _verify(pid, base, pine, rows, read_fn, anchor)
        if ok:
            verified.append(base)
    if not verified:
        raise Rpcs3Error('RPCS3 is running and its IPC server works, but its PS3 memory could not be found in the '
                         'process. Malory does not guess; please report your RPCS3 version.')
    return verified[0]


# ------------------------------------------------------------------ RPCS3 files (patches, log)
def _environ(pid):
    try:
        with open(f'/proc/{pid}/environ', 'rb') as stream:
            items = stream.read().split(b'\0')
    except OSError:
        return {}
    out = {}
    for item in items:
        key, _, value = item.partition(b'=')
        out[key.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')
    return out


def config_dirs(pid):
    """RPCS3 settings folders to try (as reachable from here: through /proc/<pid>/root for a Flatpak)."""
    env = _environ(pid)
    root = f'/proc/{pid}/root'
    home = env.get('HOME') or ''
    out = []
    for base in (env.get('XDG_CONFIG_HOME'), home and home + '/.config',
                 home and home + '/.var/app/net.rpcs3.RPCS3/config'):
        if base:
            out.append(root + base + '/rpcs3')
    exe = _exe(pid)
    if exe and not exe.startswith('/app/'):
        out.append(root + os.path.dirname(exe) + '/config')           # portable build next to its binary
    return list(dict.fromkeys(out))


def find_config_dir(pid):
    for path in config_dirs(pid):
        if os.path.isdir(path) and (os.path.isdir(path + '/patches') or os.path.isfile(path + '/config.yml')
                                    or os.path.isdir(path + '/config') or os.path.isdir(path + '/dev_hdd0')):
            return path
    return None


def log_path(pid):
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if target.endswith('/RPCS3.log'):
                return f'/proc/{pid}/root' + target
    except OSError:
        pass
    env = _environ(pid)
    home = env.get('HOME') or ''
    for base in (env.get('XDG_CACHE_HOME'), home and home + '/.cache'):
        if base and os.path.isfile(f'/proc/{pid}/root{base}/rpcs3/RPCS3.log'):
            return f'/proc/{pid}/root{base}/rpcs3/RPCS3.log'
    return None


def hash_from_log(path, tail=8 << 20):
    try:
        with open(path, 'rb') as stream:
            size = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, size - tail))
            text = stream.read().decode('utf-8', 'replace')
    except OSError:
        return ''
    found = LOG_HASH_RE.findall(text)
    return found[-1] if found else ''


def normal_hash(value):
    match = HASH_RE.match(str(value or '').strip())
    return 'PPU-' + match.group(1).lower() if match else ''


# ------------------------------------------------------------------ instance
@dataclass(frozen=True)
class Instance:
    pid: int
    started: int
    base: int
    serial: str
    title: str
    version: str
    exe_hash: str
    socket_path: str
    console: str = 'PS3'

    @property
    def code(self):
        return self.serial or self.title or 'PS3'


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def _identity(pine):
    def safe(fn):
        try:
            return fn()
        except PineError:
            return ''
    return (safe(pine.game_id), safe(pine.title), safe(pine.game_version), normal_hash(safe(pine.executable_hash)))


def locate_instance(pid, read_fn=read_process, pine=None, maps_fn=_maps):
    own = pine is None
    if own:
        pine = Rpcs3Pine.for_pid(pid)
    try:
        started = start_time(pid)
        serial, title, version, exe_hash = _identity(pine)
        with _CACHE_LOCK:
            cached = _CACHE.get(pid)
        if cached and cached.started == started and cached.serial == serial and cached.exe_hash == exe_hash:
            try:
                if read_fn(pid, cached.base + ANCHORS[0], 64) == pine.read_raw(ANCHORS[0], 64):
                    return cached
            except (PineError, OSError, DirectUnavailable):
                pass
        base = locate_base(pid, pine, read_fn, maps_fn)
        if not exe_hash:
            path = log_path(pid)
            exe_hash = hash_from_log(path) if path else ''
        inst = Instance(pid, started, base, serial, title, version, exe_hash, pine.path)
        with _CACHE_LOCK:
            _CACHE[pid] = inst
        return inst
    finally:
        if own:
            pine.close()


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)


# ------------------------------------------------------------------ values
def encode_be(value, type_id):
    from malory_azahar import encode_value
    return encode_value(value, type_id)[::-1]


def decode_be(data, type_id):
    return format_value(int.from_bytes(data, 'big'), type_id)


def _parse_guest(raw, what='a PS3 address such as 0x10000000'):
    if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw.strip()):
        raise ValueError('Enter ' + what)
    return int(raw.strip(), 16)


# ------------------------------------------------------------------ service
class Rpcs3Service:
    """Find / Memory / Library values for RPCS3. Request contract matches Azahar's (type ids 1-7, ops by name).

    Also the base of other emulators that keep a 32-bit big-endian guest in one host window (Cemu, alpha.58):
    the class attributes below name the emulator and console in messages, and the _regions / _region_name /
    _probe / _exe_name hooks describe the guest layout."""
    LABEL, CONSOLE, CHEAT_SUBDIR = 'RPCS3', 'PS3', 'rpcs3-cheats'
    SERIAL_RE = r'[A-Z0-9_-]{4,16}'
    SERIAL_WORD = 'PS3 serial'

    def __init__(self, library_path=None, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 running_fn=running_rpcs3, locate_fn=None, maps_fn=_maps):
        root = os.path.dirname(os.path.abspath(__file__))
        self.library_path = library_path or os.path.join(root, 'bin', 'azahar-scan.so')
        self.cheat_dir = os.path.join(settings_dir, self.CHEAT_SUBDIR) if settings_dir else None
        self.read_fn, self.write_fn = read_fn, write_fn
        self.running_fn, self.maps_fn = running_fn, maps_fn
        self.locate_fn = locate_fn or (lambda pid: locate_instance(pid, read_fn, maps_fn=maps_fn))
        self.selected = None
        self._lock = threading.RLock()
        self._scan = None
        self._scan_pid = None
        self._freezes = {}              # guest address -> {'data', 'type'}
        self._thread = None
        self._stop = threading.Event()
        self._cheat_cache = (0.0, {})

    # -------------------------------------------------------------- plumbing
    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': f'Unsupported {self.LABEL} request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (Rpcs3Error, PcScanError, PineError, DirectUnavailable, ValueError, KeyError, TypeError,
                    OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)              # never leave a writer running after the panel is closed
        with self._lock:
            self._close_scan()
            self._freezes.clear()

    def instance(self):
        games = self.running_fn()
        if not games:
            raise Rpcs3Error(f'No {self.LABEL} process detected')
        if self.selected is not None:
            if self.selected not in [pid for pid, _s in games]:
                raise Rpcs3Error(f'The selected {self.LABEL} process exited. Choose it again in Find.')
            pid = self.selected
        elif len(games) == 1:
            pid = games[0][0]
        else:
            raise Rpcs3Error(f'Several {self.LABEL} processes are running; choose one in Find.')
        return self.locate_fn(pid)

    def _close_scan(self):
        if self._scan:
            self._scan.close()
        self._scan, self._scan_pid = None, None

    def _require_scan(self, inst):
        if not self._scan:
            raise Rpcs3Error('Start a first scan')
        if self._scan_pid != (inst.pid, inst.started, inst.exe_hash):
            self._close_scan()
            raise Rpcs3Error(f'{self.LABEL} restarted or changed game; start a new scan')

    def _host(self, inst, address, length):
        if address < 0 or address + length > GUEST_SPAN:
            raise ValueError(f'Address outside the {self.CONSOLE} address space')
        return inst.base + address

    def _read(self, inst, address, length):
        try:
            return self.read_fn(inst.pid, self._host(inst, address, length), length)
        except (OSError, DirectUnavailable) as exc:
            raise Rpcs3Error(f'0x{address:08X} is not mapped in this game right now') from exc

    def _write(self, inst, address, data):
        self.write_fn(inst.pid, self._host(inst, address, len(data)), data)

    # -------------------------------------------------------------- processes
    def _game_of(self, pid):
        try:
            inst = self.locate_fn(pid)
        except (Rpcs3Error, PineError, DirectUnavailable, OSError):
            return None
        return {'name': inst.title or inst.serial, 'product_code': inst.serial, 'title_id': inst.serial,
                'version': inst.version, 'source': 'rpcs3', 'console': 'PS3'}

    def _do_processes(self, _args):
        rows = []
        for pid, started in self.running_fn():
            rows.append({'pid': pid, 'start': started, 'name': os.path.basename(_exe(pid)) or self.LABEL,
                         'game': self._game_of(pid)})
        return {'processes': rows, 'selected': self.selected}

    def _do_select_process(self, args):
        pid = args.get('pid', 0)
        if not isinstance(pid, int) or pid <= 0:
            raise ValueError(f'Choose a {self.LABEL} process')
        if pid not in [p for p, _s in self.running_fn()]:
            raise Rpcs3Error(f'That process is not a running {self.LABEL} emulator')
        self.selected = pid
        self._close_scan()
        self._freezes.clear()
        return {'selected': pid}

    def _do_status(self, _args):
        inst = self.instance()
        return {'pid': inst.pid, 'starttime': str(inst.started), 'game': self._game_of(inst.pid),
                'rom_title': inst.title, 'rom_code': inst.serial, 'version': inst.version,
                'exe_hash': inst.exe_hash, 'base': f'0x{inst.base:X}', 'freezes': len(self._freezes),
                'scan': bool(self._scan)}

    def _do_probe(self, _args):
        pid = self.selected or next((p for p, _s in self.running_fn()), None)
        if not pid:
            raise Rpcs3Error(f'No {self.LABEL} process detected')
        return {'steps': self._probe(pid)}

    # -------------------------------------------------------------- layout hooks (overridden for other emulators)
    def _probe(self, pid):
        return probe(pid, self.read_fn, self.maps_fn)

    def _regions(self, inst):
        return guest_regions(self.maps_fn(inst.pid), inst.base)

    @staticmethod
    def _region_name(address):
        return region_name(address)

    def _guest(self, raw):
        return _parse_guest(raw, f'a {self.CONSOLE} address such as 0x10000000')

    # -------------------------------------------------------------- scans
    def _do_reset(self, _args):
        self._close_scan()
        return {'round': 0, 'count': 0}

    def _payload(self, page, timing_ms=None):
        result = self._scan.page(page)
        result.pop('pc_engine', None)
        result['type'] = self._scan.type
        for row in result['rows']:
            addr = int(row['address'], 16)
            row['frozen'] = addr in self._freezes
            row['region'] = self._region_name(addr)
        if timing_ms is not None:
            result['ms'] = round(timing_ms, 1)
        return result

    def _do_first(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES and type_id != AUTO_TYPE:
            raise ValueError('Choose a value type')
        mode = args.get('mode', 'exact')
        regions = [(inst.base + lo, inst.base + hi) for lo, hi in self._regions(inst)]
        if not regions:
            raise Rpcs3Error(f'No {self.CONSOLE} memory is mapped yet; boot a game first')
        self._close_scan()
        scan = PcScan(self.library_path, inst.pid, regions=regions, big_endian=True, address_base=inst.base,
                      modes=('exact', 'unknown', 'xor'), snapshot_limit=UNKNOWN_LIMIT)
        started = time.monotonic()
        try:
            scan.first(type_id, mode, args.get('value'))
        except Exception:
            scan.close()
            raise
        self._scan, self._scan_pid = scan, (inst.pid, inst.started, inst.exe_hash)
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
        type_id = args.get('type', self._scan.type if self._scan and self._scan.type in TYPES else 3)
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        address = self._guest(args.get('address'))
        width = TYPES[type_id][1]
        if self._scan and self._scan.mode == 'xor' and self._scan_pid == (inst.pid, inst.started, inst.exe_hash):
            self._scan.edit(f'0x{address:08X}', args.get('value'), type_id)
            data = self._read(inst, address, width)
        else:
            data = encode_be(args.get('value'), type_id)
            self._write(inst, address, data)
            if self._read(inst, address, width) != data:
                raise Rpcs3Error('Write was attempted but the game changed it straight back (freeze it instead)')
        if address in self._freezes:
            self._freezes[address]['data'] = data
        return {'address': f'0x{address:08X}', 'value': decode_be(data, type_id), 'verified': True,
                **(self._payload(1) if self._scan else {})}

    # -------------------------------------------------------------- freezes (quick, this session)
    def _do_freeze(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        address = self._guest(args.get('address'))
        data = (encode_be(args['value'], type_id) if args.get('value') not in (None, '')
                else self._read(inst, address, TYPES[type_id][1]))
        self._freezes[address] = {'data': data, 'type': type_id}
        self._start_freezer()
        return self._do_freezes({})

    def _do_unfreeze(self, args):
        self._freezes.pop(self._guest(args.get('address')), None)
        return self._do_freezes({})

    def _do_unfreeze_all(self, _args):
        self._freezes.clear()
        return {'freezes': []}

    def _do_freezes(self, _args):
        return {'freezes': [{'address': f'0x{a:08X}', 'type': f['type'], 'value': decode_be(f['data'], f['type'])}
                            for a, f in sorted(self._freezes.items())]}

    # -------------------------------------------------------------- saved values (Library)
    def _cheat_file(self, serial):
        if not self.cheat_dir:
            raise Rpcs3Error(f'No settings folder for saved {self.CONSOLE} values')
        if not re.fullmatch(self.SERIAL_RE, serial or ''):
            raise Rpcs3Error(f'This game has no {self.SERIAL_WORD} to save values under')
        return os.path.join(self.cheat_dir, serial + '.json')

    def _load_cheats(self, serial):
        try:
            with open(self._cheat_file(serial)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise Rpcs3Error(f'Saved {self.CONSOLE} values could not be read: ' + str(exc)) from exc

    def _store_cheats(self, serial, entries):
        path = self._cheat_file(serial)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.cheats-')
        with os.fdopen(fd, 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, path)
        self._cheat_cache = (0.0, {})

    def _do_cheats(self, args):
        serial = args.get('serial') or self.instance().serial
        return {'serial': serial, 'cheats': self._load_cheats(serial)}

    def _do_cheat_save(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        address = self._guest(args.get('address'))
        value = args.get('value')
        if value in (None, ''):
            value = decode_be(self._read(inst, address, TYPES[type_id][1]), type_id)
        encode_be(value, type_id)                          # validate now, not in the background writer
        entries = self._load_cheats(inst.serial)
        entry = {'id': uuid.uuid4().hex, 'name': str(args.get('name') or '').strip()[:60] or f'Value 0x{address:08X}',
                 'address': f'0x{address:08X}', 'type': type_id, 'value': str(value),
                 'enabled': bool(args.get('enabled', True)), 'saved': int(time.time())}
        entries.append(entry)
        self._store_cheats(inst.serial, entries)
        self._start_freezer()
        return {'serial': inst.serial, 'cheats': entries, 'cheat': entry}

    def _update_cheat(self, args, change):
        serial = args.get('serial') or self.instance().serial
        entries = self._load_cheats(serial)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise Rpcs3Error('Saved value not found')
        change(entries, entry)
        self._store_cheats(serial, entries)
        return {'serial': serial, 'cheats': [e for e in entries if not e.get('_gone')]}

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
            encode_be(args.get('value'), entry['type'])
            entry['value'] = str(args.get('value'))
        return self._update_cheat(args, change)

    def _do_cheat_delete(self, args):
        serial = args.get('serial') or self.instance().serial
        entries = [e for e in self._load_cheats(serial) if e.get('id') != args.get('id')]
        self._store_cheats(serial, entries)
        return {'serial': serial, 'cheats': entries}

    # -------------------------------------------------------------- background writer
    def _start_freezer(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._freezer, name=self.CHEAT_SUBDIR + '-freeze', daemon=True)
        self._thread.start()

    def start_background(self):
        """Saved values apply whenever their game runs in RPCS3, with the panel closed too."""
        if self.cheat_dir and os.path.isdir(self.cheat_dir):
            self._start_freezer()

    def _enabled_cheats(self, serial):
        stamp, cache = self._cheat_cache
        if time.monotonic() - stamp > 3 or serial not in cache:
            try:
                rows = [e for e in self._load_cheats(serial) if e.get('enabled')]
            except Rpcs3Error:
                rows = []
            items = []
            for e in rows:
                try:
                    items.append((int(e['address'], 16), encode_be(e['value'], int(e['type']))))
                except (ValueError, KeyError, TypeError):
                    continue
            cache = {**cache, serial: items}
            self._cheat_cache = (time.monotonic(), cache)
        return self._cheat_cache[1].get(serial, [])

    def _has_any_enabled(self):
        if not self.cheat_dir or not os.path.isdir(self.cheat_dir):
            return False
        for name in os.listdir(self.cheat_dir):
            if name.endswith('.json') and self._enabled_cheats(name[:-5]):
                return True
        return False

    def _freezer(self):
        inst, next_look = None, 0.0
        while not self._stop.wait(0.1):
            with self._lock:
                freezes = list(self._freezes.items())
            if not freezes and not self._has_any_enabled():
                inst = None
                if self._stop.wait(2.0):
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
            writes = [(a, f['data']) for a, f in freezes] + self._enabled_cheats(inst.serial)
            for address, data in writes:
                try:
                    host = inst.base + address
                    if self.read_fn(inst.pid, host, len(data)) != data:
                        self.write_fn(inst.pid, host, data)
                except (OSError, DirectUnavailable):
                    continue

    # -------------------------------------------------------------- memory browser
    def _do_browser_read(self, args):
        inst = self.instance()
        address = self._guest(args.get('address'))
        length = args.get('length', VIEW_BYTES)
        if not isinstance(length, int) or not 1 <= length <= VIEW_BYTES:
            raise ValueError('Memory browser pages are limited to 128 bytes')
        token = args.get('starttime')
        if token and str(token) != str(inst.started):
            raise Rpcs3Error(f'{self.LABEL} restarted; refresh before editing')
        data = self._read(inst, address, length)
        return {'pid': inst.pid, 'starttime': str(inst.started), 'address': f'0x{address:08X}', 'length': length,
                'bytes': list(data), 'region': f'{self.CONSOLE} ' + self._region_name(address), 'permissions': 'rw-',
                'big_endian': True, 'game': self._game_token(inst)}

    @staticmethod
    def _game_token(inst):
        return game_token(inst.pid, inst.started, inst.base, inst.serial, inst.title, inst.version, inst.exe_hash)

    def _do_browser_write(self, args):
        inst = self.instance()
        token = args.get('starttime')
        if not token:
            raise Rpcs3Error('Read this address before editing')
        if str(token) != str(inst.started):
            raise Rpcs3Error(f'{self.LABEL} restarted; refresh before editing')
        require(args, self._game_token(inst), Rpcs3Error)
        address = self._guest(args.get('address'))
        try:
            expected = bytes.fromhex(args.get('expected_hex', ''))
            replacement = bytes.fromhex(args.get('new_hex', ''))
        except (TypeError, ValueError) as exc:
            raise ValueError('Bytes must be hexadecimal') from exc
        if not expected or len(expected) != len(replacement) or len(replacement) > 8:
            raise ValueError('Original and replacement must contain the same 1–8 bytes')
        if self._read(inst, address, len(expected)) != expected:
            raise Rpcs3Error('Original bytes changed; edit refused. Refresh before trying again')
        self._write(inst, address, replacement)
        checked = self._read(inst, address, len(replacement))
        if checked != replacement:
            raise Rpcs3Error('Write verification failed; refresh to inspect the actual memory')
        return {'pid': inst.pid, 'starttime': str(inst.started), 'address': f'0x{address:08X}',
                'before': expected.hex().upper(), 'after': checked.hex().upper(), 'length': len(replacement),
                'verified': True}

    def _do_resolve(self, args):
        inst = self.instance()
        address = self._guest(args.get('address'))
        return {'address': f'0x{address:08X}', 'host': f'0x{inst.base + address:X}', 'pid': inst.pid,
                'region': self._region_name(address)}


# ------------------------------------------------------------------ probe
def probe(pid, read_fn=read_process, maps_fn=_maps):
    """Plain-language checks: what works with this RPCS3, step by step."""
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
        return ok

    add('RPCS3 process', True, f'PID {pid}, {packaging(pid)} build ({_exe(pid) or "path hidden"})')
    try:
        pine = Rpcs3Pine.for_pid(pid)
    except PineUnavailable as exc:
        add('IPC server', False, str(exc))
        return steps
    try:
        serial, title, version, exe_hash = _identity(pine)
        try:
            status = pine.status()
        except PineError:
            status = 'unknown'
        add('IPC server', True, f'{os.path.basename(pine.path)}; game {serial or "?"} {title or ""} '
                                f'v{version or "?"}; {status}')
        try:
            base = locate_base(pid, pine, read_fn, maps_fn)
            regions = guest_regions(maps_fn(pid), base)
            mib = sum(hi - lo for lo, hi in regions) >> 20
            add('PS3 memory', True, f'guest 0x00000000 at host 0x{base:X}; {mib} MiB mapped and scanned '
                                    f'in {len(regions)} range(s)')
        except (Rpcs3Error, OSError) as exc:
            add('PS3 memory', False, str(exc))
    finally:
        pine.close()
    path = log_path(pid)
    exe_hash = exe_hash or (hash_from_log(path) if path else '')
    add('PPU hash', bool(exe_hash), exe_hash or 'Not reported yet. RPCS3 writes it to RPCS3.log when a game boots.')
    conf = find_config_dir(pid)
    add('Patch folder', bool(conf), (conf.split('/root', 1)[-1] + '/patches') if conf else
        'RPCS3 settings folder not found; code patches cannot be saved for RPCS3 to load.')
    return steps
