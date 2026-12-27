"""Malory PPSSPP adapter (Sony PSP, Allegrex MIPS, little-endian). GPL-3.0-or-later.

Works with a stock PPSSPP (Flatpak / EmuDeck, AppImage or distro build). Nothing is injected:

  * PPSSPP's built-in remote debugger (Settings > Tools > Developer tools > "Allow remote debugger") gives the game
    ID, title and version, the host address of PSP memory (``memory.base``), memory breakpoints, disassembly and
    writes that PPSSPP itself applies (it recompiles code it changed).
  * PSP RAM lives at host base + PSP address. Malory reads and writes it directly with process_vm_readv /
    process_vm_writev for scans, Memory and frozen values (fast, no per-read debugger traffic), after checking the
    base against values the debugger reads.

Scanned: PSP RAM, 0x08000000 up to the end of what PPSSPP mapped (32 MiB; 64 MiB for games that ask for more).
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
from dataclasses import dataclass

from malory_game_token import game_token, require
from malory_azahar import TYPES, AUTO_TYPE, WIDTH_TYPE, encode_value, format_value  # noqa: F401
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_pc_scan import PcScan, PcScanError
from malory_ppsspp_ws import OFF_HINT, PpssppDebugError, PpssppUnavailable, Session

RAM_START = 0x08000000
USER_START = 0x08800000
RAM_LIMIT = 0x0C000000                 # 64 MiB at most
SPACE = 1 << 32
SAMPLES = tuple(USER_START + i * 0x40000 for i in range(24))
UNKNOWN_LIMIT = 1 << 30
VIEW_BYTES = 128
GAME_ID_RE = re.compile(r'^[A-Z]{4}\d{5}$')


class PpssppError(Exception):
    pass


# ------------------------------------------------------------------ process discovery
def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def running_ppsspp():
    """[(pid, start)] of PPSSPP emulator processes (shells and AppImage wrappers skipped)."""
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
        if exe in ('bash', 'sh', 'apprun', 'python3', 'python', 'bwrap', 'flatpak-spawn'):
            continue
        if 'ppsspp' in exe or comm.startswith('ppsspp'):
            try:
                found.append((pid, start_time(pid)))
            except (OSError, DirectUnavailable):
                continue
    return found


def _environ_of(pid):
    try:
        with open(f'/proc/{pid}/environ', 'rb') as stream:
            raw = stream.read()
    except OSError:
        return {}
    out = {}
    for item in raw.split(b'\0'):
        if b'=' in item:
            key, _, value = item.partition(b'=')
            out[key.decode('utf-8', 'replace')] = value.decode('utf-8', 'replace')
    return out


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


def maps_full(pid):
    """[(start, end, perms, offset, inode, name)] of /proc/<pid>/maps."""
    rows = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            rows.append((start, end, parts[1], int(parts[2], 16), parts[4], parts[5].strip() if len(parts) > 5 else ''))
    return rows


def fingerprint_base(rows):
    """PSP memory without the debugger: PPSSPP maps PSP RAM from one shared file ("ppsspp_N.ram") several times,
    0x40000000 apart (0x08000000 and its mirrors). Returns base (host address of PSP address 0), or None."""
    groups = {}
    for start, end, perms, offset, inode, name in rows:
        if not perms.startswith('rw') or end - start < 16 << 20 or (inode == '0' and 'ppsspp' not in name.lower()):
            continue
        groups.setdefault((inode, name, offset, end - start), []).append(start)
    best = None
    for (_inode, name, _offset, size), starts in groups.items():
        starts = sorted(starts)
        if len(starts) < 2 or any((b - a) % 0x40000000 for a, b in zip(starts, starts[1:])):
            continue
        if size not in (32 << 20, 64 << 20) or starts[0] < RAM_START:
            continue
        score = (('ppsspp' in name.lower()) + ('.ram' in name.lower()), len(starts))
        if best is None or score > best[0]:
            best = (score, starts[0] - RAM_START)
    return best[1] if best else None


def ram_regions(rows, base):
    """[(guest start, guest end)] of PSP RAM mapped readable at base (0x08000000 up to 64 MiB), merged."""
    spans = []
    for start, end, perms, _name in rows:
        if not perms.startswith('r'):
            continue
        lo, hi = max(start, base + RAM_START), min(end, base + RAM_LIMIT)
        if lo < hi:
            spans.append((lo - base, hi - base))
    out = []
    for lo, hi in sorted(spans):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def region_name(address):
    if 0x00010000 <= address < 0x00014000:
        return 'scratchpad'
    if 0x04000000 <= address < 0x04800000:
        return 'video RAM'
    if RAM_START <= address < USER_START:
        return 'kernel RAM'
    if USER_START <= address < RAM_LIMIT:
        return 'user RAM'
    return 'PSP memory'


# ------------------------------------------------------------------ debugger helpers
def parse_base(reply):
    for key in ('addressHex', 'address', 'base', 'value'):
        raw = reply.get(key)
        if isinstance(raw, int) and raw > 0:
            return raw
        if isinstance(raw, str) and raw.strip():
            try:
                return int(raw.strip(), 16)
            except ValueError:
                continue
    return None


def game_of(status):
    game = status.get('game') if isinstance(status, dict) else None
    if not isinstance(game, dict):
        return None
    gid = str(game.get('id') or '').replace('-', '').strip().upper()
    return {'id': gid, 'title': str(game.get('title') or '').strip(), 'version': str(game.get('version') or '').strip()}


# ------------------------------------------------------------------ game identity without the debugger
GAME_EXTS = ('.iso', '.cso', '.chd', '.pbp', '.zso', '.elf', '.prx')


def _cmdline(pid):
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as stream:
            return [a.decode('utf-8', 'replace') for a in stream.read().split(b'\0') if a]
    except OSError:
        return []


def _open_files(pid):
    try:
        names = os.listdir(f'/proc/{pid}/fd')
    except OSError:
        return []
    out = []
    for name in names:
        try:
            out.append(os.readlink(f'/proc/{pid}/fd/{name}'))
        except OSError:
            continue
    return out


def game_file(pid):
    """The game file PPSSPP is playing: from its command line (Steam / EmuDeck pass it there), else the game file it
    holds open (a game started from PPSSPP's own menu), or ''."""
    for arg in _cmdline(pid)[1:][::-1] + [p for p in _open_files(pid) if not p.startswith(('socket:', 'pipe:'))]:
        if arg.lower().endswith(GAME_EXTS):
            for path in (arg, f'/proc/{pid}/root' + arg if arg.startswith('/') else ''):
                if path and os.path.isfile(path):
                    return path
            return arg
    return ''


def parse_sfo(data):
    """PARAM.SFO -> {key: value} (strings and integers)."""
    if len(data) < 20 or data[:4] != b'\0PSF':
        return {}
    key_table, data_table, count = struct.unpack_from('<III', data, 8)
    out = {}
    for i in range(min(count, 64)):
        key_off, fmt, length, _max_len, data_off = struct.unpack_from('<HHIII', data, 20 + i * 16)
        end = data.find(b'\0', key_table + key_off)
        key = data[key_table + key_off:end].decode('ascii', 'replace')
        raw = data[data_table + data_off:data_table + data_off + length]
        out[key] = (int.from_bytes(raw[:4], 'little') if fmt == 0x0404
                    else raw.split(b'\0', 1)[0].decode('utf-8', 'replace'))
    return out


def _iso_find(stream, extent, size, name):
    stream.seek(extent * 2048)
    data = stream.read(min(size, 1 << 20))
    at = 0
    while at < len(data):
        length = data[at]
        if length == 0:
            at = (at // 2048 + 1) * 2048            # records never cross a sector; skip the padding
            continue
        rec = data[at:at + length]
        if len(rec) >= 34:
            n = rec[32]
            ident = rec[33:33 + n].decode('ascii', 'replace').split(';')[0].upper()
            if ident == name:
                return struct.unpack_from('<I', rec, 2)[0], struct.unpack_from('<I', rec, 10)[0]
        at += length
    return None


def iso_sfo(path):
    """PARAM.SFO of a plain PSP ISO (PSP_GAME/PARAM.SFO), {} when unreadable or compressed."""
    try:
        with open(path, 'rb') as stream:
            stream.seek(16 * 2048)
            pvd = stream.read(2048)
            if pvd[1:6] != b'CD001':
                return {}
            root = pvd[156:190]
            folder = _iso_find(stream, struct.unpack_from('<I', root, 2)[0], struct.unpack_from('<I', root, 10)[0],
                               'PSP_GAME')
            sfo = folder and _iso_find(stream, folder[0], folder[1], 'PARAM.SFO')
            if not sfo:
                return {}
            stream.seek(sfo[0] * 2048)
            return parse_sfo(stream.read(min(sfo[1], 64 << 10)))
    except (OSError, struct.error, ValueError):
        return {}


_FILE_GAMES = {}


def game_from_file(pid):
    """{'id', 'title', 'version'} from the game file on PPSSPP's command line (title from the ISO, else the file
    name), or None."""
    path = game_file(pid)
    if not path:
        return None
    cached = _FILE_GAMES.get(path)
    if cached is None:
        sfo = iso_sfo(path) if path.lower().endswith('.iso') else {}
        title = str(sfo.get('TITLE') or '').strip()
        gid = str(sfo.get('DISC_ID') or '').replace('-', '').strip().upper()
        if not title:
            title = re.sub(r'\s+', ' ', os.path.splitext(os.path.basename(path))[0]).strip()
        cached = _FILE_GAMES[path] = {'id': gid if GAME_ID_RE.match(gid) else '', 'title': title,
                                      'version': str(sfo.get('DISC_VERSION') or '').strip()}
    return dict(cached)


def _verify_base(pid, base, debugger, read_fn):
    """Fraction of sampled PSP words where process memory at base agrees with the debugger (non-zero samples)."""
    agree = seen = 0
    for address in SAMPLES:
        try:
            want = debugger(address)
        except PpssppDebugError:
            continue
        if not want:
            continue
        seen += 1
        try:
            got = int.from_bytes(read_fn(pid, base + address, 4), 'little')
        except (OSError, DirectUnavailable):
            continue
        agree += got == want
    return agree, seen


def locate_base(pid, session, read_fn=read_process, maps_fn=_maps):
    def u32(address):
        reply = session.request(pid, 'memory.read_u32', address=address)
        value = reply.get('value')
        return int(value) & 0xFFFFFFFF if isinstance(value, (int, float)) else 0

    why = []
    try:
        reply = session.request(pid, 'memory.base')
        reported = parse_base(reply)
        if reported is None:
            why.append(f'memory.base answered {sorted(reply)}')
    except PpssppDebugError as exc:
        reported = None
        why.append(f'memory.base: {exc}')
    candidates = [reported] if reported else []
    try:
        mark = fingerprint_base(maps_full(pid))
        if mark is not None:
            candidates.append(mark)
    except OSError:
        pass
    for start, end, perms, _name in maps_fn(pid):
        if perms.startswith('r') and end - start >= 16 << 20 and start >= RAM_START:
            candidates.append(start - RAM_START)
    tried = set()
    for base in candidates:
        if base in tried or base < 0:
            continue
        tried.add(base)
        agree, seen = _verify_base(pid, base, u32, read_fn)
        if base == reported or len(why) < 4:
            why.append(f'0x{base:X}: {agree}/{seen} samples agree')
        if base == reported and agree == seen:
            return base                      # PPSSPP's own answer, and no sample disagrees (RAM may be mostly empty)
        if seen >= 2 and agree * 4 >= seen * 3:
            return base
    raise PpssppError('PSP memory was not found in the PPSSPP process (the debugger answered, but no mapping '
                      'matched what it reads): ' + '; '.join(why or ['no candidate mapping']))


# ------------------------------------------------------------------ instance
@dataclass(frozen=True)
class Instance:
    pid: int
    started: int
    base: int
    game_id: str
    title: str
    version: str
    ram_end: int
    console: str = 'PSP'
    generation: int = 0          # game loads seen by the debugger (game.start / game.quit / game.reset)
    game_file: str = ''          # the game file, when known (identity with the debugger off)

    @property
    def session(self):
        """One loaded game: transient freezes, scans and live edits belong to exactly one session."""
        return (self.pid, self.started, self.game_id, self.title, self.generation, self.game_file)

    @property
    def serial(self):
        return self.game_id

    @property
    def code(self):
        return self.game_id or self.title or 'PSP'


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def locate_instance(pid, session, read_fn=read_process, maps_fn=_maps, full_maps_fn=maps_full):
    started = start_time(pid)
    debugger = True
    try:
        game = game_of(session.request(pid, 'game.status'))
    except PpssppUnavailable as exc:
        # No debugger: identify the game from its file and find PSP memory by PPSSPP's mapping fingerprint.
        debugger, game = False, game_from_file(pid)
        if not game or not (game['id'] or game['title']):
            raise PpssppError(f'{exc} (Without it Malory could not tell which game is running.)') from exc
    if not game or not (game['id'] or game['title']):
        raise PpssppError('PPSSPP is running but no game is loaded yet. Start a game, then try again.')
    with _CACHE_LOCK:
        cached = _CACHE.get(pid)
    generation = session.generation(pid) if debugger else 0
    path = game_file(pid)
    if (cached and cached.started == started and cached.game_id == game['id'] and cached.title == game['title']
            and cached.generation == generation and cached.game_file == path):
        return cached
    if debugger:
        base = locate_base(pid, session, read_fn, maps_fn)
    else:
        base = fingerprint_base(full_maps_fn(pid))
        if base is None:
            raise PpssppError('PSP memory was not found without PPSSPP\'s debugger. ' + OFF_HINT)
    regions = ram_regions(maps_fn(pid), base)
    ram_end = max((hi for _lo, hi in regions), default=RAM_START + (32 << 20))
    inst = Instance(pid, started, base, game['id'], game['title'], game['version'], ram_end, 'PSP', generation, path)
    with _CACHE_LOCK:
        _CACHE[pid] = inst
    return inst


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)


def decode_le(data, type_id):
    return format_value(int.from_bytes(data, 'little'), type_id)


def _parse_guest(raw, what='a PSP address such as 0x08800000'):
    if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw.strip()):
        raise ValueError('Enter ' + what)
    return int(raw.strip(), 16)


# ------------------------------------------------------------------ service
class PpssppService:
    """Find / Memory / Library values for PPSSPP. Request contract matches RPCS3's (type ids 1-7, ops by name)."""

    def __init__(self, library_path=None, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 running_fn=running_ppsspp, locate_fn=None, maps_fn=_maps, session=None, full_maps_fn=maps_full):
        root = os.path.dirname(os.path.abspath(__file__))
        self.library_path = library_path or os.path.join(root, 'bin', 'azahar-scan.so')
        self.cheat_dir = os.path.join(settings_dir, 'ppsspp-cheats') if settings_dir else None
        self.read_fn, self.write_fn = read_fn, write_fn
        self.running_fn, self.maps_fn = running_fn, maps_fn
        self.session = session or Session()
        self.locate_fn = locate_fn or (lambda pid: locate_instance(pid, self.session, read_fn, maps_fn, full_maps_fn))
        self.selected = None
        self._lock = threading.RLock()
        self._scan = None
        self._scan_pid = None
        self._freezes = {}
        self._session = None          # the loaded game the transient state (freezes, scan) belongs to
        self.session_note = ''
        self._thread = None
        self._stop = threading.Event()
        self._cheat_cache = (0.0, {})

    # -------------------------------------------------------------- plumbing
    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        handler = getattr(self, '_do_' + str(action).replace('-', '_'), None)
        if handler is None:
            return {'ok': False, 'error': 'Unsupported PPSSPP request'}
        with self._lock:
            try:
                return {'ok': True, 'result': handler(args)}
            except (PpssppError, PpssppDebugError, PcScanError, DirectUnavailable, ValueError, KeyError, TypeError,
                    OSError) as exc:
                return {'ok': False, 'error': str(exc)}

    def close(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self._lock:
            self._close_scan()
            self._freezes.clear()
        self.session.close()

    def pid(self):
        games = self.running_fn()
        if not games:
            raise PpssppError('No PPSSPP process detected')
        if self.selected is not None:
            if self.selected not in [pid for pid, _s in games]:
                raise PpssppError('The selected PPSSPP process exited. Choose it again in Find.')
            return self.selected
        if len(games) == 1:
            return games[0][0]
        raise PpssppError('Several PPSSPP processes are running; choose one in Find.')

    def instance(self):
        inst = self.locate_fn(self.pid())
        self._adopt(inst)
        return inst

    def _adopt(self, inst):
        """A different game (or a reload) drops transient freezes and the scan: they are never carried over."""
        session = getattr(inst, 'session', None)
        if session != self._session:
            if self._session is not None and (self._freezes or self._scan):
                self.session_note = (f'The game changed, so {len(self._freezes)} temporary freeze(s) and the '
                                     'scan were dropped (saved values stay, per game).')
            self._freezes.clear()
            self._close_scan()
            self._session = session

    def _same_session(self, inst):
        """Cheap check right before writing: has the game changed since inst was located?"""
        pid = inst.pid
        if getattr(inst, 'generation', 0) != (self.session.generation(pid) if self.session.connected(pid) else
                                              getattr(inst, 'generation', 0)):
            return False
        if not self.session.connected(pid) and getattr(inst, 'game_file', '') != game_file(pid):
            return False
        return True

    def _close_scan(self):
        if self._scan:
            self._scan.close()
        self._scan, self._scan_pid = None, None

    def _require_scan(self, inst):
        if not self._scan:
            raise PpssppError('Start a first scan')
        if self._scan_pid != inst.session:
            self._close_scan()
            raise PpssppError('PPSSPP restarted or changed game; start a new scan')

    def _host(self, inst, address, length):
        if address < 0 or address + length > SPACE:
            raise ValueError('Address outside the PSP address space')
        return inst.base + address

    def _read(self, inst, address, length):
        try:
            return self.read_fn(inst.pid, self._host(inst, address, length), length)
        except (OSError, DirectUnavailable) as exc:
            raise PpssppError(f'0x{address:08X} is not mapped in this game') from exc

    def _write(self, inst, address, data):
        self.write_fn(inst.pid, self._host(inst, address, len(data)), data)

    # -------------------------------------------------------------- processes
    def _game_of(self, pid):
        """The game's name for Find: PPSSPP's debugger when it answers, else the game file PPSSPP was started with.
        Never needs PSP memory to be located."""
        game = None
        try:
            game = game_of(self.session.request(pid, 'game.status'))
        except (PpssppDebugError, OSError):
            game = None
        if not game or not (game['id'] or game['title']):
            game = game_from_file(pid)
        if not game or not (game['id'] or game['title']):
            return None
        return {'name': game['title'] or game['id'], 'product_code': game['id'], 'title_id': game['id'],
                'version': game['version'], 'source': 'ppsspp', 'console': 'PSP'}

    def _do_processes(self, _args):
        rows = [{'pid': pid, 'start': started, 'name': os.path.basename(_exe(pid)) or 'PPSSPP',
                 'game': self._game_of(pid)} for pid, started in self.running_fn()]
        return {'processes': rows, 'selected': self.selected}

    def _do_select_process(self, args):
        pid = args.get('pid', 0)
        if not isinstance(pid, int) or pid <= 0:
            raise ValueError('Choose a PPSSPP process')
        if pid not in [p for p, _s in self.running_fn()]:
            raise PpssppError('That process is not a running PPSSPP emulator')
        self.selected = pid
        self._close_scan()
        self._freezes.clear()
        return {'selected': pid}

    def _do_status(self, _args):
        inst = self.instance()
        return {'pid': inst.pid, 'starttime': str(inst.started), 'game': self._game_of(inst.pid),
                'rom_title': inst.title, 'rom_code': inst.game_id, 'version': inst.version,
                'base': f'0x{inst.base:X}', 'ram_end': f'0x{inst.ram_end:08X}', 'freezes': len(self._freezes),
                'scan': bool(self._scan), 'note': self._take_note()}

    def _take_note(self):
        note, self.session_note = self.session_note, ''
        return note

    def _do_probe(self, _args):
        pid = self.selected or next((p for p, _s in self.running_fn()), None)
        if not pid:
            raise PpssppError('No PPSSPP process detected')
        return {'steps': probe(pid, self.session, self.read_fn, self.maps_fn)}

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
            row['region'] = region_name(addr)
        if timing_ms is not None:
            result['ms'] = round(timing_ms, 1)
        return result

    def _do_first(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES and type_id != AUTO_TYPE:
            raise ValueError('Choose a value type')
        mode = args.get('mode', 'exact')
        regions = [(inst.base + lo, inst.base + hi) for lo, hi in ram_regions(self.maps_fn(inst.pid), inst.base)]
        if not regions:
            raise PpssppError('PSP memory is not mapped yet; start a game first')
        self._close_scan()
        scan = PcScan(self.library_path, inst.pid, regions=regions, big_endian=False, address_base=inst.base,
                      modes=('exact', 'unknown', 'xor'), snapshot_limit=UNKNOWN_LIMIT)
        started = time.monotonic()
        try:
            scan.first(type_id, mode, args.get('value'))
        except Exception:
            scan.close()
            raise
        self._scan, self._scan_pid = scan, inst.session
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
        address = _parse_guest(args.get('address'))
        width = TYPES[type_id][1]
        if self._scan and self._scan.mode == 'xor' and self._scan_pid == inst.session:
            self._scan.edit(f'0x{address:08X}', args.get('value'), type_id)
            data = self._read(inst, address, width)
        else:
            data = encode_value(args.get('value'), type_id)
            self._write(inst, address, data)
            if self._read(inst, address, width) != data:
                raise PpssppError('Write was attempted but the game changed it straight back (freeze it instead)')
        if address in self._freezes:
            self._freezes[address]['data'] = data
        return {'address': f'0x{address:08X}', 'value': decode_le(data, type_id), 'verified': True,
                **(self._payload(1) if self._scan else {})}

    # -------------------------------------------------------------- freezes
    def _do_freeze(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        address = _parse_guest(args.get('address'))
        data = (encode_value(args['value'], type_id) if args.get('value') not in (None, '')
                else self._read(inst, address, TYPES[type_id][1]))
        self._freezes[address] = {'data': data, 'type': type_id, 'session': inst.session}
        self._start_freezer()
        return self._do_freezes({})

    def _do_unfreeze(self, args):
        self._freezes.pop(_parse_guest(args.get('address')), None)
        return self._do_freezes({})

    def _do_unfreeze_all(self, _args):
        self._freezes.clear()
        return {'freezes': []}

    def _do_freezes(self, _args):
        return {'freezes': [{'address': f'0x{a:08X}', 'type': f['type'], 'value': decode_le(f['data'], f['type'])}
                            for a, f in sorted(self._freezes.items())]}

    # -------------------------------------------------------------- saved values (Library)
    def _cheat_file(self, game_id):
        if not self.cheat_dir:
            raise PpssppError('No settings folder for saved PSP values')
        if not re.fullmatch(r'[A-Z0-9_-]{4,16}', game_id or ''):
            raise PpssppError('This game has no PSP game ID to save values under')
        return os.path.join(self.cheat_dir, game_id + '.json')

    def _load_cheats(self, game_id):
        try:
            with open(self._cheat_file(game_id)) as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise PpssppError('Saved PSP values could not be read: ' + str(exc)) from exc

    def _store_cheats(self, game_id, entries):
        path = self._cheat_file(game_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.cheats-')
        with os.fdopen(fd, 'w') as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, path)
        self._cheat_cache = (0.0, {})

    def _do_cheats(self, args):
        game_id = args.get('serial') or self.instance().game_id
        return {'serial': game_id, 'cheats': self._load_cheats(game_id)}

    def _do_cheat_save(self, args):
        inst = self.instance()
        type_id = args.get('type', 3)
        if type_id not in TYPES:
            raise ValueError('Choose a value type')
        address = _parse_guest(args.get('address'))
        value = args.get('value')
        if value in (None, ''):
            value = decode_le(self._read(inst, address, TYPES[type_id][1]), type_id)
        encode_value(value, type_id)
        entries = self._load_cheats(inst.game_id)
        entry = {'id': uuid.uuid4().hex, 'name': str(args.get('name') or '').strip()[:60] or f'Value 0x{address:08X}',
                 'address': f'0x{address:08X}', 'type': type_id, 'value': str(value),
                 'enabled': bool(args.get('enabled', True)), 'saved': int(time.time())}
        entries.append(entry)
        self._store_cheats(inst.game_id, entries)
        self._start_freezer()
        return {'serial': inst.game_id, 'cheats': entries, 'cheat': entry}

    def _update_cheat(self, args, change):
        game_id = args.get('serial') or self.instance().game_id
        entries = self._load_cheats(game_id)
        entry = next((e for e in entries if e.get('id') == args.get('id')), None)
        if entry is None:
            raise PpssppError('Saved value not found')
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

    # -------------------------------------------------------------- background writer
    def _start_freezer(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._freezer, name='ppsspp-freeze', daemon=True)
        self._thread.start()

    def start_background(self):
        """Saved values apply whenever their game runs in PPSSPP, with the panel closed too."""
        if self.cheat_dir and os.path.isdir(self.cheat_dir):
            self._start_freezer()

    def _enabled_cheats(self, game_id):
        stamp, cache = self._cheat_cache
        if time.monotonic() - stamp > 3 or game_id not in cache:
            try:
                rows = [e for e in self._load_cheats(game_id) if e.get('enabled')]
            except PpssppError:
                rows = []
            items = []
            for e in rows:
                try:
                    items.append((int(e['address'], 16), encode_value(e['value'], int(e['type']))))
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
            if not self._same_session(inst):
                inst, next_look = None, 0.0        # game changed: write nothing until it is identified again
                continue
            writes = ([(a, f['data']) for a, f in freezes if f.get('session') == inst.session]
                      + self._enabled_cheats(inst.game_id))
            for address, data in writes:
                if not self._same_session(inst):
                    break
                try:
                    host = inst.base + address
                    if self.read_fn(inst.pid, host, len(data)) != data:
                        self.write_fn(inst.pid, host, data)
                except (OSError, DirectUnavailable):
                    continue

    # -------------------------------------------------------------- memory browser
    def _do_browser_read(self, args):
        inst = self.instance()
        address = _parse_guest(args.get('address'))
        length = args.get('length', VIEW_BYTES)
        if not isinstance(length, int) or not 1 <= length <= VIEW_BYTES:
            raise ValueError('Memory browser pages are limited to 128 bytes')
        token = args.get('starttime')
        if token and str(token) != str(inst.started):
            raise PpssppError('PPSSPP restarted; refresh before editing')
        data = self._read(inst, address, length)
        return {'pid': inst.pid, 'starttime': str(inst.started), 'address': f'0x{address:08X}', 'length': length,
                'bytes': list(data), 'region': 'PSP ' + region_name(address), 'permissions': 'rw-',
                'game': game_token(*inst.session)}

    def _do_browser_write(self, args):
        inst = self.instance()
        token = args.get('starttime')
        if not token:
            raise PpssppError('Read this address before editing')
        if str(token) != str(inst.started):
            raise PpssppError('PPSSPP restarted; refresh before editing')
        require(args, game_token(*inst.session), PpssppError)
        address = _parse_guest(args.get('address'))
        try:
            expected = bytes.fromhex(args.get('expected_hex', ''))
            replacement = bytes.fromhex(args.get('new_hex', ''))
        except (TypeError, ValueError) as exc:
            raise ValueError('Bytes must be hexadecimal') from exc
        if not expected or len(expected) != len(replacement) or len(replacement) > 8:
            raise ValueError('Original and replacement must contain the same 1–8 bytes')
        if self._read(inst, address, len(expected)) != expected:
            raise PpssppError('Original bytes changed; edit refused. Refresh before trying again')
        self._write(inst, address, replacement)
        checked = self._read(inst, address, len(replacement))
        if checked != replacement:
            raise PpssppError('Write verification failed; refresh to inspect the actual memory')
        return {'pid': inst.pid, 'starttime': str(inst.started), 'address': f'0x{address:08X}',
                'before': expected.hex().upper(), 'after': checked.hex().upper(), 'length': len(replacement),
                'verified': True}

    def _do_resolve(self, args):
        inst = self.instance()
        address = _parse_guest(args.get('address'))
        return {'address': f'0x{address:08X}', 'host': f'0x{inst.base + address:X}', 'pid': inst.pid,
                'region': region_name(address)}


# ------------------------------------------------------------------ probe
def shared_layout(pid, limit=4):
    """Big mappings that appear more than once (PPSSPP maps PSP RAM with mirrors): a debugger-free fingerprint.
    Diagnostic only for now: lines like "memfd:PPSSPP 32 MiB ×4 at 0x7f0008000000 (+0x40000000 apart)"."""
    groups = {}
    try:
        with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                parts = line.split(None, 5)
                if len(parts) < 5:
                    continue
                start, end = (int(x, 16) for x in parts[0].split('-'))
                size = end - start
                name = parts[5].strip() if len(parts) > 5 else ''
                if size < 8 << 20 or not parts[1].startswith('r'):
                    continue
                if parts[4] == '0' and 'memfd' not in name and 'shm' not in name:
                    continue
                key = (parts[3], parts[4], name, parts[2])
                groups.setdefault(key, []).append((start, size, parts[1]))
    except OSError as exc:
        return [f'maps unreadable: {exc}']
    rows = sorted(groups.items(), key=lambda kv: (-len(kv[1]), -kv[1][0][1]))[:limit]
    out = []
    for (_dev, inode, name, offset), spans in rows:
        starts = sorted(a for a, _s, _p in spans)
        gaps = sorted({b - a for a, b in zip(starts, starts[1:])})
        out.append(f'{(name or "inode " + inode).split("/")[-1]} @off 0x{int(offset, 16):X}: '
                   f'{spans[0][1] >> 20} MiB ×{len(spans)} at 0x{starts[0]:X} {spans[0][2]}'
                   + (f' (apart: {", ".join(hex(g) for g in gaps[:3])})' if gaps else ''))
    return out or ['no large shared mappings']


def probe(pid, session, read_fn=read_process, maps_fn=_maps):
    """Plain-language checks: what works with this PPSSPP, step by step."""
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
        return ok

    add('PPSSPP process', True, f'PID {pid}, {packaging(pid)} build ({_exe(pid) or "path hidden"})')
    file_game = game_from_file(pid)
    add('Game file', bool(file_game), (f'{file_game["title"]}' + (f' · {file_game["id"]}' if file_game['id'] else '')
                                       + f' ({os.path.basename(game_file(pid))})') if file_game else
        'No game file on PPSSPP\'s command line (started from PPSSPP\'s own menu?).')
    add('Memory layout (diagnostic)', True, ' | '.join(shared_layout(pid)))
    try:
        mark = fingerprint_base(maps_full(pid))
    except OSError:
        mark = None
    add('PSP memory without the debugger', mark is not None,
        f'found by PPSSPP\'s RAM mirrors: PSP 0x08000000 at host 0x{mark + RAM_START:X}. Find works with the '
        'debugger off (Debug still needs it).' if mark is not None else
        'PPSSPP\'s RAM mirrors were not recognised; Find needs the debugger on.')
    try:
        conn = session.get(pid)
    except PpssppUnavailable as exc:
        add('Remote debugger', False, str(exc))
        return steps
    except PpssppDebugError as exc:
        add('Remote debugger', False, str(exc))
        return steps
    add('Remote debugger', True, f'ws://{conn.host}:{conn.port}/debugger · PPSSPP {conn.version or "(version not reported)"}')
    try:
        status = session.request(pid, 'game.status')
    except PpssppDebugError as exc:
        add('Game', False, str(exc))
        return steps
    game = game_of(status)
    if not game:
        add('Game', False, 'No game is running. Start one, then probe again.')
        return steps
    add('Game', True, f'{game["id"] or "?"} · {game["title"] or "?"} · v{game["version"] or "?"}'
                      + (' · paused' if status.get('paused') else ''))
    try:
        base = locate_base(pid, session, read_fn, maps_fn)
        regions = ram_regions(maps_fn(pid), base)
        mib = sum(hi - lo for lo, hi in regions) >> 20
        add('PSP memory', bool(regions), f'PSP 0x08000000 at host 0x{base + RAM_START:X} (base 0x{base:X}); '
                                         f'{mib} MiB of RAM mapped and scanned')
    except (PpssppError, PpssppDebugError, OSError) as exc:
        add('PSP memory', False, str(exc))
    return steps
