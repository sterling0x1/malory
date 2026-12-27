"""Malory Dolphin adapter (Nintendo GameCube / Wii, Gekko / Broadway PowerPC, big-endian). GPL-3.0-or-later.

Works with any stock Dolphin 5.0-era-or-later on Linux (Flatpak as installed by EmuDeck, AppImage or distro
build), with no Dolphin setting. Nothing is injected and nothing depends on one Dolphin build:

  * Dolphin keeps the console's RAM in one shared-memory file, /dev/shm/dolphin-emu.<pid>, mapped many times.
    Source/Core/Core/HW/Memmap.cpp reserves a fastmem arena: 2 GiB guard, a 4 GiB "physical" view (P),
    2 GiB guard, a 4 GiB "logical" view (L = P + 0x1_8000_0000), 2 GiB guard. MEM1 sits at P + 0 (file offset 0)
    and the L1 cache at P + 0xE0000000 (file offset = the MEM1 allocation). Game code runs on the logical view,
    where MEM1 is at L + 0x80000000 and Wii MEM2 at L + 0x90000000, so a console address A is host L + A.
  * The game is named from RAM itself: Dolphin copies the disc header to 0x80000000 (game ID, maker, disc,
    revision), and Dolphin's own GameTDB list (Sys/wiitdb-*.txt) names the ID. Homebrew .dol / .elf files have
    no ID there, so they are named from the file on Dolphin's command line.
  * Values are big-endian; the shared scan engine byte-swaps while it compares.

Scanned: MEM1 (0x80000000, 24 MiB retail), Wii MEM2 (0x90000000, 64 MiB retail) and, for GameCube games that
use it, the fake VMEM window (0x7E000000). Only pages the game has touched are read.

Lab: Flathub Dolphin 2609b under Xvfb with the Null video backend, running a hand-made .dol (tools/dolphin_lab).
"""
from __future__ import annotations

import os
import re
import threading
from dataclasses import dataclass

from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_rpcs3 import Rpcs3Error, Rpcs3Service, _maps, guest_regions

GUEST_SPAN = 1 << 32
LOGICAL_OFFSET = 0x1_8000_0000           # logical view = physical view + 4 GiB view + 2 GiB guard
L1_PHYSICAL = 0xE0000000
SHM_MARK = '/dolphin-emu.'
SCAN_AREAS = ((0x7E000000, 0x80000000),            # GameCube fake VMEM (games that use it)
              (0x80000000, 0x84000000),            # MEM1 (retail 24 MiB, up to 64 MiB with a RAM override)
              (0x90000000, 0x98000000))            # Wii MEM2 (retail 64 MiB, up to 128 MiB)
AREA_NAMES = ((0x7E000000, 0x80000000, 'FAKE-VMEM'), (0x80000000, 0x81800000, 'MEM1'),
              (0x81800000, 0x84000000, 'MEM1+'), (0x90000000, 0x94000000, 'MEM2'), (0x94000000, 0x98000000, 'MEM2+'),
              (0xC0000000, 0xC4000000, 'MEM1 (uncached)'), (0xCC000000, 0xCE000000, 'HW REGS'),
              (0xD0000000, 0xD8000000, 'MEM2 (uncached)'), (0xE0000000, 0xE0040000, 'L1 CACHE'))
ID_RE = re.compile(rb'[A-Z0-9]{4}[A-Z0-9]{2}')
EXE_NAMES = ('dolphin-emu', 'dolphin-emu-nogui', 'dolphin-emu-qt2', 'dolphin', 'dolphinqt', 'dolphin-emu.exe')


class DolphinError(Rpcs3Error):
    pass


def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def _argv(pid):
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as stream:
            return [a.decode('utf-8', 'replace') for a in stream.read().split(b'\0') if a]
    except OSError:
        return []


def is_dolphin(pid):
    """The emulator itself (its executable, or the program a loader such as ld.so was asked to run)."""
    name = os.path.basename(_exe(pid)).lower()
    if name in EXE_NAMES or name.startswith('dolphin-emu'):
        return True
    for arg in _argv(pid)[:4]:                 # e.g. ld-linux … --library-path … /app/bin/dolphin-emu
        base = os.path.basename(arg).lower()
        if base in EXE_NAMES:
            return True
    return False


def running_dolphin():
    """[(pid, start)] of Dolphin processes (wrappers such as the Flatpak's dolphin-emu-wrapper are skipped)."""
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            if is_dolphin(pid) and not os.path.basename(_exe(pid)).lower().endswith(('-wrapper', 'sh', 'dash', 'bash')):
                found.append((pid, start_time(pid)))
        except Exception:                      # a process that vanished or cannot be read is skipped
            continue
    return sorted(found)


@dataclass
class Layout:
    physical: int          # P: console physical address 0 (MEM1) in the host
    logical: int           # L = P + 0x1_8000_0000: console effective address 0 in the host
    mem1: int              # MEM1 bytes mapped at 0x80000000 (logical)
    mem2: int              # Wii MEM2 bytes mapped at 0x90000000 (0 on GameCube)
    ram_alloc: int         # MEM1 allocation in the shared file (power of two)
    ram_view: int = 0      # Dolphin's own pointer to MEM1 (m_ram: DMA, disc loads, its interpreter write here)
    exram_view: int = 0    # the same for Wii MEM2 (m_exram)


def shm_views(pid):
    """[(start, end, file offset)] of Dolphin's RAM views, from /proc/<pid>/maps."""
    out = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.split(None, 5)
            if len(parts) == 6 and SHM_MARK in parts[5] and parts[1].startswith('r'):
                start, end = (int(x, 16) for x in parts[0].split('-'))
                out.append((start, end, int(parts[2], 16)))
    return out


def locate_layout(views):
    """Layout from the shared-memory views [(start, end, file offset)]."""
    if not views:
        raise DolphinError('Dolphin has no game running yet (no console RAM mapped); start a game first')
    by_start = {start: (end, offset) for start, end, offset in views}
    fits = []
    for start, end, offset in views:
        if offset != 0:
            continue
        ram_alloc = end - start
        l1 = by_start.get(start + L1_PHYSICAL)
        if l1 and l1[1] == ram_alloc:          # the L1 cache follows MEM1 in the file
            fits.append((start, ram_alloc))
    if not fits:
        raise DolphinError('Dolphin\'s memory layout was not recognised (no MEM1 + L1 views); '
                           'restart the game and try again')
    if len(fits) > 1:
        raise DolphinError('Several Dolphin memory windows found; restart the game and try again')
    physical, ram_alloc = fits[0]
    logical = physical + LOGICAL_OFFSET
    mem1 = by_start.get(logical + 0x80000000)
    mem2 = by_start.get(logical + 0x90000000)
    arena = (physical - 0x8000_0000, physical + 2 * 0x1_0000_0000 + 0x8000_0000 + 0x8000_0000)

    def direct(file_offset):
        """A view of this part of the file outside the fastmem arena: Dolphin's own pointer to it."""
        found = [start for start, _end, offset in views if offset == file_offset and not arena[0] <= start < arena[1]]
        return found[0] if len(found) == 1 else 0
    exram_offset = by_start.get(physical + 0x10000000, (0, 0))[1] if mem2 else 0
    return Layout(physical, logical, (mem1[0] - logical - 0x80000000) if mem1 else ram_alloc,
                  (mem2[0] - logical - 0x90000000) if mem2 else 0, ram_alloc,
                  direct(0), direct(exram_offset) if exram_offset else 0)


def region_name(address):
    for lo, hi, name in AREA_NAMES:
        if lo <= address < hi:
            return name
    return 'unmapped'


def _sys_dirs(pid):
    """Dolphin's Sys folder(s), seen from the host (Flatpak files through /proc/<pid>/root)."""
    exe = _exe(pid)
    candidates = []
    for arg in [exe] + _argv(pid)[:4]:
        if arg and os.path.basename(arg).lower().startswith('dolphin'):
            prefix = os.path.dirname(os.path.dirname(arg))
            for sub in ('share/dolphin-emu/Sys', 'share/dolphin-emu/sys', 'Sys'):
                candidates.append(os.path.join(prefix, sub))
                candidates.append(f'/proc/{pid}/root' + os.path.join(prefix, sub))
    candidates += ['/usr/share/dolphin-emu/sys', '/usr/share/dolphin-emu/Sys']
    seen, out = set(), []
    for path in candidates:
        if path not in seen and os.path.isdir(path):
            seen.add(path)
            out.append(path)
    return out


_TDB = {}


def title_name(pid, game_id):
    """GameTDB name for a game ID from Dolphin's own Sys/wiitdb-en.txt (6-character ID, then the 4-character one)."""
    if not game_id:
        return ''
    for folder in _sys_dirs(pid):
        path = os.path.join(folder, 'wiitdb-en.txt')
        table = _TDB.get(path)
        if table is None:
            table = {}
            try:
                with open(path, encoding='utf-8', errors='replace') as stream:
                    for line in stream:
                        key, sep, value = line.partition(' = ')
                        if sep and 4 <= len(key) <= 6:
                            table[key.strip()] = value.strip()
            except OSError:
                continue
            _TDB[path] = table
        name = table.get(game_id) or table.get(game_id[:4])
        if name:
            return name
    return ''


def game_file(pid):
    """The game Dolphin was started with (-e / --exec, or a bare path), if any."""
    argv = _argv(pid)
    for flag, value in zip(argv, argv[1:]):
        if flag in ('-e', '--exec'):
            return value
        if flag.startswith('--exec='):
            return flag.split('=', 1)[1]
    for arg in argv[1:]:
        if re.search(r'\.(iso|gcm|ciso|gcz|wbfs|rvz|wia|dol|elf|wad|nkit\.iso|json)$', arg, re.I):
            return arg
    return ''


def disc_identity(header):
    """(game ID, revision) from the 8 bytes Dolphin copies to 0x80000000, or ('', '')."""
    if len(header) < 8 or not ID_RE.fullmatch(header[:6]):
        return '', ''
    return header[:6].decode('ascii'), str(header[7])


def homebrew_serial(stem):
    return 'HB-' + (re.sub(r'[^A-Z0-9]+', '-', stem.upper()).strip('-')[:28] or 'HOMEBREW')


@dataclass
class Instance:
    pid: int
    started: int
    base: int              # logical view: console effective address A at host base + A
    serial: str            # 6-character game ID, or HB-<FILE NAME> for homebrew (saved values are keyed by it)
    title: str
    version: str           # disc revision
    exe_hash: str          # game ID + revision (or the file name for homebrew): saved values / patches key
    console: str = 'GC'
    physical: int = 0
    mem1: int = 0
    mem2: int = 0
    file: str = ''
    ram_view: int = 0
    exram_view: int = 0

    @property
    def code(self):
        return self.serial or self.title or self.console


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def locate_instance(pid, read_fn=read_process, views_fn=shm_views):
    started = start_time(pid)
    layout = locate_layout(views_fn(pid))
    try:
        header = read_fn(pid, layout.logical + 0x80000000, 8)
    except (OSError, DirectUnavailable):
        header = b''
    game_id, revision = disc_identity(header)
    path = game_file(pid)
    with _CACHE_LOCK:
        cached = _CACHE.get(pid)
    if cached and cached.started == started and cached.base == layout.logical and cached.serial == game_id \
            and cached.version == revision and cached.file == path:
        return cached
    stem = os.path.splitext(os.path.basename(path))[0] if path else ''
    title = title_name(pid, game_id) or stem or (game_id and f'Game {game_id}') or 'Homebrew'
    console = 'WII' if layout.mem2 else 'GC'
    key = f'{game_id}-r{revision}' if game_id else f'file:{stem}'
    serial = game_id or homebrew_serial(stem)
    inst = Instance(pid, started, layout.logical, serial, title, revision, key, console, layout.physical,
                    layout.mem1, layout.mem2, path, layout.ram_view, layout.exram_view)
    with _CACHE_LOCK:
        _CACHE[pid] = inst
    return inst


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)


def packaging(pid):
    exe = _exe(pid)
    if exe.startswith('/app/') or os.path.exists(f'/proc/{pid}/root/.flatpak-info'):
        return 'Flatpak'
    if '/.mount_' in exe or '/tmp/.mount' in exe:
        return 'AppImage'
    return 'native'


def probe(pid, read_fn=read_process, views_fn=shm_views):
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
        return ok

    add('Dolphin process', True, f'PID {pid}, {packaging(pid)} build ({_exe(pid) or "path hidden"})')
    try:
        layout = locate_layout(views_fn(pid))
        add('Console memory', True,
            f'logical view at host 0x{layout.logical:X} (physical 0x{layout.physical:X}); MEM1 '
            f'{layout.mem1 >> 20} MiB' + (f', MEM2 {layout.mem2 >> 20} MiB (Wii)' if layout.mem2 else ' (GameCube)'))
    except DolphinError as exc:
        add('Console memory', False, str(exc))
        return steps
    inst = locate_instance(pid, read_fn, views_fn)
    disc = not inst.serial.startswith('HB-')
    add('Game', True, f'{inst.title} · {inst.serial if disc else "no disc ID (homebrew)"}'
                      + (f' · revision {inst.version}' if disc else '')
                      + (f' · {os.path.basename(inst.file)}' if inst.file else ''))
    add('Game titles', bool(_sys_dirs(pid)), 'Dolphin\'s GameTDB list found' if _sys_dirs(pid)
        else 'Dolphin\'s Sys folder is not readable; games are named by ID')
    return steps


class DolphinService(Rpcs3Service):
    """Find / Memory / Library values for Dolphin (same request contract as RPCS3, Cemu and Azahar)."""
    LABEL, CONSOLE, CHEAT_SUBDIR = 'Dolphin', 'GameCube / Wii', 'dolphin-cheats'
    SERIAL_RE = r'[A-Z0-9]{6}|HB-[A-Z0-9-]{1,28}'
    SERIAL_WORD = 'game ID'

    def __init__(self, library_path=None, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 running_fn=running_dolphin, locate_fn=None, maps_fn=_maps, views_fn=shm_views):
        super().__init__(library_path, settings_dir, read_fn, write_fn, running_fn,
                         locate_fn or (lambda pid: locate_instance(pid, read_fn, views_fn)), maps_fn)
        self.views_fn = views_fn

    def _probe(self, pid):
        return probe(pid, self.read_fn, self.views_fn)

    def _regions(self, inst):
        spans = guest_regions(self.maps_fn(inst.pid), inst.base, skip=())
        out = []
        for lo, hi in spans:
            for a, b in SCAN_AREAS:
                s, e = max(lo, a), min(hi, b)
                if s < e:
                    out.append((s, e))
        return out

    @staticmethod
    def _region_name(address):
        return region_name(address)

    def _game_of(self, pid):
        try:
            inst = self.locate_fn(pid)
        except Exception:                      # listing never fails because of one process
            return None
        disc = not inst.serial.startswith('HB-')
        return {'name': inst.title, 'product_code': inst.serial, 'title_id': inst.serial,
                'version': f'rev {inst.version}' if disc else '', 'source': 'dolphin', 'console': inst.console}
