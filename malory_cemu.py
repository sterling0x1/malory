"""Malory Cemu adapter (Nintendo Wii U, Espresso PowerPC, big-endian). GPL-3.0-or-later.

Works with any stock Cemu 2.x on Linux (AppImage, Flatpak, EmuDeck or distro build), with no Cemu setting.
Nothing is injected and nothing depends on one Cemu build:

  * Cemu keeps the whole 32-bit Wii U address space in one 4 GiB host reservation (``memory_base``): Wii U
    address A lives at host base + A. Cemu prints the base in its log ("Init Wii U memory space (base: 0x…)")
    and maps its fixed areas at fixed Wii U addresses (src/Cafe/HW/MMU/MMU.cpp: MEM2 at 0x10000000, MEM1 at
    0xF4000000, the shared area at 0xF8000000, the per-core page at 0xFFFFF000). Malory takes the logged base
    only when the memory map shows those areas exactly there, else it finds the base from the map alone.
  * The game is named from Cemu's own log (TitleId, TitleVersion, RPX hash) and its title list cache
    (title_list_cache.xml: title id -> name). Cemu keeps log.txt open, so the files are found through the
    process, whatever the install type.
  * Values are big-endian; the shared scan engine (bin/azahar-scan.so) byte-swaps while it compares.

Scanned: MEM2 (0x10000000-0x4FFFFFFF: the game's data, heaps and RPX data sections), MEM1 (0xF4000000,
32 MiB) and, for homebrew ELFs, the HBL area (0x00800000). Only pages the game has touched are read.

Lab: Cemu 2.6 AppImage under Xvfb (llvmpipe Vulkan) running a hand-made HBL ELF (tools/cemu_lab).
"""
from __future__ import annotations

import bisect
import os
import re
import threading
from dataclasses import dataclass

from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_rpcs3 import Rpcs3Error, Rpcs3Service, _maps, guest_regions

GUEST_SPAN = 1 << 32
SCAN_AREAS = ((0x00800000, 0x01000000),            # HBL ELF code/data (homebrew)
              (0x10000000, 0x50000000),            # MEM2
              (0xF4000000, 0xF6000000))            # MEM1
AREA_NAMES = ((0x00010000, 0x00100000, 'CODE_LOW0'), (0x00800000, 0x01000000, 'HBL'),
              (0x00E00000, 0x01000000, 'TRAMPOLINE'), (0x01800000, 0x01C00000, 'CODECAVE'),
              (0x02000000, 0x0E000000, 'TEXT'), (0x0E000000, 0x0FC00000, 'CEMU'),
              (0x0FC00000, 0x10000000, 'IOSU'), (0x10000000, 0x50000000, 'MEM2'),
              (0xA0000000, 0xBC000000, 'OVERLAY'), (0xE0000000, 0xE4000000, 'FGBUCKET'),
              (0xE8000000, 0xEA000000, 'TILING'), (0xF4000000, 0xF6000000, 'MEM1'),
              (0xF6000000, 0xF8000000, 'RPLLOADER'), (0xF8000000, 0xFA000000, 'SHARED'),
              (0xFFC00000, 0xFFCC0000, 'LOCKED_L2'), (0xFFFFF000, GUEST_SPAN, 'PER-CORE'))
BASE_RE = re.compile(r'Init Wii U memory space \(base: 0x([0-9a-fA-F]+)\)')
TITLE_RE = re.compile(r'TitleId: ([0-9a-fA-F]{8})-([0-9a-fA-F]{8})')
VERSION_RE = re.compile(r'TitleVersion: v(\d+)')
HASH_RE = re.compile(r'RPX hash \(updated\): ([0-9a-fA-F]{8})')


def _unescape(text):
    for entity, char in (('&lt;', '<'), ('&gt;', '>'), ('&quot;', '"'), ('&apos;', "'"), ('&#39;', "'"), ('&amp;', '&')):
        text = text.replace(entity, char)
    return text


class CemuError(Rpcs3Error):
    pass


def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def running_cemu():
    """[(pid, start)] of Cemu processes (the emulator binary itself, whatever wrapper started it)."""
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        name = os.path.basename(_exe(pid)).lower()
        if name in ('cemu', 'cemu.exe') or name.startswith('cemu_') or name.startswith('cemu-'):
            try:
                found.append((pid, start_time(pid)))
            except Exception:                  # a process that vanished or cannot be read is skipped
                continue
    return sorted(found)


def packaging(pid):
    exe = _exe(pid)
    if exe.startswith('/app/'):
        return 'Flatpak'
    if '/.mount_' in exe or '/tmp/.mount' in exe or os.environ.get('APPIMAGE'):
        return 'AppImage'
    return 'native'


def log_path(pid):
    """Cemu keeps its log.txt open: the path through /proc works for AppImage, Flatpak and portable installs."""
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if target.endswith('/log.txt') and 'Cemu' in target:
                path = f'/proc/{pid}/root{target}' if target.startswith('/') else target
                if os.path.exists(path):
                    return path
    except OSError:
        pass
    return None


def read_log(path, limit=4 << 20):
    try:
        with open(path, 'rb') as stream:
            return stream.read(limit).decode('utf-8', 'replace')
    except OSError:
        return ''


def parse_log(text):
    """The last session in the log: base, title id, version and RPX hash ('' when not logged yet)."""
    base = BASE_RE.findall(text)
    title = TITLE_RE.findall(text)
    version = VERSION_RE.findall(text)
    rpx = HASH_RE.findall(text)
    return {'base': int(base[-1], 16) if base else None,
            'title_id': (title[-1][0] + title[-1][1]).upper() if title else '',
            'version': version[-1] if version else '',
            'rpx_hash': rpx[-1].lower() if rpx else ''}


def meta_name(pid):
    """The English long name from the game's meta/meta.xml when Cemu was started with -g <game>/code/<x>.rpx."""
    try:
        argv = open(f'/proc/{pid}/cmdline', 'rb').read().split(b'\0')
    except OSError:
        return ''
    for flag, value in zip(argv, argv[1:]):
        if flag in (b'-g', b'--game') and value:
            path = value.decode('utf-8', 'replace')
            folder = os.path.dirname(os.path.dirname(path)) if path.lower().endswith(('.rpx', '.elf')) else path
            meta = os.path.join(f'/proc/{pid}/root', folder.lstrip('/'), 'meta', 'meta.xml')
            try:
                with open(meta, 'rb') as stream:
                    text = stream.read(1 << 20).decode('utf-8', 'replace')
            except OSError:
                return ''
            for tag in ('longname_en', 'shortname_en'):
                found = re.search(rf'<{tag}[^>]*>(.*?)</{tag}>', text, re.S)
                if found and found.group(1).strip():
                    return ' '.join(_unescape(found.group(1)).split())
            return ''
    return ''


def title_name(log_file, title_id):
    """Cemu's title list cache (next to log.txt) maps title ids to names."""
    if not log_file or not title_id:
        return ''
    cache = os.path.join(os.path.dirname(log_file), 'title_list_cache.xml')
    try:
        with open(cache, 'rb') as stream:
            text = stream.read(16 << 20).decode('utf-8', 'replace')
    except OSError:
        return ''
    # Plain text matching: Decky's bundled Python has no xml package (alpha.61; see tests/test_backend_imports)
    for block in re.findall(r'<title\b[^>]*>.*?</title>', text, re.S):
        tid = re.search(r'titleId="([0-9A-Fa-f]{16})"', block)
        if tid and tid.group(1).upper() == title_id.upper():
            name = re.search(r'<name>(.*?)</name>', block, re.S)
            return ' '.join(_unescape(name.group(1)).split()) if name else ''
    return ''


class _Spans:
    """Readable mappings, sorted and merged, with an O(log n) 'is this address readable' check. (alpha.59: the
    first version scanned every mapping for every check; with a real game Cemu has thousands of mappings, and
    the map-only base search took seconds to minutes of CPU per call, starving every other Malory backend.)"""

    def __init__(self, rows):
        merged = []
        for start, end in sorted((s, e) for s, e, perms, _name in rows if perms.startswith('r')):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self.starts = [m[0] for m in merged]
        self.ends = [m[1] for m in merged]

    def covered(self, address):
        i = bisect.bisect_right(self.starts, address) - 1
        return i >= 0 and address < self.ends[i]


def base_fits(rows, base, spans=None):
    """True when Cemu's fixed areas sit exactly at base + their Wii U address: MEM1 (0xF4000000) and the
    per-core page (0xFFFFF000) are readable and the reserved pages just below each are not (adjacent areas with
    the same protection merge into one mapping, so starts alone cannot be required), and MEM2 is mapped."""
    spans = spans or _Spans(rows)
    covered = spans.covered
    return (covered(base + 0xF4000000) and not covered(base + 0xF3FFF000) and
            covered(base + 0xFFFFF000) and not covered(base + 0xFFFFE000) and covered(base + 0x10000000))


def locate_base(rows, logged=None):
    spans = _Spans(rows)
    if logged is not None and base_fits(rows, logged, spans):
        return logged
    # MEM1 starts a readable run whose page below is unreadable: only such run starts are candidates
    fits = sorted(start - 0xF4000000 for start in spans.starts
                  if start >= 0xF4000000 and base_fits(rows, start - 0xF4000000, spans))
    if len(fits) == 1:
        return fits[0]
    if not fits:
        raise CemuError('No Wii U memory found in this Cemu process yet; start a game first')
    raise CemuError('Several possible Wii U memory windows found; restart the game and try again')


def region_name(address):
    for lo, hi, name in AREA_NAMES:
        if lo <= address < hi:
            return name
    return 'unmapped'


@dataclass
class Instance:
    pid: int
    started: int
    base: int
    serial: str          # Wii U title id (16 hex digits)
    title: str
    version: str
    exe_hash: str        # Cemu's RPX hash (updated executable)
    log: str = ''
    console: str = 'WIIU'

    @property
    def code(self):
        return self.serial or self.title or 'WIIU'


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def locate_instance(pid, read_fn=read_process, maps_fn=_maps):
    started = start_time(pid)
    path = log_path(pid)
    info = parse_log(read_log(path)) if path else parse_log('')
    with _CACHE_LOCK:
        cached = _CACHE.get(pid)
    rows = maps_fn(pid)
    if cached and cached.started == started and cached.serial == info['title_id'] and \
            cached.exe_hash == info['rpx_hash'] and base_fits(rows, cached.base):
        return cached
    base = locate_base(rows, info['base'])
    name = title_name(path, info['title_id']) or (meta_name(pid) if info['title_id'] else '')
    inst = Instance(pid, started, base, info['title_id'], name, info['version'], info['rpx_hash'], path or '')
    with _CACHE_LOCK:
        _CACHE[pid] = inst
    return inst


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)


def probe(pid, maps_fn=_maps):
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
        return ok

    add('Cemu process', True, f'PID {pid}, {packaging(pid)} build ({_exe(pid) or "path hidden"})')
    path = log_path(pid)
    info = parse_log(read_log(path)) if path else parse_log('')
    add('Cemu log', bool(path), path.split('/root', 1)[-1] if path else 'log.txt is not open in this process')
    try:
        rows = maps_fn(pid)
        base = locate_base(rows, info['base'])
        mib = sum(max(0, min(hi, b) - max(lo, a)) for lo, hi in guest_regions(rows, base, skip=())
                  for a, b in SCAN_AREAS) >> 20
        add('Wii U memory', True, f'Wii U 0x00000000 at host 0x{base:X}'
                                  f'{" (as logged)" if info["base"] == base else " (found from the memory map)"}; '
                                  f'{mib} MiB of game memory (MEM2, MEM1) mapped; pages the game has not touched '
                                  'are skipped while scanning')
    except CemuError as exc:
        add('Wii U memory', False, str(exc))
    add('Game', bool(info['title_id']),
        f'{title_name(path, info["title_id"]) or meta_name(pid) or "Wii U title"} {info["title_id"]} '
        f'v{info["version"] or "?"}'
        if info['title_id'] else 'No game booted yet')
    return steps


class CemuService(Rpcs3Service):
    """Find / Memory / Library values for Cemu (same request contract as RPCS3 and Azahar)."""
    LABEL, CONSOLE, CHEAT_SUBDIR = 'Cemu', 'Wii U', 'cemu-cheats'
    SERIAL_RE = r'[0-9A-F]{16}'
    SERIAL_WORD = 'Wii U title id'

    def __init__(self, library_path=None, settings_dir=None, read_fn=read_process, write_fn=write_process,
                 running_fn=running_cemu, locate_fn=None, maps_fn=_maps):
        super().__init__(library_path, settings_dir, read_fn, write_fn, running_fn,
                         locate_fn or (lambda pid: locate_instance(pid, read_fn, maps_fn)), maps_fn)

    def _probe(self, pid):
        return probe(pid, self.maps_fn)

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
        """Listing must stay cheap (alpha.60): the game comes from Cemu's log and title cache only. The memory
        map is read when the game is bound or scanned, never while every system is being listed."""
        try:
            path = log_path(pid)
            info = parse_log(read_log(path, 1 << 20)) if path else parse_log('')
        except Exception:                      # listing never fails because of one process
            return None
        if not info['title_id']:
            return None
        name = title_name(path, info['title_id']) or meta_name(pid)
        return {'name': name or f'Wii U {info["title_id"]}', 'product_code': info['title_id'],
                'title_id': info['title_id'], 'version': f'v{info["version"]}' if info['version'] else '',
                'source': 'cemu', 'console': 'WIIU'}
