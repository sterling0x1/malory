"""Malory DuckStation guest RAM adapter (Sony PlayStation 1). GPL-3.0-or-later.

DuckStation (checked against source of 0.1-12614-gce8a79b27, and against a real Steam Deck AppImage run of that build)
keeps ONE shared-memory object (Linux: an anonymous ``memfd``) laid out as

    0x0000000  RAM window, 16 MiB      (the PS1 has 2 MiB, or 8 MiB with an option; the rest of the window is unused)
    0x1000000  BIOS, 512 KiB
    0x1080000  lookup tables, 96 MiB

and maps it several times: ``unprotected_ram`` (always read/write, one contiguous 16 MiB mapping), ``ram`` (a second
16 MiB mapping in which DuckStation write-protects pages holding translated code, so it shows up as a patchwork of
rw-s / r--s rows) and fast-memory "arena" views of the first 2 MiB at +0x0, +0x80000000, +0xA0000000, +0x80600000.
Malory reads and writes the contiguous mapping with process_vm_readv/writev: no emulator plug-in or GDB is needed.

Safety rules (fail closed, like the other adapters):
  * the mapping is only trusted when the memfd also has a 512 KiB BIOS mapping at file offset 16 MiB whose first
    instructions are the PlayStation reset vector, and the kernel's A0 jump stub is present in RAM (a game/boot ran);
  * two different candidate memory objects in one process are refused as ambiguous;
  * a changed process, mapping, RAM size or disc resets the scan session.

Host writes go straight to RAM. DuckStation write-protects pages that hold translated code so ITS OWN writes invalidate
them; a host write bypasses that. Editing ordinary data is safe; if the target page currently holds translated code the
result says so (changing an instruction this way may not take effect). Code patching is planned through DuckStation's
GDB server, not through this adapter.
"""
from __future__ import annotations

import os
import re
import struct
import threading
from dataclasses import dataclass

import malory_autoscan as autoscan
from malory_melonds import MAX_ROWS, WIDTHS, MelonDS, Session, format_f32, parse_int  # noqa: F401  (scan engine is shared)
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process

RAM_WINDOW = 0x1000000
BIOS_OFFSET, BIOS_SIZE = 0x1000000, 0x80000
LUT_OFFSET = 0x1080000
RAM_2MB, RAM_8MB = 0x200000, 0x800000
KSEG0 = 0x80000000
PAGE = 0x1000
READ_CHUNK = 1 << 20
EXE_NAMES = ('duckstation',)       # matched against the command line, comm and exe: AppImage child is called AppRun
BIOS_RESET = (0x3C080013, 0x3508243F)       # lui t0,0x13 ; ori t0,t0,0x243f   (reset vector of every retail BIOS)
SHM_NAMED = re.compile(r'/dev/shm/duckstation_\d+')
DISC_EXT = re.compile(r'\.(cue|chd|pbp|iso|img|bin|mds|ecm)$', re.I)
SERIAL = re.compile(rb'cdrom:\\?([A-Z]{4}_\d{3}\.\d{2});1')
_ZERO = bytes(READ_CHUNK)


class DuckError(Exception):
    pass


# ------------------------------------------------------------------ maps
def _parse_maps(pid):
    out = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            out.append((start, end, parts[1], int(parts[2], 16), parts[5].strip() if len(parts) > 5 else '', parts[4]))
    return out


def _is_object_name(name):
    return name in ('/memfd: (deleted)', '/memfd:') or bool(SHM_NAMED.fullmatch(name.split(' (deleted)')[0]))


def _runs(rows):
    """Merge adjacent rows that continue the same file range: [(start, end, file_offset, [perms...])]."""
    runs = []
    for start, end, perms, offset, _name, _inode in sorted(rows, key=lambda r: r[0]):
        if runs and runs[-1][1] == start and runs[-1][2] + (runs[-1][1] - runs[-1][0]) == offset:
            runs[-1] = (runs[-1][0], end, runs[-1][2], runs[-1][3] + [perms])
        else:
            runs.append((start, end, offset, [perms]))
    return runs


@dataclass(frozen=True)
class Layout:
    inode: str
    base: int                 # host address of the contiguous, always-writable RAM mapping
    bios: int                 # host address of the BIOS mapping
    protected: int            # host address of the other (write-protected) RAM mapping, or 0
    views: tuple              # (host_start, guest_start) of fast-memory arena views of RAM (for a future hardware watch)
    code_pages: frozenset     # RAM page indices DuckStation has write-protected (they hold translated code)


def find_layout(rows):
    """Layout of the DuckStation memory object in a /proc/PID/maps row list; raises DuckError."""
    by_inode = {}
    for row in rows:
        if _is_object_name(row[4]):
            by_inode.setdefault(row[5], []).append(row)
    found = []
    for inode, group in by_inode.items():
        bios = [r for r in group if r[3] == BIOS_OFFSET and r[1] - r[0] == BIOS_SIZE]
        if not bios:
            continue
        ram_runs = [r for r in _runs([g for g in group if g[3] < RAM_WINDOW]) if r[2] == 0 and r[1] - r[0] == RAM_WINDOW]
        if not ram_runs:
            continue
        # unprotected_ram is one single writable row; ram is the patchwork. Without code pages both are single rows:
        # DuckStation maps ram first and unprotected_ram second, and the kernel hands out descending addresses.
        singles = [r for r in ram_runs if len(r[3]) == 1 and r[3][0].startswith('rw')]
        if not singles:
            continue
        base = min(r[0] for r in singles)
        others = [r[0] for r in ram_runs if r[0] != base]
        views = tuple(sorted((r[0], 0) for r in _runs([g for g in group if g[3] < RAM_2MB])
                             if r[2] == 0 and r[1] - r[0] == RAM_2MB and r[0] not in (base, *others)))
        code = set()
        for start, end, perms, offset, _n, _i in group:
            if perms.startswith('r--') and offset < RAM_WINDOW:
                code.update(range(offset // PAGE, (min(offset + end - start, RAM_WINDOW) + PAGE - 1) // PAGE))
        found.append(Layout(inode, base, bios[0][0], others[0] if others else 0, views, frozenset(code)))
    if not found:
        raise DuckError('No DuckStation RAM found: the 16 MiB RAM mapping with its BIOS mapping is missing. '
                        'Start DuckStation (an AppImage, Flatpak or native build on Linux).')
    if len(found) > 1:
        raise DuckError('This process holds several DuckStation memory objects; refusing to guess which to scan.')
    return found[0]


# ------------------------------------------------------------- instance
@dataclass(frozen=True)
class Instance:
    pid: int
    layout: Layout
    ram_size: int
    serial: str            # e.g. SCUS_941.54, '' when the kernel string is not in RAM
    title: str             # disc file name without extension (what DuckStation itself shows), '' when unknown
    disc: str
    console: str = 'PS1'

    @property
    def base(self):
        return self.layout.base

    @property
    def code(self):
        return self.serial or self.title or 'PS1'

    def regions(self):
        return (('ram', 0, self.ram_size, KSEG0),)

    def index_to_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        return KSEG0 + index

    def address_to_index(self, address, width):
        seg = address >> 29
        phys = address & 0x1FFFFFFF
        if seg not in (0, 4, 5) or phys + width > RAM_8MB:
            raise ValueError('Address must be inside PS1 main RAM (0x80000000-0x801FFFFF)')
        if address % width:
            raise ValueError('Address must be aligned to the value width')
        return phys & (self.ram_size - 1)          # 2 MiB RAM repeats through the first 8 MiB

    def host_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        return self.base + index


def _nonzero(read_fn, pid, start, size):
    for at in range(0, size, READ_CHUNK):
        n = min(READ_CHUNK, size - at)
        if read_fn(pid, start + at, n) != _ZERO[:n]:
            return True
    return False


def _disc_file(pid):
    best = ''
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            target = os.readlink(f'/proc/{pid}/fd/{fd}')
            low = target.lower()
            if DISC_EXT.search(target) and 'shader' not in low and '/cache/' not in low:
                if not best or target.lower().endswith(('.cue', '.chd', '.pbp')):
                    best = target
    except OSError:
        pass
    return best


def _title_from(disc):
    if not disc:
        return ''
    stem = os.path.splitext(os.path.basename(disc))[0]
    return re.sub(r'\s*\(Track \d+\)\s*$', '', stem).strip()      # multi-bin cue sheets: "Game (Track 1).bin"


def same_session(old, new):
    """Is `new` still the game a scan session was made for?

    identity = (serial, title, pid, process start, RAM base, RAM size). The title falls back to the serial and
    the serial is read from guest RAM, so both can flicker while the game runs (disc handle closed for a moment, the
    boot string overwritten). Only the stable parts decide; a serial counts only when both sides have one.
    """
    if not old or not new:
        return False
    if tuple(old[2:]) != tuple(new[2:]):
        return False
    return not (old[0] and new[0] and old[0] != new[0])


def locate_instance(pid, read_fn=read_process, maps_fn=None, disc_fn=None):
    layout = find_layout((maps_fn or _parse_maps)(pid))
    bios = struct.unpack('<2I', read_fn(pid, layout.bios, 8))
    if bios != BIOS_RESET:
        raise DuckError('DuckStation is running but its BIOS is not loaded yet (no game started).')
    head = read_fn(pid, layout.base, 0xD0)
    w = struct.unpack('<3I', head[0xA0:0xAC])
    if not (w[0] == 0x3C080000 and (w[1] & 0xFFFF0000) == 0x25080000 and w[2] == 0x01000008):
        raise DuckError('DuckStation is open but no PS1 game has booted yet. Start a game (past the BIOS logo).')
    size = RAM_8MB if _nonzero(read_fn, pid, layout.base + RAM_2MB, RAM_8MB - RAM_2MB) else RAM_2MB
    low = b''.join(read_fn(pid, layout.base + at, READ_CHUNK) for at in range(0, RAM_2MB, READ_CHUNK))
    match = SERIAL.search(low)
    disc = (disc_fn or _disc_file)(pid)
    return Instance(pid, layout, size, match.group(1).decode() if match else '', _title_from(disc), disc)


def running_duckstation(extra_names=(), maps_fn=None):
    """[(pid, start_time)] of processes that look like DuckStation AND own its memory object (wrappers are skipped)."""
    needles = tuple(n.lower() for n in EXE_NAMES + tuple(extra_names))
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            with open(f'/proc/{pid}/cmdline', 'rb') as stream:
                text = stream.read().replace(b'\0', b' ').decode('utf-8', 'replace').lower()
            with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
                text += ' ' + stream.read().strip().lower()
            try:
                text += ' ' + os.readlink(f'/proc/{pid}/exe').lower()
            except OSError:
                pass
            if not any(n in text for n in needles):
                continue
            find_layout((maps_fn or _parse_maps)(pid))
            found.append((pid, start_time(pid)))
        except (OSError, ValueError, PermissionError, DuckError):
            continue
    return found


def running_duckstation_details(extra_names=()):
    out = []
    for pid, started in running_duckstation(extra_names):
        try:
            with open(f'/proc/{pid}/cmdline', 'rb') as stream:
                name = os.path.basename(stream.read().split(b'\0')[0].decode('utf-8', 'replace')) or 'DuckStation'
        except OSError:
            name = 'DuckStation'
        out.append({'pid': pid, 'start': started, 'name': name})
    return out


# ------------------------------------------------------------------ bridge
class DuckBridge:
    transport = 'Native DuckStation (shared guest RAM)'

    def __init__(self, selected=None, extra_names=(), read_fn=read_process, write_fn=write_process):
        self.selected, self.extra_names = selected, tuple(extra_names)
        self.read_fn, self.write_fn = read_fn, write_fn
        self.instance = None
        self.note = ''

    def __enter__(self):
        games = running_duckstation(self.extra_names)
        if not games:
            raise DirectUnavailable('No DuckStation process detected')
        if self.selected is not None:
            if self.selected not in games:
                raise DirectUnavailable('Selected DuckStation process exited or restarted. Refresh the process list.')
            candidates = [self.selected]
        else:
            candidates = games
        bound, reasons = [], []
        for pid, started in candidates:
            try:
                bound.append((locate_instance(pid, self.read_fn), started))
            except (DuckError, DirectUnavailable, OSError) as exc:
                reasons.append(str(exc))
        if not bound:
            raise DuckError(reasons[0] if len(reasons) == 1 else
                            'DuckStation is running but no game RAM was found. Start a game first.')
        if len(bound) > 1:
            raise DuckError('Several DuckStation games are running; select one in the process list.')
        self.instance, self.started = bound[0]
        return self

    def __exit__(self, *_):
        return False

    def identity(self):
        inst = self.instance
        now = locate_instance(inst.pid, self.read_fn)
        if now.layout.base != inst.base or now.ram_size != inst.ram_size:
            raise DuckError('DuckStation memory changed; reconnect.')
        return (now.code, now.title or now.code, inst.pid, self.started, inst.base, now.ram_size)

    def game_info(self):
        return {'name': self.instance.title or self.instance.serial, 'product_code': self.instance.serial}

    def snapshot(self):
        inst = self.instance
        data = bytearray()
        for at in range(0, inst.ram_size, READ_CHUNK):
            data += self.read_fn(inst.pid, inst.base + at, min(READ_CHUNK, inst.ram_size - at))
        if len(data) != inst.ram_size:
            raise DuckError('Incomplete PS1 RAM snapshot')
        return bytes(data)

    def write(self, address, bits, value):
        inst = self.instance
        width = bits // 8
        index = inst.address_to_index(address, width)
        data = value.to_bytes(width, 'little')
        self.note = ''
        pages = {index // PAGE, (index + width - 1) // PAGE}
        try:
            code_pages = find_layout(_parse_maps(inst.pid)).code_pages
        except (DuckError, OSError):
            code_pages = frozenset()
        if pages & code_pages:
            self.note = ('This address is on a page DuckStation has translated as code. If it is an instruction, the '
                         'change may not take effect until DuckStation retranslates it.')
        host = inst.host_address(index)
        self.write_fn(inst.pid, host, data)
        if self.read_fn(inst.pid, host, width) != data:
            raise DuckError('DuckStation did not keep the edited value (the game overwrote it immediately).')


class RamPeeker:
    """Read PS1 RAM straight from the emulator process (no pause), caching the located instance."""

    def __init__(self, scanner):
        self.scanner = scanner
        self._cache = None

    def reset(self):
        self._cache = None

    def __call__(self, address, length):
        selected = self.scanner.selected
        if not selected:
            return None
        pid = selected[0]
        try:
            if self._cache is None or self._cache[0] != selected:
                self._cache = (selected, locate_instance(pid, self.scanner.read_fn))
            inst = self._cache[1]
            data = self.scanner.read_fn(pid, inst.host_address(inst.address_to_index(address, 1)), length)
            return bytes(data) if len(data) == length else None
        except (DuckError, DirectUnavailable, OSError, ValueError):
            self._cache = None
            return None

    def _located(self):
        selected = self.scanner.selected
        if not selected:
            return None
        pid = selected[0]
        if self._cache is None or self._cache[0] != selected:
            self._cache = (selected, locate_instance(pid, self.scanner.read_fn))
        return self._cache[1]

    def translated(self, address):
        """Has DuckStation write-protected (translated) the RAM page holding `address`?

        True/False when that is known; None when it cannot be told - no page of this process is protected at all,
        which means a CPU mode without page protection (or nothing translated yet), so a direct write is not safe.
        """
        try:
            inst = self._located()
            if inst is None:
                return None
            pages = find_layout(_parse_maps(inst.pid)).code_pages
        except (DuckError, DirectUnavailable, OSError, ValueError):
            self._cache = None
            return None
        if not pages:
            return None
        return inst.address_to_index(address, 1) // PAGE in pages

    def poke(self, address, data):
        """Write guest RAM directly (no pause). Only safe on a page DuckStation has not translated."""
        try:
            inst = self._located()
            if inst is None:
                return False
            self.scanner.write_fn(inst.pid, inst.host_address(inst.address_to_index(address, 1)), bytes(data))
            return True
        except (DuckError, DirectUnavailable, OSError, ValueError):
            self._cache = None
            return False


def float_bits(text):
    """A typed number as the bits of a 32-bit float ('87', '87.5', '-1e3')."""
    try:
        number = float(str(text).strip().replace(',', '.'))
    except ValueError:
        raise ValueError('Enter a number') from None
    if number != number or abs(number) == float("inf"):
        raise ValueError('Value outside the float range')
    try:
        return struct.unpack('<I', struct.pack('<f', number))[0]
    except OverflowError:
        raise ValueError('Value outside the float range') from None


# ------------------------------------------------------------------ scanner
class DuckStation(MelonDS):
    """Same request contract as the other scanners; the scan engine is shared with MelonDS."""

    def _reset(self):
        self._slots = {}
        super()._reset()

    def _pair_scan(self, args, bridge, identity):
        """Two independent 32-bit exact searches on one immutable guest snapshot."""
        import array
        from concurrent.futures import ThreadPoolExecutor
        kind = args.get('kind', 'u32')
        if kind not in ('u32', 'f32'):
            raise ValueError('Choose u32 or f32')
        targets = [float_bits(args[k]) if kind == 'f32' else parse_int(args[k]) for k in ('A', 'B')]
        if any(not 0 <= v <= 0xffffffff for v in targets):
            raise ValueError('Value outside unsigned 32-bit range')
        budget = args.get('budget', 256)
        if budget not in (128, 256, 512):
            raise ValueError('Invalid slot budget')
        snapshot = bytes(bridge.snapshot())
        size = len(snapshot)
        if not size or size % 4 or size != bridge.instance.ram_size:
            raise ValueError('Incomplete RAM snapshot')
        if size * 2 > budget << 20:
            raise ValueError('Increase the snapshot budget to hold both baselines')
        def search(value):
            hits = array.array('I')
            for start in range(0, size, 256 * 1024):
                part = snapshot[start:start + 256 * 1024]
                matches = self.compare.find(part, part, 4, 'f32' if kind == 'f32' else 'int', 'exact', value)
                hits.extend(start + at for at in matches)
            return Session(identity, 4, hits, snapshot, 1, None, None, 'exact', floating=kind == 'f32')
        with ThreadPoolExecutor(max_workers=2) as workers:
            a, b = workers.map(search, targets)
        import sys
        if sum(sys.getsizeof(s.previous) + sys.getsizeof(s.candidates) for s in (a, b)) > budget << 20:
            raise ValueError('Too many hits for this slot budget. Existing slots are unchanged.')
        if not same_session(identity, bridge.identity()):
            raise ValueError('Game changed during scan')
        self._slots = {'A': a, 'B': b}
        return {'slots': ['A', 'B'], 'counts': [len(a.candidates), len(b.candidates)]}

    def _history_action(self, action, args, bridge, inst, identity):
        import sys
        slots = self.__dict__.setdefault('_slots', {})
        slots_copy = {k: v for k, v in slots.items() if same_session(v.identity, identity)}
        self._slots = slots = slots_copy
        if action == 'history':
            return {'slots': sorted(slots), 'undo_depth': self.undo_depth()}
        slot = str(args.get('slot', ''))
        if slot not in ('A', 'B'):
            raise ValueError('Choose slot A or B')
        if action == 'checkpoint':
            current = self.session
            if not same_session(current.identity, identity) or current.candidates is None or current.xor_value is not None:
                raise ValueError('Save a numeric scan first')
            proposed = {**slots, slot: current}
            size = sum(sys.getsizeof(x.previous) + sys.getsizeof(x.candidates) for x in proposed.values())
            if size > int(args.get('budget', 256) if args.get('budget') in (128, 256, 512) else 256) << 20:
                raise ValueError('Snapshot budget exceeded. Refine further or increase the budget.')
            self._slots = proposed
            return {'slots': sorted(proposed)}
        if slot not in slots:
            raise ValueError('No snapshot for this game in that slot')
        # Check the transport before replacing the active session.
        memory = bridge.snapshot()
        saved = slots[slot]
        if len(memory) != len(saved.previous):
            raise ValueError('RAM size changed. Start again.')
        self.__dict__['_session'] = saved
        self.__dict__['_undo_stack'] = []
        return {**self._rows(inst, memory), 'undo_depth': 0, 'auto': saved.auto}

    _console = 'PS1'
    FLOATS = False                    # alpha.72: PS2 / Xbox scan 32-bit floats too (PS1 has no FPU)
    _bridge_class = DuckBridge
    _game_label = 'DuckStation'

    @staticmethod
    def _running(extra):
        return running_duckstation(extra)

    @staticmethod
    def _running_details(extra):
        return running_duckstation_details(extra)

    def _peek_game(self, pid):
        try:
            inst = locate_instance(pid, self.read_fn)
        except (DuckError, DirectUnavailable, OSError):
            return None
        return {'name': inst.title or inst.serial, 'product_code': inst.serial, 'source': 'duckstation',
                'console': 'PS1'}

    def _diagnostics(self, bridge, memory, native_check=True):
        inst = bridge.instance
        if len(memory) != inst.ram_size:
            raise DuckError('Incomplete guest RAM; no scan attempted')
        text = (f'PS1 RAM {inst.ram_size // 1024} KiB; nonzero {inst.ram_size - memory.count(0)}; BIOS reset vector '
                f'and kernel stub verified; serial {inst.serial or "unknown"}')
        if native_check:
            probe = next((i for i in range(0x1000, len(memory) - 3, 4) if any(memory[i:i + 4])), None)
            if probe is not None:
                value = int.from_bytes(memory[probe:probe + 4], 'little')
                if probe not in self._filter('exact', None, memory, 4, value, range(0, len(memory), 4)):
                    raise DuckError('Native self-test failed: a known RAM value was not found')
                text += '; native self-test passed'
        return text

    def _perform(self, action, args):
        with self.lock:
            if action == 'new_scan' and self.FLOATS:
                self.session = Session()
                return {'count': 0, 'rows': []}
            if action == 'reset':
                self._reset()
                return {'count': 0, 'rows': [], 'round': 0, 'page': 1, 'pages': 1}
            if action == 'processes':
                return {'processes': [{'pid': p['pid'], 'name': p['name'], 'game': self._peek_game(p['pid'])}
                                      for p in self._running_details(self.extra_names)],
                        'selected': self.selected[0] if self.selected else 0}
            if action == 'select-process':
                pid = int(args.get('pid', 0))
                if pid < 0:
                    raise ValueError('Invalid emulator PID')
                selected = None
                if pid:
                    matches = [e for e in self._running(self.extra_names) if e[0] == pid]
                    if not matches:
                        raise DuckError(f'Selected {self._game_label} process is no longer running. Refresh.')
                    selected = matches[0]
                if selected != self.selected:
                    self.selected = selected
                    self._reset()
                return {'selected': pid, 'count': 0, 'rows': [], 'round': 0, 'page': 1, 'pages': 1}
            with self._bridge_class(self.selected, self.extra_names, self.read_fn, self.write_fn) as bridge:
                inst = bridge.instance
                identity = bridge.identity()
                if action == 'poke':   # 0.9.4-alpha.73: the value keeper (Freeze / saved values), no scan needed
                    bridge.write(parse_int(args['address']), int(args['bits']), int(args['value']))
                    return {'written': True, 'game': identity[1], 'code': identity[0]}
                if self.session.identity and not same_session(self.session.identity, identity):
                    self._reset()
                    if action not in ('status', 'first'):
                        raise DuckError(f'{self._console} game changed. Start a new scan.')
                ses = self.session
                if action == 'status':
                    info = bridge.game_info()
                    return {'connected': True, 'game': identity[1], 'code': identity[0],
                            'transport': bridge.transport, 'console': self._console,
                            'rom_title': info['name'], 'rom_code': info['product_code'],
                            'rom_version': info.get('version'),
                            'ram_mib': inst.ram_size // (1 << 20), 'disc': getattr(inst, 'disc', ''),
                            'count': len(ses.candidates) if ses.candidates is not None else 0,
                            'round': ses.round, 'mode': ses.scan_mode, 'bits': ses.width * 8}
                if self.FLOATS and action == 'pair_scan':
                    return self._pair_scan(args, bridge, identity)
                if self.FLOATS and action in ('checkpoint', 'restore', 'history'):
                    return self._history_action(action, args, bridge, inst, identity)
                if action == 'edit':
                    if not same_session(ses.identity, identity):
                        raise DuckError('Start a scan before editing')
                    addr = parse_int(args['address'])
                    bits = int(args.get('bits', ses.width * 8))
                    if bits != ses.width * 8 and not (ses.auto and bits in (8, 16, 32)):
                        raise ValueError('Value type changed. Start a new scan.')
                    if (args.get('float') or ses.floating) and bits == 32:
                        value = float_bits(args['value'])
                    else:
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
                    result = {'address': f'0x{addr:08X}', 'verified': True,
                              'value': format_f32(value)
                              if (args.get('float') or ses.floating) and bits == 32 else value}
                    if bridge.note:
                        result['note'] = bridge.note
                    return result
                if action == 'diagnose':
                    return {'diagnostics': self._diagnostics(bridge, bridge.snapshot())}
                if action == 'page':
                    if not same_session(ses.identity, identity) or ses.candidates is None:
                        raise DuckError('Start a new scan first')
                    return self._preview_page(inst, bridge, args)
                if action == 'undo':
                    if not same_session(ses.identity, identity):
                        raise DuckError('Start a new scan first')
                    self._undo_session()
                    return {**self._rows(inst, bridge.snapshot()), 'undo_depth': self.undo_depth()}
                if action not in ('first', 'next'):
                    raise ValueError('Unknown DuckStation operation')
                return self._scan(bridge, inst, identity, action, args)

    def _scan(self, bridge, inst, identity, action, args):
        import array
        ses = self.session
        bits = int(args.get('bits', 8))
        if bits == autoscan.AUTO_BITS:
            return self._scan_auto(bridge, inst, identity, same_session(ses.identity, identity), action, args)
        if bits not in WIDTHS:
            raise ValueError('Use 8, 16 or 32 bits')
        width = bits // 8
        floating = bool(args.get('float'))
        if floating and (not self.FLOATS or bits != 32):
            raise ValueError(f'{self._console} scans support floats as 32-bit only' if self.FLOATS
                             else f'{self._console} scans whole numbers only')
        mode = str(args.get('mode', 'exact'))
        if floating and mode in ('xor', 'xor-money'):
            raise ValueError('XOR works with whole numbers. Pick 8, 16 or 32-bit.')
        if mode not in (('exact', 'unknown', 'xor', 'xor-money') if action == 'first'
                        else ('exact', 'changed', 'unchanged', 'increased', 'decreased', 'xor', 'xor-money')):
            raise ValueError('Unsupported scan mode')
        value = 0
        comparison = args.get('comparison')
        if comparison:
            if not self.FLOATS or mode != 'exact':
                raise ValueError('Choose a numeric scan for this comparison')
        elif mode == 'exact' and floating:
            value = float_bits(args.get('value', ''))
        elif mode in ('exact', 'xor', 'xor-money'):
            value = parse_int(args.get('value', ''))
            if not 0 <= value < 1 << bits:
                raise ValueError(f'Value outside unsigned {bits}-bit range')
        if action == 'next' and (ses.candidates is None or not same_session(ses.identity, identity)):
            raise ValueError('Run a first scan before refining')
        if action == 'next' and (width != ses.width or ses.auto or floating != ses.floating):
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
            return {'count': 0, 'page': 1, 'pages': 1, 'rows': [], 'round': 1, 'bits': bits, 'game': identity[1],
                    'mode': mode, 'awaiting': True, 'diagnostics': diagnostics,
                    'hint': 'XOR snapshot saved. Change the in-game value, enter the new amount, then Next scan.'}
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
            self.session = Session(identity, width, array.array('I', keys.keys()), snapshot, ses.round + 1, value, keys, mode)
        else:
            if comparison:
                from malory_numeric import match
                first = action == 'first'
                positions = match(snapshot, None if first else ses.previous, every if first else ses.candidates,
                                  width, floating, args)
                round_no, scan_mode = (1, mode) if first else (ses.round + 1, ses.scan_mode)
            elif action == 'first':
                positions = (self._filter('exact', None, snapshot, width, value, every, floating) if mode == 'exact'
                             else every)
                round_no, scan_mode = 1, mode
            else:
                positions = self._filter(mode, ses.previous, snapshot, width, value, ses.candidates, floating)
                round_no, scan_mode = ses.round + 1, ses.scan_mode
            self.session = Session(identity, width, positions, snapshot, round_no, None, None, scan_mode,
                                   floating=floating)
        result = self._rows(inst, snapshot)
        result['diagnostics'] = diagnostics
        if not len(self.session.candidates):
            if mode in ('xor', 'xor-money'):
                result['hint'] = 'No XOR candidates. Check the width and avoid loading save states between scans.'
            elif action == 'next':
                result['hint'] = 'No matches. Undo the last scan and try a different comparison.'
            elif comparison:
                result['hint'] = 'No matches. Try a wider range or Unknown.'
            elif floating:
                result['hint'] = 'No exact float match. Try Unknown, then Decreased or Increased.'
            else:
                result['hint'] = f'No matches in {self._console} RAM. Try Unknown or another width.' + (
                    ' Try f32 for decimals.' if self.FLOATS else '')
        return result

    def request(self, action, args=None):
        try:
            return {'ok': True, 'result': self._perform(action, args if isinstance(args, dict) else {})}
        except (DuckError, ValueError, KeyError, TypeError, OSError, DirectUnavailable) as exc:
            return {'ok': False, 'error': str(exc)}
