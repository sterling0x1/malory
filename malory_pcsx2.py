"""Malory PCSX2 adapter (Sony PlayStation 2, Emotion Engine). GPL-3.0-or-later.

Works with a stock PCSX2 (AppImage, Flatpak or distro build). Nothing is injected and no custom build is needed:

  * PINE (PCSX2 Settings > Advanced > PINE) gives the game serial, title and CRC and a trusted copy of guest RAM.
  * The 32 MiB EE RAM is then located inside the PCSX2 process by matching what PINE reads, so scans and the
    debugger read it directly (fast) with process_vm_readv. Every host mapping that holds the same RAM is kept
    (PCSX2 maps it more than once); the debugger learns which one the CPU uses.
  * The EE register file (``cpuRegs``) is located by shape: r0 is 16 zero bytes and COP0 PRId holds the R5900
    processor id 0x2E20. Layout below is PCSX2 2.x (pcsx2/R5900.h); if a future build changes it the search fails
    closed and the debugger says so instead of showing wrong registers.

NOT verified on a real PCSX2: the cpuRegs layout and PRId value are from the PCSX2 source as recalled, the PINE
framing from the protocol description. tests/fixtures/ps2/fake_pcsx2.c models both.
"""
from __future__ import annotations

import os
import struct
import threading
import time
from dataclasses import dataclass

from malory_duckstation import DuckError, DuckStation, same_session  # noqa: F401  (scan engine shared)
from malory_melonds import WIDTHS  # noqa: F401
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_pine import PineClient, PineError, PineUnavailable

EE_RAM_SIZE = 0x2000000            # 32 MiB
READ_CHUNK = 1 << 20
EXE_NEEDLES = ('pcsx2',)
# cpuRegisters (PCSX2 2.x): GPR[32] x 128 bit, HI, LO (128 bit), CP0[32] x 32 bit, sa, IsDelaySlot, pc, code
GPR_OFF, HI_OFF, LO_OFF, CP0_OFF = 0, 512, 528, 544
SA_OFF, DELAY_OFF, PC_OFF, CODE_OFF = 672, 676, 680, 684
REGS_SIZE = 688
PRID_OFF = CP0_OFF + 15 * 4
PRID_FAMILY = 0x2E                 # R5900 implementation number (PRId 0x2E20 on retail PCSX2)
STATUS_IDX, BADVADDR_IDX, CAUSE_IDX, EPC_IDX = 12, 8, 13, 14
REG_SEARCH_BUDGET = 384 << 20
RAM_SEARCH_BUDGET = 1 << 31
ANCHORS = (0x00100000, 0x00200000, 0x00300000, 0x00180000, 0x00400000, 0x00800000, 0x00080000)
SAMPLES = tuple(0x00100000 + i * 0x7A120 for i in range(48))
# alpha.70: spread over all 32 MiB, including heap / stack areas that change while the game runs, so a stale full copy
# of the RAM (a save-state or backup buffer) scores lower than the live RAM and is never chosen
LIVE_SAMPLES = tuple(0x00010000 + i * 0x3F7F0 for i in range(128))


class Pcsx2Error(DuckError):
    pass


# ------------------------------------------------------------------ guest addresses
def ee_offset(address, width=1):
    """Offset in EE main RAM for a guest address (cached, uncached and kernel mirrors), else None."""
    address &= 0xFFFFFFFF
    top = address >> 28
    if top in (0x0, 0x2, 0x3):
        phys = address & 0x0FFFFFFF
    elif address >> 29 in (4, 5):
        phys = address & 0x1FFFFFFF
    else:
        return None
    return phys if phys + width <= EE_RAM_SIZE else None


# ------------------------------------------------------------------ process discovery
def _maps(pid):
    rows = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            rows.append((start, end, parts[1], int(parts[2], 16), parts[5].strip() if len(parts) > 5 else ''))
    return rows


def _maps_full(pid):
    """(start, end, perms, offset, inode, name) for every mapping row."""
    rows = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            try:
                inode = int(parts[4])
            except ValueError:
                inode = 0
            rows.append((start, end, parts[1], int(parts[2], 16), inode, parts[5].strip() if len(parts) > 5 else ''))
    return rows


def ram_views(pid, base, maps_fn=_maps_full):
    """Every host mapping of the EE RAM that ``base`` belongs to: [(delta, [(lo, hi), ...])], host = delta + phys.

    PCSX2 keeps guest memory in one shared memory file. Besides the main view it maps single pages of that file into
    its 4 GiB fastmem area at fastmem_base + guest address (once per mirror). Those rows are often page sized and
    split by protection, so they are found through the file (same inode and name), not by size. First entry: the
    view that holds ``base``; then the views covering the most RAM."""
    rows = maps_fn(pid)
    owner = next((r for r in rows if r[0] <= base < r[1]), None)
    if owner is None or not owner[4]:
        return [(base, [(0, EE_RAM_SIZE)])]
    file_main = owner[3] + (base - owner[0])
    views = {}
    for start, end, perms, offset, inode, name in rows:
        if inode != owner[4] or name != owner[5] or not perms.startswith('r'):
            continue
        lo, hi = max(offset, file_main), min(offset + (end - start), file_main + EE_RAM_SIZE)
        if lo >= hi:
            continue
        views.setdefault(start - offset + file_main, []).append((lo - file_main, hi - file_main))
    out = []
    for delta, ranges in views.items():
        merged = []
        for lo, hi in sorted(ranges):
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        out.append((delta, merged))
    covered = lambda view: sum(hi - lo for lo, hi in view[1])
    out.sort(key=lambda view: (view[0] != base, -covered(view), view[0]))
    return out or [(base, [(0, EE_RAM_SIZE)])]


def full_view(views):
    """Delta of a view that maps all 32 MiB contiguously (used for whole-RAM reads), else the first view."""
    for delta, ranges in views:
        if ranges and ranges[0][0] == 0 and ranges[0][1] >= EE_RAM_SIZE:
            return delta
    return views[0][0]


def view_hosts(views, phys, length):
    """Host addresses of guest RAM offset ``phys`` in every view that maps all ``length`` bytes."""
    out = []
    for delta, ranges in views:
        if any(lo <= phys and phys + length <= hi for lo, hi in ranges):
            out.append(delta + phys)
    return out


def _exe(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def running_pcsx2(extra_names=()):
    """[(pid, start)] of PCSX2 emulator processes (wrappers such as AppRun are skipped: the exe must match)."""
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
        if any(n in exe for n in needles) or (comm.startswith('pcsx2') and exe not in ('bash', 'sh', 'apprun')):
            try:
                found.append((pid, start_time(pid)))
            except (OSError, DirectUnavailable):
                continue
    return found


def running_pcsx2_details(extra_names=()):
    out = []
    for pid, started in running_pcsx2(extra_names):
        out.append({'pid': pid, 'start': started, 'name': os.path.basename(_exe(pid)) or 'PCSX2'})
    return out


def packaging(pid):
    exe = _exe(pid)
    if exe.startswith('/app/'):
        return 'Flatpak'
    if '/.mount_' in exe or '/tmp/.mount' in exe:
        return 'AppImage'
    return 'native'


def read_big(pid, address, length, read_fn=read_process):
    """Read any length in READ_CHUNK pieces (the process reader refuses more than 1 MiB per call)."""
    out = bytearray()
    for at in range(0, length, READ_CHUNK):
        out += read_fn(pid, address + at, min(READ_CHUNK, length - at))
    return bytes(out)


# ------------------------------------------------------------------ RAM location
def _runs(rows):
    """Merge address-contiguous rows (PCSX2 write-protects code pages, splitting one mapping into many rows)."""
    runs = []
    for start, end, perms, offset, name in sorted(rows):
        if not perms.startswith('r'):
            continue
        if runs and runs[-1][1] == start and runs[-1][3] == name and (
                not name or runs[-1][4] + (start - runs[-1][0]) == offset):
            runs[-1] = (runs[-1][0], end, runs[-1][2] + [perms], name, runs[-1][4])
        else:
            runs.append((start, end, [perms], name, offset))
    return [run[:4] for run in runs]


def _guest_block(pine, address, length):
    return pine.read_bytes(address, length)


def _anchor(pine):
    for address in ANCHORS:
        try:
            block = _guest_block(pine, address, 256)
        except PineError:
            continue
        if len(set(block)) >= 24:
            return address, block
    raise Pcsx2Error('PINE answered, but EE RAM looks empty. Start a game (past the BIOS screens) and try again.')


def _verify_base(pid, base, pine, read_fn):
    good = total = 0
    for address in SAMPLES:
        try:
            expected = _guest_block(pine, address, 8)
            actual = read_fn(pid, base + address, 8)
        except (PineError, OSError, DirectUnavailable):
            continue
        total += 1
        good += expected == actual
    return total >= 16 and good >= total - max(4, total // 6), good, total


def _live_score(pid, base, pine, read_fn):
    """How many of LIVE_SAMPLES match PCSX2 right now (read back to back, so changing bytes rarely differ)."""
    good = 0
    for address in LIVE_SAMPLES:
        try:
            expected = _guest_block(pine, address, 16)
            actual = read_fn(pid, base + address, 16)
        except (PineError, OSError, DirectUnavailable):
            continue
        good += expected == actual
    return good


def locate_ram(pid, pine, read_fn=read_process, maps_fn=_maps):
    """Host addresses of every mapping holding the EE RAM PINE reports (best first). Raises Pcsx2Error."""
    anchor, block = _anchor(pine)
    runs = [r for r in _runs(maps_fn(pid)) if r[1] - r[0] >= EE_RAM_SIZE]
    hits = []
    for start, end, _perms, _name in runs:
        try:
            if read_fn(pid, start + anchor, len(block)) == block:
                hits.append(start)
        except (OSError, DirectUnavailable):
            continue
    if not hits:                                    # RAM inside a larger reservation: search for the anchor block
        budget = RAM_SEARCH_BUDGET
        for start, end, _perms, _name in runs:
            at = start
            while at < end and budget > 0:
                size = min(4 << 20, end - at)
                try:
                    data = read_big(pid, at, min(size + len(block), end - at), read_fn)
                except (OSError, DirectUnavailable):
                    at += size
                    continue
                budget -= size
                pos = data.find(block)
                while pos >= 0:
                    base = at + pos - anchor
                    if start <= base and base + EE_RAM_SIZE <= end:
                        hits.append(base)
                    pos = data.find(block, pos + 1)
                at += size
    verified = []
    for base in dict.fromkeys(hits):
        ok, _good, _total = _verify_base(pid, base, pine, read_fn)
        if ok:
            verified.append(base)
    if len(verified) > 1:                           # the live RAM first: it matches PCSX2 now, everywhere
        rows = maps_fn(pid)

        def shared(base):
            row = next((r for r in rows if r[0] <= base < r[1]), None)
            return bool(row and row[4] and not row[4].startswith('['))
        score = {base: _live_score(pid, base, pine, read_fn) for base in verified}
        verified.sort(key=lambda base: (-score[base], not shared(base)))
    if not verified:
        raise Pcsx2Error('PCSX2 is running and PINE works, but its EE RAM could not be found in the process. '
                         'Malory does not guess; please report your PCSX2 version.')
    return verified


# ------------------------------------------------------------------ register file
def parse_regs(raw):
    gpr = [struct.unpack_from('<Q', raw, GPR_OFF + 16 * i)[0] for i in range(32)]
    cp0 = list(struct.unpack_from('<32I', raw, CP0_OFF))
    sa, delay, pc, code = struct.unpack_from('<4I', raw, SA_OFF)
    return {'gpr': gpr, 'hi': struct.unpack_from('<Q', raw, HI_OFF)[0], 'lo': struct.unpack_from('<Q', raw, LO_OFF)[0],
            'cp0': cp0, 'sa': sa, 'delay': delay, 'pc': pc, 'code': code}


def _pc_credible(pc):
    return pc % 4 == 0 and (ee_offset(pc, 4) is not None or 0x1FC00000 <= pc < 0x20000000
                            or 0x9FC00000 <= pc < 0xA0000000 or 0xBFC00000 <= pc < 0xC0000000)


def regs_credible(raw):
    if len(raw) < REGS_SIZE or raw[:16] != bytes(16):
        return False
    regs = parse_regs(raw)
    return ((regs['cp0'][15] >> 8) & 0xFF == PRID_FAMILY and regs['delay'] in (0, 1) and regs['sa'] < 256
            and _pc_credible(regs['pc']))


def _reg_search_rows(pid, maps_fn):
    rows = maps_fn(pid)
    exe = _exe(pid)
    out, after_exe = [], False
    for start, end, perms, _offset, name in rows:
        if 'rw' not in perms[:2] or perms[3] != 'p':
            after_exe = False if name and name != exe else after_exe
            continue
        if exe and name == exe:
            out.append((0, start, end))
            after_exe = True
        elif not name and after_exe:
            out.append((1, start, end))         # .bss right after the executable's data segment
            after_exe = False
        elif not name or name.startswith('['):
            if end - start <= 64 << 20 and name not in ('[stack]', '[vvar]', '[vsyscall]'):
                out.append((2, start, end))
    return [(s, e) for _rank, s, e in sorted(out)]


def _prid_hits(data, at, start, pid, read_fn):
    """Register-file candidates in one block read from host address ``at`` (PRId sits at +604 in a 16-byte
    aligned struct, so its address is 12 mod 16)."""
    out = []
    for pos in range((12 - at) % 16, len(data) - 3, 16):
        if data[pos + 1] != PRID_FAMILY or data[pos] & 0xF0 not in (0x10, 0x20, 0x30, 0x40) or data[pos + 2:pos + 4] != b'\0\0':
            continue
        base = at + pos - PRID_OFF
        if base < start:
            continue
        if pos - PRID_OFF >= 0 and pos - PRID_OFF + REGS_SIZE <= len(data):
            raw = data[pos - PRID_OFF:pos - PRID_OFF + REGS_SIZE]
        else:
            try:
                raw = read_fn(pid, base, REGS_SIZE)
            except (OSError, DirectUnavailable):
                continue
        if regs_credible(raw):
            out.append(base)
    return out


def locate_regs(pid, read_fn=read_process, maps_fn=_maps):
    """Host address of PCSX2's EE register file. Raises Pcsx2Error."""
    found, budget = [], REG_SEARCH_BUDGET
    for start, end in _reg_search_rows(pid, maps_fn):
        at = start
        while at < end and budget > 0:
            size = min(READ_CHUNK, end - at)        # the process reader refuses more than 1 MiB per call
            budget -= size
            try:
                found.extend(_prid_hits(read_fn(pid, at, size), at, start, pid, read_fn))
            except (OSError, DirectUnavailable):
                pass
            at += size
        if budget <= 0:
            break
    if not found:
        raise Pcsx2Error('The EE registers were not found in PCSX2 (this PCSX2 version may lay them out '
                         'differently). Scanning and patching still work; the debugger cannot show registers.')
    if len(found) == 1:
        return found[0]
    moving = []
    for base in found:
        try:
            a = parse_regs(read_fn(pid, base, REGS_SIZE))['pc']
            time.sleep(0.02)
            b = parse_regs(read_fn(pid, base, REGS_SIZE))['pc']
        except (OSError, DirectUnavailable):
            continue
        if a != b:
            moving.append(base)
    if len(moving) == 1:
        return moving[0]
    return found[0]


# ------------------------------------------------------------------ instance
@dataclass(frozen=True)
class Instance:
    pid: int
    started: int
    bases: tuple            # host addresses of EE RAM mappings (all hold the same bytes)
    serial: str
    title: str
    crc: str
    version: str
    socket_path: str
    views: tuple = ()           # ((delta, ((lo, hi), ...)), ...): every host view of EE RAM, see ram_views()
    ram_size: int = EE_RAM_SIZE
    console: str = 'PS2'
    game_version: str = ''      # PINE MsgGameVersion: recorded with saved patches (alpha.54)

    @property
    def base(self):
        return self.bases[0]

    @property
    def code(self):
        return self.serial or self.title or 'PS2'

    def regions(self):
        return (('ram', 0, self.ram_size, 0),)

    def index_to_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        return index

    def address_to_index(self, address, width):
        offset = ee_offset(address, width)
        if offset is None:
            raise ValueError('Address must be inside PS2 main RAM (0x00000000-0x01FFFFFF)')
        if address % width:
            raise ValueError('Address must be aligned to the value width')
        return offset

    def host_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        return self.base + index


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def _identity(pine):
    def safe(fn):
        try:
            return fn()
        except PineError:
            return ''
    return safe(pine.game_id), safe(pine.title), safe(pine.uuid), safe(pine.version)


def locate_instance(pid, read_fn=read_process, pine=None, maps_fn=_maps):
    """Find (and cache) the EE RAM of one PCSX2 process. Opens its own PINE connection when none is given."""
    own = pine is None
    if own:
        pine = PineClient.for_pid(pid)
    try:
        started = start_time(pid)
        serial, title, crc, version = _identity(pine)
        with _CACHE_LOCK:
            cached = _CACHE.get(pid)
        if cached and cached.started == started and cached.serial == serial and cached.crc == crc:
            ok, _g, _t = _verify_base(pid, cached.base, pine, read_fn)
            if ok:
                return cached
        found = locate_ram(pid, pine, read_fn, maps_fn)
        try:
            views = ram_views(pid, found[0])
        except OSError:
            views = [(b, [(0, EE_RAM_SIZE)]) for b in found]
        for extra in found[1:]:                     # another full copy outside the RAM file: keep it as a view too
            if all(delta != extra for delta, _ranges in views):
                views.append((extra, [(0, EE_RAM_SIZE)]))
        primary = full_view(views)
        views.sort(key=lambda view: view[0] != primary)
        bases = tuple(delta for delta, _ranges in views)
        try:
            game_version = pine.game_version()
        except (PineError, AttributeError):
            game_version = ''
        inst = Instance(pid, started, bases, serial, title, crc, version, pine.path,
                        tuple((delta, tuple(ranges)) for delta, ranges in views), game_version=game_version or '')
        with _CACHE_LOCK:
            _CACHE[pid] = inst
        return inst
    finally:
        if own:
            pine.close()


def forget(pid):
    with _CACHE_LOCK:
        _CACHE.pop(pid, None)


# ------------------------------------------------------------------ bridge + scanner
class Pcsx2Bridge:
    transport = 'PCSX2 (PINE + shared EE RAM)'

    def __init__(self, selected=None, extra_names=(), read_fn=read_process, write_fn=write_process):
        self.selected, self.extra_names = selected, tuple(extra_names)
        self.read_fn, self.write_fn = read_fn, write_fn
        self.instance = None
        self.note = ''

    def __enter__(self):
        games = running_pcsx2(self.extra_names)
        if not games:
            raise DirectUnavailable('No PCSX2 process detected')
        if self.selected is not None:
            if self.selected not in games:
                raise DirectUnavailable('Selected PCSX2 process exited or restarted. Refresh the process list.')
            candidates = [self.selected]
        else:
            candidates = games
        bound, reasons = [], []
        for pid, started in candidates:
            try:
                bound.append((locate_instance(pid, self.read_fn), started))
            except (DuckError, PineError, DirectUnavailable, OSError) as exc:
                reasons.append(str(exc))
        if not bound:
            raise Pcsx2Error(reasons[0] if len(reasons) == 1 else
                             'PCSX2 is running but no game RAM was found. Enable PINE and start a game.')
        if len(bound) > 1:
            raise Pcsx2Error('Several PCSX2 games are running; select one in the process list.')
        self.instance, self.started = bound[0]
        return self

    def __exit__(self, *_):
        return False

    def identity(self):
        inst = self.instance
        return (inst.code, inst.title or inst.code, inst.pid, self.started, inst.base, inst.ram_size, inst.crc)

    def game_info(self):
        return {'name': self.instance.title or self.instance.serial, 'product_code': self.instance.serial,
                'version': self.instance.game_version}

    def snapshot(self):
        inst = self.instance
        data = bytearray()
        for at in range(0, inst.ram_size, READ_CHUNK):
            data += self.read_fn(inst.pid, inst.base + at, min(READ_CHUNK, inst.ram_size - at))
        if len(data) != inst.ram_size:
            raise Pcsx2Error('Incomplete PS2 RAM snapshot')
        return bytes(data)

    def write(self, address, bits, value):
        """Through PINE first (PCSX2's own memory write, so recompiled code is invalidated); direct if PINE fails."""
        inst = self.instance
        width = bits // 8
        index = inst.address_to_index(address, width)
        data = value.to_bytes(width, 'little')
        self.note = ''
        host = inst.host_address(index)
        try:
            pine = PineClient(inst.socket_path)
            try:
                pine.write(index, width, value)
            finally:
                pine.close()
        except PineError:
            self.write_fn(inst.pid, host, data)
            self.note = 'Written directly (PINE did not answer).'
        if self.read_fn(inst.pid, host, width) != data:
            raise Pcsx2Error('PCSX2 did not keep the edited value (the game overwrote it immediately).')


class Pcsx2(DuckStation):
    """Same scan engine and request contract as DuckStation, over the PS2's 32 MiB EE RAM."""

    _console = 'PS2'
    FLOATS = True
    _bridge_class = Pcsx2Bridge
    _game_label = 'PCSX2'

    @staticmethod
    def _running(extra):
        return running_pcsx2(extra)

    @staticmethod
    def _running_details(extra):
        return running_pcsx2_details(extra)

    def _peek_game(self, pid):
        try:
            inst = locate_instance(pid, self.read_fn)
        except (DuckError, PineError, DirectUnavailable, OSError):
            return None
        return {'name': inst.title or inst.serial, 'product_code': inst.serial, 'source': 'pcsx2', 'console': 'PS2'}

    def _diagnostics(self, bridge, memory, native_check=True):
        inst = bridge.instance
        if len(memory) != inst.ram_size:
            raise Pcsx2Error('Incomplete guest RAM; no scan attempted')
        text = (f'PS2 EE RAM {inst.ram_size // (1 << 20)} MiB; nonzero {inst.ram_size - memory.count(0)}; matched '
                f'PINE in {len(inst.bases)} mapping(s); serial {inst.serial or "unknown"}; CRC {inst.crc or "unknown"}')
        if native_check:
            probe = next((i for i in range(0x100000, len(memory) - 3, 4) if any(memory[i:i + 4])), None)
            if probe is not None:
                value = int.from_bytes(memory[probe:probe + 4], 'little')
                if probe not in self._filter('exact', None, memory, 4, value, range(0, len(memory), 4)):
                    raise Pcsx2Error('Native self-test failed: a known RAM value was not found')
                text += '; native self-test passed'
        return text

    def request(self, action, args=None):
        try:
            return {'ok': True, 'result': self._perform(action, args if isinstance(args, dict) else {})}
        except (DuckError, PineError, ValueError, KeyError, TypeError, OSError, DirectUnavailable) as exc:
            return {'ok': False, 'error': str(exc)}


def probe(pid, read_fn=read_process):
    """Plain-language checks for the Debug tab: what works with this PCSX2, step by step."""
    steps = []

    def add(name, ok, detail):
        steps.append({'step': name, 'ok': ok, 'detail': detail})
        return ok

    add('PCSX2 process', True, f'PID {pid}, {packaging(pid)} build ({_exe(pid) or "path hidden"})')
    try:
        pine = PineClient.for_pid(pid)
    except PineUnavailable as exc:
        add('PINE', False, str(exc))
        return steps
    try:
        serial, title, crc, version = _identity(pine)
        try:
            status = pine.status()
        except PineError:
            status = 'unknown'
        add('PINE', True, f'{version or "PCSX2"}; game {serial or "?"} {title or ""} CRC {crc or "?"}; {status}')
        try:
            bases = locate_ram(pid, pine, read_fn)
            views = ram_views(pid, bases[0])
            parts = [f'0x{d:X} ({sum(h - l for l, h in r) >> 10} KiB)' for d, r in views[:6]]
            add('EE RAM', True, f'{len(views)} host view(s) of the RAM file: ' + ', '.join(parts)
                + (' …' if len(views) > 6 else ''))
        except (Pcsx2Error, OSError) as exc:
            add('EE RAM', False, str(exc))
    finally:
        pine.close()
    try:
        regs = locate_regs(pid, read_fn)
        info = parse_regs(read_fn(pid, regs, REGS_SIZE))
        add('EE registers', True, f'at 0x{regs:X}; pc 0x{info["pc"]:08X}; PRId 0x{info["cp0"][15]:04X}')
    except (Pcsx2Error, OSError, DirectUnavailable) as exc:
        add('EE registers', False, str(exc))
    return steps


def inspect_ee(pid, game_code, args):
    """Read a small EE page via PINE after the registry validates the bound game."""
    try:
        address = str(args.get('address', ''))
        length = int(args.get('length', 128))
        if not address.startswith('0x') or not 3 <= len(address) <= 10 or not 1 <= length <= 4096:
            raise ValueError('Enter a PS2 address and a page length of 1 to 4096 bytes')
        offset = ee_offset(int(address, 16), length)
        if offset is None:
            raise ValueError('Page must fit inside PS2 main RAM')
        client = PineClient.for_pid(pid)
        try:
            identity = client.game_id() or client.title()
            if not identity or identity != game_code:
                raise ValueError('PS2 game changed. Bind again in Find.')
            block = client.read_bytes(offset, length)
            if len(block) != length:
                raise ValueError('Incomplete PS2 page')
            return {'ok': True, 'result': {'address': address, 'length': length, 'bytes': list(block)}}
        finally:
            client.close()
    except (OSError, ValueError, TypeError, PineError, OverflowError) as exc:
        return {'ok': False, 'error': str(exc)}
