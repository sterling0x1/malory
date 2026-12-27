"""Original Xbox through xemu (0.9.5-alpha.4): Find, edits, Freeze and saved values on the Xbox's RAM.

xemu (QEMU) keeps the Xbox's 64 MiB (128 MiB on a debug-kit setup) of physical RAM as one block of its process
memory. Malory finds that block by the Xbox kernel it holds (a PE image at physical 0x10000, i.e. 0x80010000), reads it
natively, and talks in the game's own *virtual* addresses: like Windows NT, the Xbox kernel maps its page directory
into itself (entry 0x300 -> 0xC0000000), so Malory finds the page directory in RAM by that self-reference and walks it
(4 KiB and 4 MiB pages) to translate between virtual and physical addresses. Values are little-endian x86.

The game's title and Title ID come from its XBE header (virtual 0x00010000). No debugger is needed for any of this;
the xemu debugger (its stock GDB server, `-s`) comes in the next stage.
"""
from __future__ import annotations

import os
import struct
import threading
import time
from dataclasses import dataclass, field

from malory_duckstation import DuckError, DuckStation, same_session  # noqa: F401  (scan engine shared)
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process

READ_CHUNK = 1 << 20
RAM_SIZES = (64 << 20, 128 << 20)
KERNEL_PA = 0x10000
ALIGN = 0x200000            # QEMU allocates guest RAM 2 MiB aligned
SELF_MAP = 0x300            # page directory entry that maps the page tables at 0xC0000000
XBE_VA = 0x10000
PAGE = 0x1000
REVERSE_TTL = 2.0           # seconds a physical->virtual map stays fresh (games allocate while running)
EXE_NEEDLES = ('xemu',)


class XemuError(DuckError):
    pass


def _maps(pid):
    out = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as stream:
        for line in stream:
            parts = line.rstrip('\n').split(None, 5)
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            out.append((start, end, parts[1], parts[5] if len(parts) > 5 else ''))
    return out


def is_xbox_kernel(header: bytes) -> bool:
    """An i386 PE image (the Xbox kernel) at the start of `header`."""
    if len(header) < 0x100 or header[:2] != b'MZ':
        return False
    lfanew = struct.unpack_from('<I', header, 0x3C)[0]
    if not 0x40 <= lfanew <= len(header) - 6:
        return False
    return header[lfanew:lfanew + 4] == b'PE\0\0' and struct.unpack_from('<H', header, lfanew + 4)[0] == 0x14C


def find_ram(pid, read_fn=read_process, maps_fn=_maps):
    """Host address of the Xbox RAM in an xemu process (candidates: 2 MiB aligned, writable, large enough)."""
    found = []
    for start, end, perms, name in maps_fn(pid):
        if perms[:2] != 'rw' or end - start < RAM_SIZES[0] or name.startswith('/') and not name.startswith('/memfd'):
            continue
        first = (start + ALIGN - 1) // ALIGN * ALIGN
        candidates = ([start] if start != first else []) + list(range(first, end - RAM_SIZES[0] + 1, ALIGN))
        for base in candidates[:4096]:
            try:
                header = read_fn(pid, base + KERNEL_PA, 0x200)
            except (OSError, DirectUnavailable):
                continue
            if is_xbox_kernel(header):
                found.append((base, end - base))
                break
    return found


def find_page_directory(ram: bytes) -> int | None:
    """Physical address of the page directory: the page whose entry 0x300 points back at itself."""
    best = None
    for pa in range(0, len(ram) - PAGE + 1, PAGE):
        pde = struct.unpack_from('<I', ram, pa + SELF_MAP * 4)[0]
        if pde & 1 and pde & 0xFFFFF000 == pa:
            kernel = struct.unpack_from('<I', ram, pa + 0x200 * 4)[0]        # 0x80000000 must be mapped too
            if kernel & 1:
                return pa
            best = best if best is not None else pa
    return best


def walk(ram_read, pd: int, ram_size: int):
    """Yield (virtual page, physical page) for every present mapping (the self-map window is skipped)."""
    directory = ram_read(pd, PAGE)
    for i, pde in enumerate(struct.unpack('<1024I', directory)):
        if not pde & 1 or i == SELF_MAP:
            continue
        if pde & 0x80:                                   # 4 MiB page
            base = pde & 0xFFC00000
            for j in range(1024):
                pa = base + j * PAGE
                if pa < ram_size:
                    yield (i << 22) | (j << 12), pa
            continue
        table_pa = pde & 0xFFFFF000
        if table_pa + PAGE > ram_size:
            continue
        for j, pte in enumerate(struct.unpack('<1024I', ram_read(table_pa, PAGE))):
            if pte & 1 and (pte & 0xFFFFF000) < ram_size:
                yield (i << 22) | (j << 12), pte & 0xFFFFF000


def translate(ram_read, pd: int, va: int, ram_size: int) -> int | None:
    """Physical address of virtual `va`, or None when it is not mapped."""
    pde = struct.unpack('<I', ram_read(pd + (va >> 22) * 4, 4))[0]
    if not pde & 1:
        return None
    if pde & 0x80:
        pa = (pde & 0xFFC00000) | (va & 0x3FFFFF)
    else:
        table = pde & 0xFFFFF000
        if table + PAGE > ram_size:
            return None
        pte = struct.unpack('<I', ram_read(table + ((va >> 12) & 0x3FF) * 4, 4))[0]
        if not pte & 1:
            return None
        pa = (pte & 0xFFFFF000) | (va & 0xFFF)
    return pa if pa < ram_size else None


def xbe_title(ram_read, pd, ram_size):
    """(Title ID hex, title name) of the running XBE, or ('', '') on the dashboard / while booting."""
    def read_va(va, n):
        pa = translate(ram_read, pd, va, ram_size)
        if pa is None or (pa & 0xFFF) + n > PAGE and translate(ram_read, pd, va + n - 1, ram_size) is None:
            raise ValueError('unmapped')
        return ram_read(pa, n) if (pa & 0xFFF) + n <= PAGE else \
            ram_read(pa, PAGE - (pa & 0xFFF)) + read_va((va + PAGE) & ~0xFFF, n - (PAGE - (pa & 0xFFF)))
    try:
        header = read_va(XBE_VA, 0x178)
        if header[:4] != b'XBEH':
            return '', ''
        cert_va = struct.unpack_from('<I', header, 0x118)[0]
        cert = read_va(cert_va, 0x60)
        title_id = struct.unpack_from('<I', cert, 0x08)[0]
        name = cert[0x0C:0x0C + 80].decode('utf-16-le', 'replace').split('\0')[0].strip()
        return (f'{title_id:08X}' if title_id else ''), name
    except (ValueError, OSError, struct.error):
        return '', ''


def running_xemu(extra_names=()):
    needles = tuple(n.lower() for n in EXE_NEEDLES + tuple(extra_names))
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            exe = os.path.basename(os.readlink(f'/proc/{pid}/exe')).lower().split(' (deleted)')[0]
            with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
                comm = stream.read().strip().lower()
        except OSError:
            continue
        if any(n in exe for n in needles) or (comm.startswith('xemu') and exe not in ('bash', 'sh', 'apprun', 'bwrap')):
            try:
                found.append((pid, start_time(pid)))
            except (OSError, DirectUnavailable):
                continue
    return found


def running_xemu_details(extra_names=()):
    out = []
    for pid, started in running_xemu(extra_names):
        try:
            name = os.path.basename(os.readlink(f'/proc/{pid}/exe')).split(' (deleted)')[0]
        except OSError:
            name = 'xemu'
        out.append({'pid': pid, 'start': started, 'name': name})
    return out


@dataclass
class Instance:
    pid: int
    started: str
    base: int
    ram_size: int
    pd: int
    read_fn: object = field(repr=False, default=read_process)
    title_id: str = ''
    title: str = ''
    console: str = 'Xbox'
    _reverse: dict = field(default_factory=dict, repr=False)
    _reverse_at: float = 0.0

    @property
    def code(self):
        return self.title_id or 'XBOX'

    def ram_read(self, pa, n):
        return self.read_fn(self.pid, self.base + pa, n)

    def regions(self):
        return (('ram', 0, self.ram_size, 0),)

    def reverse(self):
        """physical page -> the game's virtual page (title / user memory first, then the kernel's 0x80000000 view)."""
        if time.monotonic() - self._reverse_at > REVERSE_TTL:
            rev = {}
            for va, pa in walk(self.ram_read, self.pd, self.ram_size):
                old = rev.get(pa)
                if old is None or (va < 0x80000000 <= old):
                    rev[pa] = va
            self._reverse, self._reverse_at = rev, time.monotonic()
        return self._reverse

    def index_to_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        va = self.reverse().get(index & ~0xFFF)
        return (va | (index & 0xFFF)) if va is not None else 0x80000000 + index

    def address_to_index(self, address, width):
        if address % width:
            raise ValueError('Address must be aligned to the value width')
        pa = translate(self.ram_read, self.pd, address, self.ram_size)
        if pa is None and 0x80000000 <= address < 0x80000000 + self.ram_size:
            pa = address - 0x80000000                    # the kernel's view of all physical RAM
        if pa is None or pa + width > self.ram_size:
            raise ValueError(f'0x{address:08X} is not mapped in the Xbox right now')
        return pa

    def host_address(self, index):
        if not 0 <= index < self.ram_size:
            raise ValueError('RAM index out of range')
        return self.base + index


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def locate_instance(pid, read_fn=read_process, maps_fn=_maps):
    started = start_time(pid)
    with _CACHE_LOCK:
        cached = _CACHE.get(pid)
    if cached and cached.started == started:
        try:
            if is_xbox_kernel(read_fn(pid, cached.base + KERNEL_PA, 0x200)):
                cached.title_id, cached.title = xbe_title(cached.ram_read, cached.pd, cached.ram_size)
                return cached
        except (OSError, DirectUnavailable):
            pass
    found = find_ram(pid, read_fn, maps_fn)
    if not found:
        raise XemuError('xemu is running but no Xbox RAM was found yet. Start a game (or let the dashboard load).')
    base, room = found[0]
    ram = bytearray()
    size = RAM_SIZES[1] if room >= RAM_SIZES[1] else RAM_SIZES[0]
    for at in range(0, RAM_SIZES[0], READ_CHUNK):
        ram += read_fn(pid, base + at, READ_CHUNK)
    pd = find_page_directory(bytes(ram))
    if pd is None:
        raise XemuError('Found the Xbox RAM but not its page tables (still booting?). Try again in a moment.')
    inst = Instance(pid, started, base, size, pd, read_fn)
    # 128 MiB only when the page tables actually use memory above 64 MiB
    if size > RAM_SIZES[0] and not any(pa >= RAM_SIZES[0] for _va, pa in walk(inst.ram_read, pd, size)):
        inst.ram_size = RAM_SIZES[0]
    inst.title_id, inst.title = xbe_title(inst.ram_read, pd, inst.ram_size)
    with _CACHE_LOCK:
        _CACHE[pid] = inst
    return inst


class XemuBridge:
    transport = 'xemu (Xbox RAM in the emulator process)'

    def __init__(self, selected=None, extra_names=(), read_fn=read_process, write_fn=write_process):
        self.selected, self.extra_names = selected, tuple(extra_names)
        self.read_fn, self.write_fn = read_fn, write_fn
        self.instance = None
        self.note = ''

    def __enter__(self):
        games = running_xemu(self.extra_names)
        if not games:
            raise DirectUnavailable('No xemu process detected')
        if self.selected is not None:
            if self.selected not in games:
                raise DirectUnavailable('Selected xemu process exited or restarted. Refresh the process list.')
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
            raise XemuError(reasons[0] if len(reasons) == 1 else 'xemu is running but no Xbox RAM was found.')
        if len(bound) > 1:
            raise XemuError('Several xemu windows are running; select one in the process list.')
        self.instance, self.started = bound[0]
        return self

    def __exit__(self, *_):
        return False

    def identity(self):
        inst = self.instance
        return (inst.code, inst.title or 'Xbox', inst.pid, self.started, inst.base, inst.ram_size)

    def game_info(self):
        return {'name': self.instance.title or 'Xbox', 'product_code': self.instance.title_id}

    def snapshot(self):
        inst = self.instance
        data = bytearray()
        for at in range(0, inst.ram_size, READ_CHUNK):
            data += self.read_fn(inst.pid, inst.base + at, min(READ_CHUNK, inst.ram_size - at))
        if len(data) != inst.ram_size:
            raise XemuError('Incomplete Xbox RAM snapshot')
        return bytes(data)

    def write(self, address, bits, value):
        inst = self.instance
        width = bits // 8
        host = inst.host_address(inst.address_to_index(address, width))
        data = value.to_bytes(width, 'little')
        self.write_fn(inst.pid, host, data)
        if self.read_fn(inst.pid, host, width) != data:
            raise XemuError('xemu did not keep the edited value (the game overwrote it immediately).')


class Xemu(DuckStation):
    """Same scan engine and request contract as DuckStation, over the Xbox's RAM in the game's virtual addresses."""

    _console = 'Xbox'
    FLOATS = True
    _bridge_class = XemuBridge
    _game_label = 'xemu'

    @staticmethod
    def _running(extra):
        return running_xemu(extra)

    @staticmethod
    def _running_details(extra):
        return running_xemu_details(extra)

    def _peek_game(self, pid):
        try:
            inst = locate_instance(pid, self.read_fn)
        except (DuckError, DirectUnavailable, OSError):
            return None
        return {'name': inst.title or 'Xbox', 'product_code': inst.title_id, 'source': 'xemu', 'console': 'Xbox'}

    def _diagnostics(self, bridge, memory, native_check=True):
        inst = bridge.instance
        if len(memory) != inst.ram_size:
            raise XemuError('Incomplete Xbox RAM; no scan attempted')
        return (f'Xbox RAM {inst.ram_size >> 20} MiB at host 0x{inst.base:X}; page directory at physical '
                f'0x{inst.pd:X}; {len(inst.reverse())} mapped pages; title {inst.title or "?"} ({inst.title_id or "-"})')

    def request(self, action, args=None):
        try:
            return {'ok': True, 'result': self._perform(action, args if isinstance(args, dict) else {})}
        except (DuckError, ValueError, KeyError, TypeError, OSError, DirectUnavailable) as exc:
            return {'ok': False, 'error': str(exc)}
