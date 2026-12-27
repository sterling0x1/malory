"""NES Find adapter for the verified stock MesenCE 2.2.1 Linux core."""
import array
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import struct
import threading

from malory_mgba import BridgeError, RAM_SIZE as HELPER_SIZE, Session, scan_native
from malory_process_finder import _target_uid
from malory_scan_history import ScanHistory
from malory_session import process_start
from malory_values import parse_int

NES_RAM = 0x800
PADDING = bytes(HELPER_SIZE - NES_RAM)
PAGE_SIZE = 40
# These offsets are private C++ layout, valid for this exact release core.
# _emu (dynamic symbol), Emulator::GetConsoleType, and RegisterMemory.
CORE_SIZE = 14330464
CORE_SHA256 = 'f45cd3fd53d48176f66a1d2ff9713394e4428fae98bee53df69bed5a442e7e79'
EMU_GLOBAL = 0xBE1210
CONSOLE_TYPE = 0x288
MEMORY_TABLE = 0x290
NES_PRG, NES_INTERNAL, NES_CHR = 47, 48, 57
# GetRomInfo uses this VirtualFile, whose first field is its path string.
ROM_FILE = 0x168


@dataclass(frozen=True)
class Mapping:
    start: int
    end: int
    mode: str
    offset: int
    device: tuple[int, int]
    inode: int
    path: str

    def contains(self, address, size):
        return self.start <= address and 0 < size <= self.end - address


def _maps(pid):
    rows = []
    for line in Path(f'/proc/{pid}/maps').read_text().splitlines():
        span, mode, offset, device, inode, *path = line.split(maxsplit=5)
        start, end = (int(word, 16) for word in span.split('-'))
        major, minor = (int(word, 16) for word in device.split(':'))
        rows.append(Mapping(start, end, mode, int(offset, 16), (major, minor),
                            int(inode), path[0] if path else ''))
    return rows


def _mesen_start(pid):
    proc = Path(f'/proc/{pid}')
    try:
        if proc.stat().st_uid != _target_uid():
            return None
        name = Path(os.readlink(proc / 'exe')).name.casefold()
        return process_start(pid) if name in ('mesen', 'mesence', 'mesen2') else None
    except OSError:
        return None


def _verified_core(pid, rows):
    candidates = [m for m in rows if m.offset == 0 and m.inode and
                  m.path.startswith('/') and m.path.endswith('/MesenCore.so')]
    if len(candidates) != 1:
        raise ValueError('Start a game in stock MesenCE 2.2.1 for Linux x64')
    image = candidates[0]
    # Confirm the opened file is the exact inode mapped in the target before
    # interpreting private offsets. Never load executable code into Decky.
    fd = os.open(f'/proc/{pid}/root{image.path}', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_ino != image.inode or
                (os.major(info.st_dev), os.minor(info.st_dev)) != image.device or
                info.st_size != CORE_SIZE or
                hashlib.file_digest(file, 'sha256').hexdigest() != CORE_SHA256):
            raise ValueError('This Mesen core build is not verified for Malory')
    return image


@dataclass(frozen=True)
class Layout:
    emulator: int
    console: int
    ram: int
    prg: tuple[int, int]
    chr: tuple[int, int]


@dataclass(frozen=True)
class Binding:
    pid: int
    start: str
    image: Mapping
    layout: Layout
    rom_id: str


@contextmanager
def _memory(pid, rows, writable=False):
    fd = os.open(f'/proc/{pid}/mem', os.O_RDWR if writable else os.O_RDONLY)
    try:
        def read(address, size):
            if not any(m.mode.startswith('r') and m.contains(address, size) for m in rows):
                raise ValueError('Mesen memory changed or is unavailable')
            data = os.pread(fd, size, address)
            if len(data) != size:
                raise ValueError('Short read from Mesen')
            return data
        yield fd, read
    finally:
        os.close(fd)


def _layout(image, rows, read):
    emulator, = struct.unpack('<Q', read(image.start + EMU_GLOBAL, 8))
    console, = struct.unpack('<Q', read(emulator, 8))
    if not console or struct.unpack('<I', read(emulator + CONSOLE_TYPE, 4))[0] != 2:
        raise ValueError('Load a NES game in Mesen')
    table = read(emulator + MEMORY_TABLE + NES_PRG * 16, (NES_CHR - NES_PRG + 1) * 16)

    def slot(index):
        return struct.unpack_from('<QI', table, (index - NES_PRG) * 16)

    prg, (ram, size), chr_rom = slot(NES_PRG), slot(NES_INTERNAL), slot(NES_CHR)
    if size != NES_RAM or not any(m.mode.startswith('rw') and m.contains(ram, size) for m in rows):
        raise ValueError('Mesen NES internal RAM is unavailable')
    if not 0x2000 <= prg[1] <= 8 << 20 or not 0 <= chr_rom[1] <= 8 << 20:
        raise ValueError('Unsupported NES ROM layout')
    return Layout(emulator, console, ram, prg, chr_rom)


def _rom_id(layout, read, edits=()):
    digest = hashlib.sha256()
    for pointer, size in (layout.prg, layout.chr):
        digest.update(struct.pack('<I', size))
        if size:
            data = read(pointer, size)
            if edits and pointer == layout.prg[0]:
                data = bytearray(data)
                for offset, (original, patched) in edits.items():
                    live = data[offset:offset + len(original)]
                    if live not in (original, patched):
                        raise ValueError('Edited NES code changed outside Malory')
                    data[offset:offset + len(original)] = original
            digest.update(data)
    return digest.hexdigest()


def _verify_nes_file(path, layout, rom_id, uid):
    """Verify the active cartridge payload using Mesen's registered ROM sizes."""
    if path.suffix.lower() != '.nes':
        raise ValueError('Mesen reports an archive or a file other than .nes')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('The ROM path does not point to a regular file')
        if info.st_uid != uid and not info.st_mode & stat.S_IROTH:
            raise ValueError('The ROM is neither owned by the SteamOS user nor readable by all users')
        header = file.read(16)
        if len(header) != 16 or header[:4] != b'NES\x1a':
            raise ValueError('The .nes file does not have an iNES or NES 2.0 header')
        if header[6] & 4:
            file.seek(512, os.SEEK_CUR)
        # The core already resolved iNES, NES 2.0 and its game database's
        # size overrides. Compare exactly those PRG and CHR spans on disk.
        digest = hashlib.sha256()
        for size in (layout.prg[1], layout.chr[1]):
            data = file.read(size)
            if len(data) != size:
                raise ValueError('The .nes file is shorter than Mesen’s loaded PRG and CHR data')
            digest.update(struct.pack('<I', size))
            digest.update(data)
    if digest.hexdigest() != rom_id:
        raise ValueError('The .nes file on disk differs from the ROM loaded in Mesen (possibly a patch)')


def loaded_rom_path(binding, edits=()):
    """Resolve the stock core's active .nes path, then prove it matches the binding."""
    pid = binding.pid
    proc = Path(f'/proc/{pid}')
    if _mesen_start(pid) != binding.start:
        raise ValueError('Mesen exited or restarted. Bind the game again.')
    rows = _maps(pid)
    if binding.image not in rows:
        raise ValueError('Mesen core changed. Bind the game again.')
    candidates = []
    cwd = Path(os.readlink(proc / 'cwd'))
    with _memory(pid, rows) as (_, read):
        layout = _layout(binding.image, rows, read)
        if layout != binding.layout or _rom_id(layout, read, edits) != binding.rom_id:
            raise ValueError('Mesen game changed. Bind the game again.')
        try:
            # libstdc++ x64: string's pointer and length also work for its inline buffer.
            pointer, length = struct.unpack('<QQ', read(layout.emulator + ROM_FILE, 16))
            if 0 < length <= 4096:
                raw = read(pointer, length)
                if b'\0' not in raw:
                    candidates.append(cwd / os.fsdecode(raw))
        except (OSError, ValueError):
            pass
    def verified(path):
        if path.suffix.lower() != '.nes':
            raise ValueError('Mesen reports an archive or a file other than .nes')
        try:
            path = path.resolve(strict=True)
            _verify_nes_file(path, binding.layout, binding.rom_id, _target_uid())
        except FileNotFoundError as exc:
            raise ValueError('Malory cannot see the loaded .nes file at Mesen’s path') from exc
        except PermissionError as exc:
            raise ValueError('Malory cannot read the loaded .nes file') from exc
        # A changed game cannot cause an older path to be used.
        snapshot_nes(binding, edits)
        return path

    if candidates:
        return verified(candidates[0])
    with (proc / 'cmdline').open('rb') as file:
        args = file.read(65537)
    if len(args) <= 65536:
        launch_paths = [cwd / os.fsdecode(arg) for arg in args.split(b'\0')[1:-1]
                        if Path(os.fsdecode(arg)).suffix.lower() == '.nes']
        if len(launch_paths) == 1:
            return verified(launch_paths[0])
    raise ValueError('Mesen did not report a usable path for the loaded NES cartridge')


def clean_title(value):
    return ''.join(c for c in value if c.isprintable()).strip()[:200]


def bind_nes(pid, start):
    if not start or _mesen_start(pid) != start:
        raise ValueError('Choose a running Mesen process')
    rows = _maps(pid)
    image = _verified_core(pid, rows)
    with _memory(pid, rows) as (_, read):
        layout = _layout(image, rows, read)
        rom_id = _rom_id(layout, read)
        if _layout(image, rows, read) != layout or _mesen_start(pid) != start:
            raise ValueError('Mesen game changed while binding')
    return Binding(pid, start, image, layout, rom_id)


def snapshot_nes(binding, edits=()):
    return _access_nes(binding, edits=edits)


def prg_bytes_nes(binding, offset, size, edits):
    if not 0 <= offset <= binding.layout.prg[1] - size or not 1 <= size <= 3:
        raise ValueError('Invalid NES PRG span')
    return _access_nes(binding, edits=edits, prg_span=(offset, size))


def _access_nes(binding, edit=None, edits=(), prg_span=None):
    if edit is not None:
        offset, value = edit
        if not 0 <= offset < NES_RAM or not 0 <= value <= 255:
            raise ValueError('Select a NES internal RAM address and an 8-bit value')
    pid = binding.pid
    if _mesen_start(pid) != binding.start:
        raise ValueError('Mesen exited or restarted. Bind it again.')
    rows = _maps(pid)
    if binding.image not in rows:
        raise ValueError('Mesen core changed. Bind it again.')
    with _memory(pid, rows, writable=edit is not None) as (fd, read):
        layout = _layout(binding.image, rows, read)
        if layout != binding.layout or _rom_id(layout, read, edits) != binding.rom_id:
            raise ValueError('Mesen game changed. Bind it again.')
        if edit is not None:
            if _layout(binding.image, rows, read) != layout or _mesen_start(pid) != binding.start:
                raise ValueError('Mesen game changed before the write. Bind the game again.')
            destination = layout.ram + offset
            if os.pwrite(fd, bytes([value]), destination) != 1 or read(destination, 1) != bytes([value]):
                raise ValueError('Could not verify the NES write. The game may have overwritten the value.')
        if prg_span:
            offset, size = prg_span
            snapshot = read(layout.prg[0] + offset, size)
        else:
            snapshot = read(layout.ram, NES_RAM)
        if _layout(binding.image, rows, read) != layout or _mesen_start(pid) != binding.start:
            raise ValueError('Mesen game changed during the read. Bind it again.')
    return snapshot


class MesenNes(ScanHistory):
    def __init__(self):
        self.lock = threading.RLock()
        self.bound = None
        self.title = None
        self.code_edits = {}
        self.session = Session()

    def _rows(self, page=1, live=None):
        session = self.session
        offsets = session.candidates or ()
        pages = max(1, (len(offsets) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(1, int(page)), pages)
        values = session.previous if live is None else live
        return {'count': len(offsets), 'page': page, 'pages': pages, 'round': session.round,
                'undo_depth': self.undo_depth(),
                'rows': [{'address': f'0x{offset:04X}', 'value': values[offset], 'bits': 8}
                         for offset in offsets[(page - 1) * PAGE_SIZE:page * PAGE_SIZE]]}

    def request(self, action, args):
        with self.lock:
            try:
                return {'ok': True, 'result': self._perform(action, args)}
            except (OSError, BridgeError, ValueError, TypeError, KeyError) as exc:
                return {'ok': False, 'error': str(exc)}

    def _perform(self, action, args):
        if action == 'processes':
            return {'processes': [{'pid': int(p.name), 'name': 'Mesen (NES preview)'}
                                  for p in Path('/proc').iterdir()
                                  if p.name.isdecimal() and _mesen_start(int(p.name))]}
        if action == 'select-process':
            pid = int(args['pid'])
            start = _mesen_start(pid)
            if not start:
                raise ValueError('Choose a running Mesen process')
            if self.bound and self.bound.pid == pid and self.bound.start == start:
                try:
                    snapshot_nes(self.bound, self.code_edits)
                except (OSError, ValueError):
                    self.bound = bind_nes(pid, start)
                    self.code_edits.clear()
            else:
                self.bound = bind_nes(pid, start)
                self.code_edits.clear()
            try:
                self.title = loaded_rom_path(self.bound, self.code_edits).stem
            except (OSError, ValueError):
                self.title = None
            self.session = Session()
            return {'selected': pid}
        if action == 'reset':
            self.session = Session()
            return self._rows()
        if not self.bound:
            raise ValueError('Bind Mesen in Find first')
        if action == 'edit':
            if int(args.get('bits', 8)) != 8:
                raise ValueError('NES Find supports 8-bit values')
            offset = int(str(args['address']), 16)
            if offset not in (self.session.candidates or ()):
                raise ValueError('Select a current NES scan result')
            _access_nes(self.bound, (offset, parse_int(args['value'])), self.code_edits)
            return {'written': f'0x{offset:04X}'}
        if action not in ('status', 'page', 'undo', 'first', 'next'):
            raise ValueError('Unsupported Mesen NES scan action')
        live = snapshot_nes(self.bound, self.code_edits)
        if action == 'status':
            rom_id = self.bound.rom_id
            return {**self._rows(live=live), 'game': {'name': clean_title(self.title or '') or f'NES ROM · {rom_id[:8]}', 'title_id': rom_id}}
        if action in ('page', 'undo'):
            if action == 'undo':
                self._undo_session()
            return self._rows(args.get('page', 1), live)
        if int(args.get('bits', 8)) != 8:
            raise ValueError('NES Find supports 8-bit values')
        mode = args.get('mode', 'exact')
        allowed = ('exact', 'unknown') if action == 'first' else ('exact', 'changed', 'unchanged', 'increased', 'decreased')
        if mode not in allowed:
            raise ValueError('Unsupported NES scan mode')
        value = parse_int(args.get('value', '')) if mode == 'exact' else 0
        if not 0 <= value <= 255:
            raise ValueError('Enter a value from 0 to 255')
        old = self.session
        if action == 'next' and old.candidates is None:
            raise ValueError('Run a first scan')
        previous = old.previous + PADDING if action == 'next' else None
        candidates = old.candidates if action == 'next' else None
        # The native helper accepts only a fixed-size buffer. Discard padded
        # offsets on the first scan and refine only real NES addresses.
        hits = array.array('I') if candidates is not None and not candidates else scan_native(
            action, 8, mode, value, live + PADDING, previous, candidates)
        if action == 'first':
            hits = array.array('I', (offset for offset in hits if offset < NES_RAM))
        self.session = Session(width=1, candidates=hits, previous=live,
                               round=1 if action == 'first' else old.round + 1)
        return self._rows()
