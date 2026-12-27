"""Experimental no-Lua mGBA process memory adapter for Malory.

No guesses allowed: requires an isolated 0x48000 anonymous RW mapping AND a
pointer pair identifying mGBA's GBAMemory.wram and .iwram. Failure is safe:
return a diagnostic or allow the existing Lua bridge to be used instead.
"""
from __future__ import annotations
import ctypes
import errno
import os
import re
import struct
from dataclasses import dataclass
from malory_mgba_rom import locate_native_ram, RomDiscoveryError, inspect_rom_header, rom_game_info

TOTAL_RAM = 0x48000
EWRAM = 0x40000
IWRAM = 0x8000
ALLOWED_EXE = {'mgba', 'mgba-qt', 'mgba-sdl'}
READ_LIMIT = 256 * 1024 * 1024
CHUNK = 1024 * 1024

class DirectUnavailable(Exception):
    pass

class IOVec(ctypes.Structure):
    _fields_ = [('iov_base', ctypes.c_void_p), ('iov_len', ctypes.c_size_t)]

_libc = ctypes.CDLL(None, use_errno=True)
_libc.process_vm_readv.argtypes = [ctypes.c_int, ctypes.POINTER(IOVec),ctypes.c_ulong,ctypes.POINTER(IOVec),ctypes.c_ulong,ctypes.c_ulong]
_libc.process_vm_readv.restype = ctypes.c_ssize_t
_libc.process_vm_writev.argtypes = [ctypes.c_int, ctypes.POINTER(IOVec),ctypes.c_ulong,ctypes.POINTER(IOVec),ctypes.c_ulong,ctypes.c_ulong]
_libc.process_vm_writev.restype = ctypes.c_ssize_t


def read_process(pid, addr, length):
    if not (0 <= length <= CHUNK):
        raise DirectUnavailable('Invalid native read size')
    if length == 0:
        return b''
    buf = (ctypes.c_ubyte * length)()
    local = IOVec(ctypes.cast(buf, ctypes.c_void_p), length)
    remote = IOVec(ctypes.c_void_p(addr), length)
    n = _libc.process_vm_readv(int(pid),ctypes.byref(local),1,ctypes.byref(remote),1,0)
    if n != length:
        err=ctypes.get_errno()
        if n<0 and err in (errno.ENOSYS,errno.EPERM,errno.EACCES):
            try:
                fd=os.open(f'/proc/{pid}/mem',os.O_RDONLY)
                try:data=os.pread(fd,length,addr)
                finally:os.close(fd)
                if len(data)==length:return data
            except OSError as e:
                raise DirectUnavailable(f'Host memory access denied: {e}') from e
        raise DirectUnavailable(f'process_vm_readv failed or short read (PID {pid}, {n}/{length}, errno {err}). Check ptrace permissions and emulator process.')
    return bytes(buf)


def write_process(pid,addr,data):
    if not data or len(data)>8:
        raise DirectUnavailable('Invalid direct edit size')
    buf=ctypes.create_string_buffer(data,len(data))
    local=IOVec(ctypes.cast(buf,ctypes.c_void_p),len(data))
    remote=IOVec(ctypes.c_void_p(addr),len(data))
    n=_libc.process_vm_writev(int(pid),ctypes.byref(local),1,ctypes.byref(remote),1,0)
    if n != len(data):
        err=ctypes.get_errno()
        if n<0 and err in (errno.ENOSYS,errno.EPERM,errno.EACCES):
            try:
                fd=os.open(f'/proc/{pid}/mem',os.O_WRONLY)
                try:wrote=os.pwrite(fd,data,addr)
                finally:os.close(fd)
                if wrote==len(data):return
            except OSError as e:
                raise DirectUnavailable(f'Host memory write denied: {e}') from e
        raise DirectUnavailable(f'process_vm_writev failed ({n}/{len(data)}, errno {err})')

@dataclass(frozen=True)
class Map:
    start:int
    end:int
    perms:str
    name:str
    @property
    def size(self):return self.end-self.start


def maps_for(pid):
    result=[]
    with open(f'/proc/{pid}/maps',encoding='utf-8',errors='replace') as f:
      for line in f:
        p=line.strip().split(None,5)
        if len(p)<5:continue
        a,b=p[0].split('-')
        result.append(Map(int(a,16),int(b,16),p[1],p[5] if len(p)>5 else ''))
    return result


def start_time(pid):
    # /proc/PID/stat has a space-containing comm field in parentheses.
    with open(f'/proc/{pid}/stat') as f:data=f.read()
    rest=data[data.rfind(')')+2:].split()
    return rest[19] # stat field 22, rest starts at field 3


def running_mgba():
    found=[]
    for name in os.listdir('/proc'):
        if not name.isdecimal():continue
        pid=int(name)
        try:
            exe=os.path.basename(os.readlink(f'/proc/{pid}/exe')).lower().split(' (deleted)')[0]
            if exe not in ALLOWED_EXE:continue
            found.append((pid,start_time(pid)))
        except (OSError,ValueError,PermissionError):
            continue
    return found


def find_ram(pid, read_fn=read_process, map_fn=maps_for):
    """Find mGBA's EWRAM/IWRAM through the GBAMemory pointer pair.

    mGBA's source makes wram and iwram adjacent pointers. The underlying
    anonymous allocation may be merged into a VMA or carry an [anon:*] tag.
    Search allocator regions first; unlike v0.5.5, don't let the first big
    unrelated Qt allocation consume the entire search budget.
    """
    import array
    maps = map_fn(pid)
    # Accept Linux named-anonymous mappings (including hardened/labelled VMAs).
    # The exact paired pointers are required regardless of VMA naming.
    targets = [m for m in maps if 'r' in m.perms[:1] and 'w' in m.perms[1:2]
               and m.size >= TOTAL_RAM and not m.name.startswith('[stack')]
    if not targets:
        raise DirectUnavailable('No readable/writable mapping >= 288 KiB in process maps')

    sources = [m for m in maps if m.perms.startswith('rw') and m.size >= 16
               and not m.name.startswith('[stack') and
               (not m.name or m.name.startswith('[heap]') or m.name.startswith('[anon:')
                or m.name.startswith('/memfd:'))]
    # Preserve a fixed budget but prioritize likely GBAMemory allocations:
    # main heap, small allocator chunks, medium chunks, huge Qt/JIT mappings.
    # Sorting by raw address was the cause of poor coverage in the old code.
    def priority(m):
        if m.name == '[heap]': return (0, m.size)
        if m.size <= 16 * 1024 * 1024: return (1, m.size)
        if m.size <= 64 * 1024 * 1024: return (2, m.size)
        return (3, m.size)
    sources.sort(key=priority)

    # A pointer pair is only accepted when the pointed-to contiguous 288 KiB
    # is inside an actual readable/writable VMA. Avoid guessing RAM from a
    # similarly sized anonymous mapping alone.
    target_bounds = sorted((m.start, m.end) for m in targets)
    import bisect
    starts = [x[0] for x in target_bounds]
    def valid_base(base):
        if base & 4095: return False
        i = bisect.bisect_right(starts, base) - 1
        return i >= 0 and base + TOTAL_RAM <= target_bounds[i][1]

    bases = set()
    remaining = READ_LIMIT
    bytes_read = 0
    failed_reads = 0
    first_read_error = None
    pair_count = 0
    skipped_bytes = 0
    for m in sources:
        if remaining < 16: break
        # Bounded scan: for giant mappings scan the beginning, then advance to
        # the next likely mapping, rather than starving all later regions.
        read_from_map = 0
        map_cap = min(m.size, 64 * 1024 * 1024)
        off = 0
        while off < m.size and read_from_map < map_cap and remaining >= 16:
            length = min(CHUNK, m.size-off, remaining, map_cap-read_from_map)
            if length < 16: break
            try:
                data = read_fn(pid, m.start+off, length)
                if len(data) != length:
                    raise DirectUnavailable('Short memory read')
            except (DirectUnavailable, OSError) as exc:
                failed_reads += 1
                if first_read_error is None: first_read_error = str(exc)[:160]
                off += length
                continue
            bytes_read += length
            remaining -= length
            read_from_map += length
            shift = (-(m.start + off)) % 8
            usable = (len(data)-shift)//8 * 8
            if usable >= 16:
                values = array.array('Q')
                values.frombytes(data[shift:shift+usable])
                if struct.pack('=Q',1) != struct.pack('<Q',1): values.byteswap()
                for i in range(len(values)-1):
                    base = values[i]
                    if base & 4095 or values[i+1] != base + EWRAM: continue
                    pair_count += 1
                    if valid_base(base): bases.add(base)
            # Each window overlaps at least 8 bytes, to catch a pointer pair
            # straddling a read boundary.
            off += length-8 if length >= 24 else length
        skipped_bytes += max(0, m.size-read_from_map)
    if len(bases) != 1:
        coverage = f'{bytes_read // (1024*1024)} MiB searched, '
        coverage += f'{len(sources)} source mappings, {len(targets)} writable targets'
        if failed_reads and not bytes_read:
            raise DirectUnavailable(f'Native process RAM unreadable ({failed_reads} read errors): '
                                    f'{first_read_error}. Check SteamOS permissions.')
        if not bases:
            detail = f'No verified EWRAM/IWRAM pointer pair ({pair_count} unverified pairs; {coverage}).'
            if failed_reads:
                detail += f' {failed_reads} unreadable regions; first error: {first_read_error}.'
            if remaining <= 16 or skipped_bytes:
                detail += ' Some emulator memory was not checked; this does not prove RAM is absent.'
            raise DirectUnavailable(detail)
        raise DirectUnavailable(f'Found {len(bases)} possible GBA RAM blocks ({coverage}); '
                                'cannot select safely. Keep Lua mode or close other ROM sessions.')
    base = next(iter(bases))
    read_fn(pid, base, TOTAL_RAM)
    return base


_ram_cache={}  # keyed by PID+start time; contains RAM + ROM identity when available

def running_mgba_details():
    """Return PID/start-time details, without interpreting name as proof of GBA RAM."""
    return [{'pid': pid, 'start': started, 'name': _exe_name(pid)} for pid, started in running_mgba()]


def _exe_name(pid):
    try:
        return os.path.basename(os.readlink(f'/proc/{pid}/exe')).split(' (deleted)')[0]
    except OSError:
        return 'mGBA'


class DirectBridge:
    def __init__(self, selected=None):
        # A selected PID must also match the original process start time.
        self.selected=selected
        self.pid=None
        self.base=None
        self.started=None
        self.rom_base=None
        self.rom_id=None
        self.transport='Native mGBA (no Lua)'

    def __enter__(self):
        games=running_mgba()
        if not games:
            raise DirectUnavailable('No standalone mGBA executable detected')

        if self.selected is not None:
            if self.selected not in games:
                raise DirectUnavailable('Selected mGBA process exited or restarted. Refresh the process list.')
            candidates=[self.selected]
        else:
            candidates=games

        valid=[]
        failures=[]
        for pid, started in candidates:
            key=(pid,started)
            cached=_ram_cache.get(key)
            mapping=None
            # A cached ROM-anchored session is only valid while the original
            # ROM header and the RAM map still refer to the same game.
            if cached and len(cached)==3 and cached[1] is not None:
                cached_base,cached_rom,cached_id=cached
                try:
                    fresh=inspect_rom_header(read_process(pid,cached_rom,0xC0))
                    if (fresh and fresh[0]==cached_id and
                        any(m.start<=cached_base and cached_base+TOTAL_RAM<=m.end
                            and m.perms.startswith('rw') for m in maps_for(pid))):
                        mapping=cached
                except (DirectUnavailable,OSError,ValueError):
                    pass
            if mapping is None:
                try:
                    verified=locate_native_ram(pid,maps_for(pid),read_process)
                    mapping=(verified.ram_base,verified.rom_base,verified.rom_id)
                except (RomDiscoveryError,DirectUnavailable,OSError,ValueError) as rom_exc:
                    # Preserve the older pointer-only detector as compatibility
                    # fallback for ROM builds that do not expose a normal header.
                    try:
                        base=find_ram(pid)
                        mapping=(base,None,None)
                    except (DirectUnavailable,OSError,ValueError) as legacy_exc:
                        failures.append(f'PID {pid}: ROM: {str(rom_exc)[:125]}; '
                                        f'legacy: {str(legacy_exc)[:125]}')
                        continue
                _ram_cache[key]=mapping
            valid.append((pid,started,*mapping))

        if len(valid)!=1:
            if len(valid)>1:
                pids=', '.join(str(row[0]) for row in valid)
                raise DirectUnavailable(f'Multiple mGBA processes have valid RAM (PIDs {pids}). Select the game PID in Tools → mGBA.')
            if self.selected is not None:
                raise DirectUnavailable('Selected mGBA PID has no verified GBA RAM: '+('; '.join(failures) or 'Unknown error'))
            raise DirectUnavailable(f'Found {len(games)} mGBA processes, but none had verified GBA RAM. '+('; '.join(failures)[:650]))

        self.pid,self.started,self.base,self.rom_base,self.rom_id=valid[0]
        # Recheck PID identity immediately before using the mapping.
        if start_time(self.pid)!=self.started:
            raise DirectUnavailable('mGBA process restarted during discovery')
        return self
    def __exit__(self,*_):return False
    def _check(self):
        if start_time(self.pid)!=self.started:
            raise DirectUnavailable('mGBA restarted: reset the scan.')
        if self.rom_base is not None:
            try:
                header=inspect_rom_header(read_process(self.pid,self.rom_base,0xC0))
            except Exception as exc:
                raise DirectUnavailable('mGBA ROM mapping is no longer readable; reconnect') from exc
            if not header or header[0]!=self.rom_id:
                raise DirectUnavailable('mGBA ROM changed; reset and reconnect before editing')
    def identity(self):
        self._check()
        suffix=f'R{self.rom_id}' if self.rom_id else ''
        return (f'PID{self.pid}T{self.started}M{self.base:X}{suffix}',f'mGBA PID {self.pid} (native RAM)')
    def game_info(self):
        """Identify the live ROM header only when a verified ROM mapping exists."""
        if self.rom_base is None:
            return None
        try:
            return rom_game_info(read_process(self.pid, self.rom_base, 0xC0))
        except (OSError, ValueError, DirectUnavailable):
            return None
    def snapshot(self):
        self._check()
        return read_process(self.pid,self.base,TOTAL_RAM)
    def probe(self):
        self._check()
        snap=self.snapshot()
        for off in (0,0x123,0x1000,EWRAM,EWRAM+0x123,EWRAM+0x1000):
            if read_process(self.pid,self.base+off,1)!=snap[off:off+1]:
                raise DirectUnavailable('mGBA RAM changed during probe; try again while paused.')
        return 6
    def write(self,address,bits,value):
        self._check()
        if bits not in (8,16,32) or not 0<=value<(1<<bits):
            raise ValueError('Invalid guest memory edit')
        width=bits//8
        if 0x02000000<=address and address+width<=0x02040000:
            offset=address-0x02000000
        elif 0x03000000<=address and address+width<=0x03008000:
            offset=EWRAM+address-0x03000000
        else:
            raise ValueError('Guest memory address outside EWRAM/IWRAM')
        if offset%width:
            raise ValueError('Address must be aligned to value width')
        data=value.to_bytes(width,'little')
        write_process(self.pid,self.base+offset,data)
        if read_process(self.pid,self.base+offset,width)!=data:
            raise DirectUnavailable('Direct edit read-back mismatch; value may have changed immediately')
