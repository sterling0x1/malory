"""Non-stopping hardware watchpoints through Linux perf (0.9.5-alpha.19).

The RegLatch watch ptrace-attaches every thread of the game: each watch hit, and every signal any game thread gets,
stops that thread until RegLatch's 10 ms poll resumes it. On shadPS4 (Deck, 25 Nov 2026) that made video lag badly
for the whole 60 s watch while sound stayed fine, and it ended exactly when the watch did.

Here the kernel arms the same CPU debug registers through perf_event_open(PERF_TYPE_BREAKPOINT) and writes each hit
(RIP just after the writing instruction, the thread id and the user registers) into a ring buffer. Nothing stops:
no ptrace, no signal interception. If a value is written faster than the kernel's sample rate limit, the kernel
throttles and samples are lost (counted), but the game is not slowed.

Mode 'cpu' opens one event per CPU for every process and keeps samples from the game's pid (needs root, which the
Decky backend has; catches threads created later). Mode 'thread' (fallback) opens one inheriting event per game
thread.
"""
from __future__ import annotations

import ctypes
import mmap
import os
import struct

PERF_TYPE_BREAKPOINT = 5
HW_BREAKPOINT_W, HW_BREAKPOINT_RW = 2, 3
SAMPLE_IP, SAMPLE_TID, SAMPLE_TIME, SAMPLE_REGS_USER = 1, 2, 4, 0x1000
RECORD_LOST, RECORD_THROTTLE, RECORD_SAMPLE = 2, 5, 9
IOC_ENABLE, IOC_DISABLE, IOC_REFRESH = 0x2400, 0x2401, 0x2402
ATTR_SIZE = 112                     # PERF_ATTR_SIZE_VER5 (has sample_regs_user)
NR_perf_event_open = 298            # x86-64
PAGES = 64                          # ring data pages per event (256 KiB)

# x86-64 perf register numbers (arch/x86/include/uapi/asm/perf_regs.h); DS/ES/FS/GS are invalid for 64-bit tasks.
_REG_NAMES = {0: 'rax', 1: 'rbx', 2: 'rcx', 3: 'rdx', 4: 'rsi', 5: 'rdi', 6: 'rbp', 7: 'rsp', 8: 'rip',
              9: 'eflags', 10: 'cs', 11: 'ss', 16: 'r8', 17: 'r9', 18: 'r10', 19: 'r11', 20: 'r12', 21: 'r13',
              22: 'r14', 23: 'r15'}
REGS_MASK = sum(1 << n for n in _REG_NAMES)
_REG_ORDER = sorted(_REG_NAMES)

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class PerfWatchError(OSError):
    pass


def _attr(address, length, mode, inherit):
    flags = 1 | (1 << 5) | (1 << 6)            # disabled, exclude_kernel, exclude_hv
    if inherit:
        flags |= 1 << 1
    bp_type = HW_BREAKPOINT_W if mode == 'write' else HW_BREAKPOINT_RW
    raw = struct.pack('<IIQQQQQIIQQQQIiQIHH',
                      PERF_TYPE_BREAKPOINT, ATTR_SIZE, 0, 1,
                      SAMPLE_IP | SAMPLE_TID | SAMPLE_TIME | SAMPLE_REGS_USER, 0, flags,
                      1, bp_type, address, length, 0, REGS_MASK, 0, 0, 0, 0, 0, 0)
    assert len(raw) == ATTR_SIZE, len(raw)
    return ctypes.create_string_buffer(raw, ATTR_SIZE)


def _open(attr, pid, cpu):
    fd = _libc.syscall(NR_perf_event_open, ctypes.byref(attr), ctypes.c_int(pid), ctypes.c_int(cpu),
                       ctypes.c_int(-1), ctypes.c_ulong(8))          # PERF_FLAG_FD_CLOEXEC
    if fd < 0:
        err = ctypes.get_errno()
        raise PerfWatchError(err, os.strerror(err))
    return fd


def aligned_window(address, length):
    """Debug registers need an aligned 1/2/4/8-byte window. Returns (start, len) covering [address, +length)."""
    if length not in (1, 2, 4, 8):
        raise ValueError('Watch size is 1, 2, 4 or 8 bytes')
    for size in (length, 2, 4, 8):
        if size < length:
            continue
        start = address & ~(size - 1)
        if start + size >= address + length:
            return start, size
    raise ValueError(f'0x{address:X} + {length} crosses an 8-byte boundary; a hardware watch cannot cover it')


class _Ring:
    def __init__(self, fd):
        self.fd = fd
        self.page = mmap.PAGESIZE
        self.size = self.page * PAGES
        self.map = mmap.mmap(fd, self.page * (PAGES + 1), mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

    def drain(self):
        head = struct.unpack_from('<Q', self.map, 1024)[0]
        tail = struct.unpack_from('<Q', self.map, 1032)[0]
        out = []
        while tail < head:
            at = self.page + tail % self.size
            header = self._read(at, 8)
            kind, _misc, size = struct.unpack('<IHH', header)
            if size < 8:
                break
            out.append((kind, self._read(at + 8, size - 8)))
            tail += size
        struct.pack_into('<Q', self.map, 1032, tail)
        return out

    def _read(self, at, n):
        start = at - self.page
        end = start + n
        if end <= self.size:
            return self.map[self.page + start:self.page + end]
        first = self.map[self.page + start:self.page + self.size]
        return first + self.map[self.page:self.page + (end - self.size)]

    def close(self):
        try:
            self.map.close()
        finally:
            os.close(self.fd)


class PerfWatch:
    def __init__(self, pid, address, length, mode='write', max_hits=500):
        self.pid = pid
        self.start, self.size = aligned_window(address, length)
        self.rings, self.lost, self.throttled = [], 0, 0
        self.samples_all, self.samples_game = 0, 0      # diagnostics (0.9.5-alpha.23)
        errors = []
        for how in ('cpu', 'thread'):
            try:
                self._open_all(how, mode)
                self.how = how
                break
            except OSError as exc:
                errors.append(f'{how}: {exc}')
                self.close()
        else:
            raise PerfWatchError(0, 'Kernel hardware watch unavailable (' + '; '.join(errors) + ')')
        # The kernel itself switches each event off after max_hits traps (PERF_EVENT_IOC_REFRESH): a value written
        # millions of times a second costs a few thousand traps, not a slowed game until the next poll.
        self.max_hits = max_hits
        try:
            for ring in self.rings:
                _ioctl(ring.fd, IOC_REFRESH, max_hits)
        except OSError:
            self.close()
            raise

    def _open_all(self, how, mode):
        if how == 'cpu':
            targets = [(-1, cpu) for cpu in sorted(os.sched_getaffinity(0) | set(range(os.cpu_count() or 1)))]
            attr = _attr(self.start, self.size, mode, False)
        else:
            targets = [(int(t), -1) for t in os.listdir(f'/proc/{self.pid}/task')]
            attr = _attr(self.start, self.size, mode, True)
        for pid, cpu in targets:
            try:
                fd = _open(attr, pid, cpu)
            except PerfWatchError as exc:
                if how == 'thread' and exc.errno == 3:      # ESRCH: thread exited meanwhile
                    continue
                raise
            self.rings.append(_Ring(fd))

    def hits(self):
        """New hits: [{'tid', 'rip', 'registers', 'time'}] for the game's pid only."""
        out = []
        for ring in self.rings:
            for kind, body in ring.drain():
                if kind == RECORD_SAMPLE:
                    hit = self._sample(body)
                    if hit:
                        out.append(hit)
                elif kind == RECORD_LOST and len(body) >= 16:
                    self.lost += struct.unpack_from('<Q', body, 8)[0]
                elif kind == RECORD_THROTTLE:
                    self.throttled += 1
        out.sort(key=lambda h: h['time'])
        return out

    def traps(self):
        """Kernel counter: every trap on the watched bytes, any process (read before close)."""
        total = 0
        for ring in self.rings:
            try:
                total += struct.unpack('<Q', os.read(ring.fd, 8))[0]
            except OSError:
                pass
        return total

    def _sample(self, body):
        ip, pid, tid, when, abi = struct.unpack_from('<QIIQQ', body, 0)
        self.samples_all += 1
        if pid != self.pid:
            self.other_pids = getattr(self, 'other_pids', set()) | {pid}
            return None
        self.samples_game += 1
        registers = {'tid': str(tid)}
        if abi:
            values = struct.unpack_from('<%dQ' % len(_REG_ORDER), body, 32)
            registers.update({_REG_NAMES[n]: f'0x{v:X}' for n, v in zip(_REG_ORDER, values)})
        registers['rip'] = f'0x{ip:X}'
        return {'tid': tid, 'rip': f'0x{ip:X}', 'registers': registers, 'time': when}

    def close(self):
        rings, self.rings = self.rings, []
        for ring in rings:
            try:
                _ioctl(ring.fd, IOC_DISABLE)
            except OSError:
                pass
            ring.close()


def _ioctl(fd, request, arg=0):
    import fcntl
    fcntl.ioctl(fd, request, arg)
