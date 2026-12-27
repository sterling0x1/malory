"""Park melonDS's emulation thread at a *clean block boundary* so guest state can be changed under the JIT. GPL-3.0-or-later.

Why: with the JIT on, melonDS keeps guest registers in host registers while a compiled block runs and only writes them
back to ``ARM::R[]`` when the block ends, and it never notices code that was changed behind its back. Writing guest RAM
or ``R[]`` from outside at a random moment therefore either gets overwritten or is ignored.

How: every compiled block ends by writing the new guest PC to ``R[15]`` and then returning (through the JIT's own
epilogue) into melonDS's C++ dispatcher. This module arms an x86 write watch on ``R[15]``; when it fires inside the JIT
code buffer it single-steps the thread until it *returns* out of that buffer. At that instant the emulation thread is
in the C++ dispatcher, between two blocks, and ``R[]``/CPSR of BOTH CPUs are exact (melonDS runs ARM9 and ARM7 on one
emulation thread). The caller then edits guest state while the thread is parked and releases it.

Nothing here needs symbols, so it works on stock builds as long as ptrace is allowed. Only one ptrace user can trace a
process at a time: this cannot run while a hardware write watch (``trace_start``) is armed.
"""
from __future__ import annotations

import ctypes
import errno
import os
import signal
import struct
import threading
import time

from malory_mgba_direct import maps_for, read_process, write_process
from malory_vbam_native_debug import (DR_OFFSET, PTRACE_ATTACH, PTRACE_CONT, PTRACE_DETACH, PTRACE_PEEKUSER,
                                          PTRACE_POKEUSER, SYS_TGKILL, WALL_FLAG, _libc)

PTRACE_GETREGS, PTRACE_SINGLESTEP = 12, 9
RIP, RSP = 16, 19
MAX_STEPS = 400                 # instructions of JIT epilogue we are willing to single-step per attempt


class BoundaryError(RuntimeError):
    """``jit_inactive`` is True when R[15] kept changing but never from compiled code (the interpreter is running)."""
    jit_inactive = False


def _pt(request, tid, addr=0, data=0):
    ctypes.set_errno(0)
    result = _libc.ptrace(request, tid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
    if result == -1 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return result


def _getregs(tid):
    buf = (ctypes.c_ulonglong * 27)()
    ctypes.set_errno(0)
    if _libc.ptrace(PTRACE_GETREGS, tid, None, ctypes.byref(buf)) == -1 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return list(buf)


class Parked:
    """Handed to the caller while the emulation thread is parked at a block boundary."""

    def __init__(self, boundary, tid, started):
        self._b, self.tid, self.started = boundary, tid, started
        self.released = False

    def read(self, address, length):
        return self._b.read_fn(self._b.pid, address, length)

    def write(self, address, data):
        data = bytes(data)
        for at in range(0, len(data), 8):             # write_process takes at most 8 bytes
            self._b.write_fn(self._b.pid, address + at, data[at:at + 8])

    def release(self):
        """Let the emulation thread run again (idempotent). The caller may keep polling guest memory afterwards."""
        if self.released:
            return
        self.released = True
        self._b._resume(self.tid)


class Boundary:
    def __init__(self, pid, trap_host, read_fn=read_process, write_fn=write_process, timeout=6.0):
        self.pid, self.trap_host, self.read_fn, self.write_fn, self.timeout = pid, trap_host, read_fn, write_fn, timeout
        self.attached = {}
        self.attempts = 0
        self.outside = 0
        self.inside = 0

    # ------------------------------------------------------------------ public
    def run(self, action, interpreter_action=None):
        """Run ``action(parked)`` with the emulation thread parked; returns its result.

        All ptrace work happens on one short-lived thread, because ptrace requests must come from the tracer thread."""
        box = {}

        def work():
            try:
                box['value'] = self._session(action, interpreter_action)
            except BaseException as exc:      # noqa: BLE001 - re-raised on the caller's thread
                box['error'] = exc
        thread = threading.Thread(target=work, name='melon-boundary', daemon=True)
        thread.start()
        thread.join(self.timeout + 30)
        if thread.is_alive():
            raise BoundaryError('Timed out while parked at a block boundary')
        if 'error' in box:
            raise box['error']
        return box.get('value')

    # ------------------------------------------------------------------ internals
    def _wait(self, tid, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
            except ChildProcessError:
                return None
            if got:
                return status
            time.sleep(0.0003)
        return None

    def _attach_all(self):
        for name in sorted(os.listdir(f'/proc/{self.pid}/task'), key=int):
            tid = int(name)
            try:
                _pt(PTRACE_ATTACH, tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                raise BoundaryError('ptrace is not permitted on this process (is a watch already running?): '
                                    f'{exc.strerror}')
            status = self._wait(tid, 2.0)
            if status is None or not os.WIFSTOPPED(status):
                try:
                    _pt(PTRACE_DETACH, tid)
                except OSError:
                    pass
                continue
            self.attached[tid] = True
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 0 * 8, self.trap_host)
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 1 | (0b01 << 16) | (0b11 << 18))   # write, 4 bytes
        if not self.attached:
            raise BoundaryError('Could not attach to any melonDS thread')

    def _exec_ranges(self):
        rows = []
        for m in maps_for(self.pid):
            if 'x' in m.perms and (not m.name or m.name.startswith('/memfd') or m.name.startswith('/dev/shm')):
                rows.append((m.start, m.end))
        return rows

    def _resume(self, tid):
        try:
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
            _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
            _pt(PTRACE_CONT, tid, 0, 0)
        except OSError:
            pass

    def _step_out(self, tid, region):
        """Single-step out of the JIT region and on to the ``ret`` that hands control back to melonDS's C++ dispatcher.

        A block ends with ``jmp`` to a small epilogue in the emulator binary (rsp unchanged) which pops the saved host
        registers and executes ``ret``; a call-out to a C++ helper (slow-path memory access, interpreter fallback) is
        recognised by rsp going DOWN and abandoned. True when parked right after that ``ret``."""
        lo, hi = region
        regs = _getregs(tid)
        if not lo <= regs[RIP] < hi:
            return False
        left_jit = False
        for _ in range(MAX_STEPS):
            before_rsp, before_rip = regs[RSP], regs[RIP]
            _pt(PTRACE_SINGLESTEP, tid, 0, 0)
            status = self._wait(tid, 1.0)
            if status is None or not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP:
                return False
            regs = _getregs(tid)
            inside = lo <= regs[RIP] < hi
            if not left_jit:
                if inside:
                    continue
                if regs[RSP] < before_rsp:
                    return False                       # a call out of the block, not its exit
                left_jit = True
                if self._is_ret(before_rip) and regs[RSP] > before_rsp:
                    return True
                continue
            if inside:
                return False                           # the epilogue went back into JIT code: not an exit
            if self._is_ret(before_rip):
                return True
        return False

    def _is_ret(self, address):
        try:
            return self.read_fn(self.pid, address, 1) == b'\xc3'
        except OSError:
            return False

    def _session(self, action, interpreter_action=None):
        try:
            self._attach_all()
            deadline = time.monotonic() + self.timeout
            regions = self._exec_ranges()
            for tid in list(self.attached):
                _pt(PTRACE_CONT, tid, 0, 0)
            parked = None
            while parked is None and time.monotonic() < deadline and self.attached:
                busy = False
                for tid in list(self.attached):
                    try:
                        got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
                    except ChildProcessError:
                        self.attached.pop(tid, None)
                        continue
                    if not got:
                        continue
                    busy = True
                    if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                        self.attached.pop(tid, None)
                        continue
                    sig = os.WSTOPSIG(status)
                    inject = 0
                    if sig == signal.SIGTRAP:
                        dr6 = _pt(PTRACE_PEEKUSER, tid, DR_OFFSET + 6 * 8)
                        _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                        if dr6 & 1:
                            self.attempts += 1
                            rip = _getregs(tid)[RIP]
                            region = next((r for r in regions if r[0] <= rip < r[1]), None)
                            if region is None:
                                regions = self._exec_ranges()            # the JIT buffer may have been (re)mapped
                                region = next((r for r in regions if r[0] <= rip < r[1]), None)
                            if region is None:
                                self.outside += 1
                                if self.outside >= 300 and not self.inside:
                                    if interpreter_action is not None:
                                        # Keep this writing thread stopped for the
                                        # caller's compare/write; never detach and
                                        # then perform an unguarded live store.
                                        action = interpreter_action
                                        parked = Parked(self, tid, time.monotonic())
                                        break
                                    err = BoundaryError('melonDS is running its interpreter, not the JIT')
                                    err.jit_inactive = True
                                    raise err
                            else:
                                self.inside += 1
                            if region is not None and self._step_out(tid, region):
                                parked = Parked(self, tid, time.monotonic())
                                break
                    elif sig != signal.SIGSTOP:
                        inject = sig
                    try:
                        _pt(PTRACE_CONT, tid, 0, inject)
                    except OSError:
                        self.attached.pop(tid, None)
                if not busy:
                    time.sleep(0.0003)
            if parked is None:
                raise BoundaryError('The emulation thread never reached a clean block boundary '
                                    f'({self.attempts} attempts). Is the game running with the JIT on?')
            # stop the watch everywhere so only this one parked thread is held
            for tid in list(self.attached):
                try:
                    _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
                except OSError:
                    pass
            try:
                return action(parked)
            finally:
                parked.release()
        finally:
            self._detach_all()

    def _detach_all(self):
        for tid in list(self.attached):
            try:
                try:
                    _getregs(tid)                    # only succeeds while the thread is in a ptrace stop
                    _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
                    _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    _pt(PTRACE_DETACH, tid, 0, 0)
                    self.attached.pop(tid, None)
                    continue
                except OSError:
                    pass
                _libc.syscall(SYS_TGKILL, self.pid, tid, signal.SIGSTOP)
                for _ in range(8):
                    status = self._wait(tid, 1.0)
                    if status is None or not os.WIFSTOPPED(status):
                        break
                    if os.WSTOPSIG(status) == signal.SIGSTOP:
                        _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
                        _pt(PTRACE_DETACH, tid, 0, 0)
                        break
                    _pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    _pt(PTRACE_CONT, tid, 0, 0)
            except OSError:
                pass
            self.attached.pop(tid, None)
