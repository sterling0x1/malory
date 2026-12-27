"""Malory VBA-M debugger that never talks to VBA-M's GDB stub. GPL-3.0-or-later.

Why this exists: VBA-M's GDB stub formats replies with ``snprintf(ptr, sizeof(buffer), ...)`` on a moving
pointer. On builds that use glibc's ``_FORTIFY_SOURCE`` (level 3: Arch, recent Fedora/Ubuntu and anything
packaged on them, including AppImages) glibc aborts the WHOLE emulator the first time the stub answers 'g',
a multi-byte 'm', or ANY stop (step, breakpoint, watchpoint hit). Measured against a real v2.2.3 core
(tests/fixtures/gba/vbam_headless.cpp built with -D_FORTIFY_SOURCE=3):

    safe:   qSupported ? qC p<n> m<addr>,1 Z/z M qRcmd H            dies: g  m<addr>,<2+>  s  any stop reply

so on those builds nothing a debugger needs can be done through GDB, and no client-side change helps because
the abort happens inside the emulator while it builds the reply.

This module therefore debugs a stock, unmodified VBA-M from the outside, using only facilities Malory
already relies on for scanning plus ptrace debug registers:

  * guest memory / code      process_vm_readv/writev on the host buffers found through VBA-M's ``memoryMap``
                             (the same validated mapping the scanner uses). Disassembly and patching work on
                             a RUNNING game; nothing is ever stopped.
  * guest registers          the ``reg[]`` array of the emulator core, located by shape (not by symbol) next to
                             the memoryMap table and re-validated against the running game.
  * write / access watch     an x86 hardware debug register on the host address that backs the watched guest
                             byte. On a hit the emulation thread is stopped for a few microseconds, the guest
                             registers are copied, and it is resumed. The guest PC and instruction shown are
                             GUEST ARM/Thumb values, never the host RIP.

NOT available in this mode (the UI says so): pausing, single-step, execution breakpoints, read-only watches
(x86 cannot trap loads without stores). Host-side writes that are not an emulated store (DMA, save-state
loads) also trip the watch; those hits are shown unconfirmed.
"""
from __future__ import annotations

import ctypes
import errno
import os
import queue
import signal
import struct
import threading
import time

from malory_gba_debug import (EWRAM, EWRAM_SIZE, IWRAM, IWRAM_SIZE, GbaDebugError, GbaDebugger,
                                  format_registers, rom_offset, ROM_SIZE)
from malory_mgba_direct import DirectUnavailable, maps_for, read_process, write_process, start_time
from malory_vbam import VbamUnavailable, locate_vbam_map_ram

DR_OFFSET = 848                     # offsetof(struct user, u_debugreg) on x86_64
SYS_TGKILL = 234
REG_COUNT = 17                      # r0-r15 + cpsr (reg[16]) of VBA-M's reg_pair reg[45]
CPSR_MODES = (0x10, 0x11, 0x12, 0x13, 0x17, 0x1B, 0x1F)
_CODE_REGIONS = (0x00, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D)
_REG_SCAN_BLOCK = 0x40000
_REG_FALLBACK_WINDOW = 0x1000000  # Search up to 16 MiB each way when the near-table layout differs.
_REG_FALLBACK_BUDGET = 32 << 20    # Bound extra reads and avoid scanning large game buffers.

PTRACE_PEEKUSER, PTRACE_POKEUSER, PTRACE_CONT, PTRACE_ATTACH, PTRACE_DETACH = 3, 6, 7, 16, 17
WALL_FLAG = 0x40000000

_libc = ctypes.CDLL(None, use_errno=True)
_libc.ptrace.restype = ctypes.c_long
_libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
_libc.syscall.restype = ctypes.c_long


class NativeDebugUnavailable(GbaDebugError):
    pass


# ----------------------------------------------------------------------------- CPU state discovery
def _plausible(words):
    """Could these 17 words be VBA-M's r0..r15 + CPSR? Pure shape test, no emulator symbol needed."""
    sp, lr, pc, cpsr = words[13], words[14], words[15], words[16]
    if (cpsr & 0x1F) not in CPSR_MODES:
        return False
    if (pc >> 24) not in _CODE_REGIONS or pc & 1:
        return False
    if (sp >> 24) not in (0x02, 0x03) or sp & 3:
        return False
    return (lr >> 24) in _CODE_REGIONS


def _reg_scan_ranges(maps, table, radius, scanned=None):
    """Yield aligned readable slices, not whole VMAs (which may exceed 64 MiB)."""
    lo, hi = max(0, table - radius), table + radius
    for m in sorted(maps, key=lambda region: region.start):
        if not m.perms.startswith('rw') or m.end <= lo or m.start >= hi:
            continue
        start, end = max(m.start, lo), min(m.end, hi)
        start += -start % 4
        end -= end % 4
        # The fallback must not charge or rescan bytes read in the first pass.
        overlaps = [(start, end)]
        for earlier_start, earlier_end in scanned or ():
            # Rescan a small border so a 68-byte register block crossing the near/far boundary survives.
            earlier_start += REG_COUNT * 4
            earlier_end -= REG_COUNT * 4
            if earlier_start >= earlier_end:
                continue
            next_ranges = []
            for a, b in overlaps:
                if earlier_end <= a or earlier_start >= b:
                    next_ranges.append((a, b))
                else:
                    if a < earlier_start:
                        next_ranges.append((a, earlier_start))
                    if earlier_end < b:
                        next_ranges.append((earlier_end, b))
            overlaps = next_ranges
        for a, b in overlaps:
            if b - a >= REG_COUNT * 4:
                yield a, b


def _scan_register_candidates(pid, ranges, read_fn, budget):
    found = set()
    bytes_read = 0
    for start, end in ranges:
        for block in range(start, end, _REG_SCAN_BLOCK):
            # Read an overlapping tail so a register file straddling two blocks is not missed.
            size = min(_REG_SCAN_BLOCK + (REG_COUNT - 1) * 4, end - block)
            size -= size % 4
            if size < REG_COUNT * 4 or bytes_read + size > budget:
                return found, bytes_read
            try:
                data = read_fn(pid, block, size)
            except (OSError, DirectUnavailable):
                continue
            if len(data) != size:
                continue
            bytes_read += size
            words = struct.unpack(f'<{size // 4}I', data)
            for i in range(min(len(words) - REG_COUNT + 1, _REG_SCAN_BLOCK // 4)):
                if (words[i + 16] & 0x1F) in CPSR_MODES and _plausible(words[i:i + REG_COUNT]):
                    found.add(block + i * 4)
    return found, bytes_read


def _choose_cpu_state(pid, found, read_fn, samples):
    """Recheck candidates before accepting; reject ties and inconsistent live snapshots."""
    active = dict.fromkeys(found, 0)
    valid = dict.fromkeys(found, 0)
    previous = {}
    for sample in range(max(2, samples)):
        for address in found:
            try:
                data = read_fn(pid, address, REG_COUNT * 4)
                if len(data) != REG_COUNT * 4:
                    continue
                words = struct.unpack('<17I', data)
            except (OSError, DirectUnavailable):
                continue
            if not _plausible(words):
                continue
            valid[address] += 1
            if address in previous:
                # Guest PC movement matters more than unrelated memory movement.
                active[address] += (8 if words[15] != previous[address][15] else 0)
                active[address] += sum(1 for a, b in zip(words, previous[address]) if a != b)
            previous[address] = words
        if sample + 1 < max(2, samples):
            time.sleep(0.02)
    candidates = [at for at in found if valid[at] >= 2]
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        ranked = sorted(candidates, key=lambda at: -active[at])
        if active[ranked[0]] > 0 and active[ranked[0]] > active[ranked[1]]:
            return ranked[0]
    raise NativeDebugUnavailable(f'{len(found)} possible CPU register files; no unique validated ARM state')


def locate_cpu_state(pid, maps, table, read_fn=read_process, window=0x80000, samples=6):
    """Find live guest ARM registers without assuming a particular VBA-M link layout.

    First scan the memoryMap neighbourhood; if empty, search farther through adjacent writable mappings,
    including a *slice* of VMAs larger than 64 MiB. Reads are bounded. Ambiguous candidates are never
    turned into guest PCs or watchpoint attributions.
    """
    near = list(_reg_scan_ranges(maps, table, window))
    found, local_bytes = _scan_register_candidates(pid, near, read_fn, 2 * window + _REG_SCAN_BLOCK)
    if found:
        return _choose_cpu_state(pid, sorted(found), read_fn, samples)
    wider = list(_reg_scan_ranges(maps, table, _REG_FALLBACK_WINDOW, scanned=near))
    found, extra_bytes = _scan_register_candidates(pid, wider, read_fn, _REG_FALLBACK_BUDGET)
    if not found:
        raise NativeDebugUnavailable('No plausible ARM7 CPU register file near VBA-M memoryMap or within '
                                     f'the {(_REG_FALLBACK_WINDOW >> 20)} MiB fallback window '
                                     f'({(local_bytes + extra_bytes) >> 10} KiB inspected)')
    return _choose_cpu_state(pid, sorted(found), read_fn, samples)


# ----------------------------------------------------------------------------- hardware watch (ptrace)
class HwWatch:
    """One write/access debug register armed on every thread of a process.

    All ptrace calls run on ONE dedicated thread (ptrace is bound to the tracing thread). Each trap stops a
    single host thread for as long as it takes to copy the guest registers; every other thread, and the
    kernel's view of the process, keep running. If this thread ever dies the kernel detaches the tracees.
    """

    def __init__(self, pid, host_address, length, access, reg_address, on_event, read_fn=read_process,
                 extra_hosts=()):
        self.pid, self.host, self.length = pid, host_address, length
        self.hosts = list(dict.fromkeys((host_address, *extra_hosts)))
        if len(self.hosts) > 4:
            raise ValueError('x86 supports at most four hardware watch addresses')
        self.access, self.reg_address, self.on_event, self.read_fn = access, reg_address, on_event, read_fn
        self.ready = threading.Event()
        self.error = None
        self.halt = threading.Event()
        self.hits = 0
        self.thread = threading.Thread(target=self._run, name='vbam-hwwatch', daemon=True)

    def start(self, timeout=5.0):
        self.thread.start()
        if not self.ready.wait(timeout):
            self.halt.set()
            raise NativeDebugUnavailable('Timed out arming the hardware watch')
        if self.error:
            raise NativeDebugUnavailable(self.error)

    def stop(self):
        self.halt.set()
        self.thread.join(5)

    # ---- ptrace helpers (only call from the watch thread)
    @staticmethod
    def _pt(request, tid, addr=0, data=0):
        ctypes.set_errno(0)
        result = _libc.ptrace(request, tid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
        if result == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        return result

    def _wait(self, tid, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
            if got:
                return status
            time.sleep(0.0005)
        return None

    def _dr7(self):
        rw = 0b01 if not self.access else 0b11
        ln = {1: 0b00, 2: 0b01, 4: 0b11, 8: 0b10}[self.length]
        value = 0
        for slot in range(len(self.hosts)):
            value |= (1 << (2 * slot)) | (rw << (16 + 4 * slot)) | (ln << (18 + 4 * slot))
        return value

    def _arm(self, tid):
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
        for slot, host in enumerate(self.hosts):
            self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + slot * 8, host)
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, self._dr7())

    def _run(self):
        attached = {}
        try:
            for name in sorted(os.listdir(f'/proc/{self.pid}/task'), key=int):
                tid = int(name)
                try:
                    self._pt(PTRACE_ATTACH, tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    self.error = f'ptrace is not permitted on this process ({exc.strerror})'
                    return
                status = self._wait(tid, 2.0)
                if status is None or not os.WIFSTOPPED(status):
                    try:
                        self._pt(PTRACE_DETACH, tid)
                    except OSError:
                        pass
                    continue
                attached[tid] = True
                try:
                    self._arm(tid)
                except OSError as exc:
                    self.error = f'This system refused the hardware watch ({exc.strerror})'
                    return
            if not attached:
                self.error = 'Could not attach to any VBA-M thread'
                return
            for tid in list(attached):
                self._pt(PTRACE_CONT, tid, 0, 0)
            self.ready.set()
            self._loop(attached)
        except Exception as exc:        # never leave the game attached on an unexpected error
            self.error = self.error or f'Hardware watch failed: {exc}'
        finally:
            self._release(attached)
            self.ready.set()

    def _loop(self, attached):
        idle = 0
        while not self.halt.is_set() and attached:
            busy = False
            for tid in list(attached):
                try:
                    got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
                except ChildProcessError:
                    attached.pop(tid, None)
                    continue
                if not got:
                    continue
                busy = True
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    attached.pop(tid, None)
                    continue
                sig = os.WSTOPSIG(status)
                inject = 0
                if sig == signal.SIGTRAP:
                    dr6 = self._pt(PTRACE_PEEKUSER, tid, DR_OFFSET + 6 * 8)
                    if dr6 & 0xF:
                        self.hits += 1
                        try:
                            raw = self.read_fn(self.pid, self.reg_address, REG_COUNT * 4)
                            self.on_event({'tid': tid, 'regs': list(struct.unpack('<17I', raw)),
                                           'time': time.time(), 'slots': dr6 & 0xF})
                        except (OSError, DirectUnavailable):
                            pass
                        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                elif sig != signal.SIGSTOP:
                    inject = sig
                try:
                    self._pt(PTRACE_CONT, tid, 0, inject)
                except OSError:
                    attached.pop(tid, None)
            if busy:
                idle = 0
            else:
                idle += 1
                time.sleep(0.0005 if idle < 200 else 0.004)

    def _release(self, attached):
        """Stop each still-running thread cleanly, clear DR7 and detach with no signal left pending."""
        for tid in list(attached):
            try:
                _libc.syscall(SYS_TGKILL, self.pid, tid, signal.SIGSTOP)
                for _ in range(6):
                    status = self._wait(tid, 1.0)
                    if status is None or not os.WIFSTOPPED(status):
                        break
                    if os.WSTOPSIG(status) == signal.SIGSTOP:
                        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
                        self._pt(PTRACE_DETACH, tid, 0, 0)
                        break
                    # A trap or other signal raced our SIGSTOP; keep going until our own SIGSTOP arrives so
                    # it cannot be left pending (that would freeze the game after detach).
                    self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    self._pt(PTRACE_CONT, tid, 0, 0)
            except OSError:
                pass
            attached.pop(tid, None)


# ----------------------------------------------------------------------------- debugger
class _Link:
    """Stand-in for the GDB socket: marks the session connected for the shared GbaDebugger code."""

    def close(self):
        pass

    def sendall(self, *_):
        pass

    def settimeout(self, *_):
        pass


class VbamNativeDebugger(GbaDebugger):
    """GbaDebugger front end (same request envelope and result shapes) over native memory + hardware watch."""

    LOOKBACK = 4
    MAX_CONTINUOUS_HITS = 500

    def __init__(self, patch_dir=None, **_):
        super().__init__('vbam', patch_dir=patch_dir)
        self.profile = dict(self.profile, interrupt=False, label='VBA-M (native)',
                            enable='Open the game in VBA-M, bind it in Find, then connect. No GDB setup needed.')
        self.pid = None
        self.mapping = None
        self.reg_address = None
        self._started = None
        self._events = queue.Queue()
        self._watch = None
        self._state_note = ''

    mode = 'native'

    # -------------------------------------------------------------- session
    def _capabilities(self):
        return {'interrupt': False, 'pause': False, 'step': False, 'breakpoints': False, 'rom_writes': True,
                'watch_width': True, 'watch_modes': ['write', 'access'], 'mode_locked_breaks': False,
                'native': True, 'architecture': 'ARM7TDMI (ARMv4T, ARM+Thumb)', 'address_space': 'GBA guest'}

    def _status(self):
        out = super()._status()
        out['mode'] = 'native'
        out['pid'] = self.pid
        if self._state_note:
            out['registers_unavailable'] = self._state_note
        out['note'] = ('Native mode: Malory reads and patches the running game directly and finds writes with a '
                       'hardware watch. It cannot pause, step or set breakpoints (VBA-M\'s own GDB stub aborts on '
                       'most builds). The instruction that touched the address is the one executed just before '
                       'the reported PC.')
        return out

    def _verify(self):
        if self.pid is None or start_time(self.pid) != self._started:
            raise GbaDebugError('VBA-M exited or restarted. Bind the game again in Find.')

    def _require(self):
        if self._socket is None:
            raise GbaDebugError('Connect to VBA-M first.')
        self._verify()

    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        pid = args.get('pid')
        if type(pid) is not int or pid <= 1:
            raise GbaDebugError('Bind the VBA-M process in Find first.')
        try:
            maps = maps_for(pid)
            mapping = locate_vbam_map_ram(pid, maps)
        except (VbamUnavailable, DirectUnavailable, OSError) as exc:
            raise GbaDebugError(f'Could not map this VBA-M process: {exc}') from exc
        self.pid, self.mapping, self._started = pid, mapping, start_time(pid)
        self._state_note = ''
        try:
            self.reg_address = locate_cpu_state(pid, maps, mapping.pointer_slot)
        except NativeDebugUnavailable as exc:
            self.reg_address = None
            self._state_note = str(exc)
        self._socket, self._state = _Link(), 'running'
        self._stop_reason = 'Running (native mode)'
        return self._status()

    def _do_disconnect(self, _args):
        self._stop_watch()
        self._close()
        return self._status()

    def _close(self):
        self._stop_watch()
        super()._close()
        self.pid = self.mapping = self.reg_address = None

    # ----------------------------------------------------- execution control: not available
    def _pause(self):
        return False

    def _continue(self):
        return None

    def _ensure_stopped(self, _what):
        return False

    def _do_pause(self, _args):
        raise GbaDebugError('Native mode cannot pause VBA-M. Use the emulator\'s own pause.')

    def _do_continue(self, _args):
        return self._status()

    def _do_step(self, _args):
        raise GbaDebugError('Native mode cannot single-step. Use mGBA for step debugging, or a VBA-M build without '
                            '_FORTIFY_SOURCE with GDB mode.')

    def _do_break_set(self, _args):
        raise GbaDebugError('Native mode has no execution breakpoints. Use a write watch to find the code.')

    def _do_break_clear(self, _args):
        raise GbaDebugError('Native mode has no execution breakpoints.')

    def _clear_breaks(self):
        self._breaks = {}

    # ----------------------------------------------------------------- guest memory
    def _host(self, address, length):
        """(host address, in-ROM flag) for a guest range; refuses anything that is not plain RAM/ROM."""
        m = self.mapping
        region = address >> 24
        if region == 0x02 and address + length <= EWRAM + EWRAM_SIZE:
            return m.wram + (address - EWRAM)
        if region == 0x03 and address + length <= IWRAM + IWRAM_SIZE:
            return m.iram + (address - IWRAM)
        offset = rom_offset(address)
        if offset is not None and offset + length <= ROM_SIZE:
            return m.rom + offset
        raise GbaDebugError(f'0x{address:08X} is not in GBA ROM, EWRAM or IWRAM (native mode)')

    def _gdb_read(self, address, length):
        self._verify()
        out = bytearray()
        try:
            while len(out) < length:
                take = min(4096, length - len(out))
                out += read_process(self.pid, self._host(address + len(out), take), take)
        except (OSError, DirectUnavailable) as exc:
            raise GbaDebugError(f'Cannot read GBA memory at 0x{address:08X}: {exc}') from exc
        return bytes(out)

    def _gdb_write(self, address, data):
        self._verify()
        try:
            for at in range(0, len(data), 8):
                part = bytes(data[at:at + 8])
                write_process(self.pid, self._host(address + at, len(part)), part)
        except (OSError, DirectUnavailable) as exc:
            raise GbaDebugError(f'VBA-M refused the memory write: {exc}') from exc

    def _read_code(self, address, length):
        self._require()
        return self._gdb_read(address, length)

    # -------------------------------------------------------------------- registers
    def _ensure_cpu_state(self):
        """Retry discovery on demand if the emulator was idle or loading when Connect ran."""
        if self.reg_address is not None:
            return
        self._verify()
        try:
            self.reg_address = locate_cpu_state(self.pid, maps_for(self.pid), self.mapping.pointer_slot)
            self._state_note = ''
        except (NativeDebugUnavailable, DirectUnavailable, OSError) as exc:
            self._state_note = str(exc)

    def _regs_from(self, words, thumb=None):
        thumb = bool(words[16] & 0x20) if thumb is None else thumb
        regs = {f'r{i}': words[i] for i in range(13)}
        regs['sp'], regs['lr'] = words[13], words[14]
        regs['pc'] = (words[15] - (2 if thumb else 4)) & 0xFFFFFFFF   # address of the NEXT instruction (GDB's pc)
        # VBA-M does not continuously sync N/Z/C/V into reg[16]. Mask these stale bits instead of displaying
        # them as trustworthy live flags; keep the instruction-verified Thumb state when supplied by a hit.
        regs['cpsr'] = (words[16] & ~0xF0000020 & 0xFFFFFFFF) | (0x20 if thumb else 0)
        return regs

    @staticmethod
    def _flags_unavailable(rows):
        """Label the VBA-M condition flags as unavailable in the shared register-viewer format."""
        for row in rows or ():
            if row and row[0] == 'cpsr' and ' · ' in row[1]:
                hex_value, flags_and_mode = row[1].split(' · ', 1)
                mode = flags_and_mode.split(' ', 1)[1] if ' ' in flags_and_mode else ''
                row[1] = f'{hex_value} · flags n/a {mode}'.rstrip()
        return rows

    def _hit_record(self, hit):
        record = super()._hit_record(hit)
        self._flags_unavailable(record.get('registers'))
        return record

    def _read_registers(self):
        self._ensure_cpu_state()
        if self.reg_address is None:
            raise GbaDebugError('This VBA-M build\'s CPU registers could not be located: '
                                + (self._state_note or 'no validated ARM state'))
        words = struct.unpack('<17I', read_process(self.pid, self.reg_address, REG_COUNT * 4))
        self._regs = self._regs_from(words)
        return self._regs

    def _do_registers(self, _args):
        self._require()
        regs = self._read_registers()
        return {'registers': self._flags_unavailable(format_registers(regs)),
                'pc': f"0x{regs['pc']:08X}", 'thumb': bool(regs['cpsr'] & 0x20),
                'live': True, 'note': 'Live values from the running game; they change every instruction. VBA-M does '
                                     'not keep N/Z/C/V live in memory, so condition flags are not shown.'}

    # ------------------------------------------------------------------- watching
    def _clear_watch(self):
        self._stop_watch()
        self._trace.pop('point', None)

    def _stop_watch(self):
        watch, self._watch = self._watch, None
        if watch:
            watch.stop()
        while True:
            try:
                self._events.get_nowait()
            except queue.Empty:
                break

    def _do_trace_start(self, args):
        self._require()
        import re
        raw = args.get('address')
        if not isinstance(raw, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,8}', raw):
            raise ValueError('Enter a GBA address (0x…)')
        address, length = int(raw, 16), args.get('length', 4)
        mode = args.get('mode', 'write')
        if length not in (1, 2, 4, 8):
            raise ValueError('Choose a width of 1, 2, 4 or 8 bytes')
        if mode == 'read':
            raise GbaDebugError('PC hardware watches cannot trap reads alone. Choose Writes, or Any (reads and writes).')
        if mode not in ('write', 'access'):
            raise ValueError('Choose Writes or Any')
        if address % length:
            raise GbaDebugError(f'Align the address to the {length}-byte width')
        if (address >> 24) not in (0x02, 0x03):
            raise GbaDebugError('Native watches cover EWRAM (0x02…) and IWRAM (0x03…) only')
        self._ensure_cpu_state()
        if self.reg_address is None:
            raise GbaDebugError('This VBA-M build\'s CPU registers could not be located, so a hit could not be '
                                'attributed to a GBA instruction. Watches are unavailable. '
                                + (self._state_note or 'No validated ARM state.'))
        seconds = min(max(int(args.get('seconds', 60)), 5), 300)
        after_hit = args.get('after_hit', 'pause')
        if after_hit not in ('pause', 'continue'):
            raise ValueError('After a hit: pause or continue')
        if self._trace.get('state') in ('armed', 'stopping'):
            raise GbaDebugError('A watchpoint is already armed; stop it first')
        host = self._host(address, length)
        self._clear_watch()
        self._pending = []
        watch = HwWatch(self.pid, host, length, mode == 'access', self.reg_address, self._events.put)
        watch.start()
        self._watch = watch
        self._trace = {'state': 'armed', 'mode': mode, 'address': f'0x{address:08X}', 'length': length,
                       'seconds': seconds, 'started': time.monotonic(), 'after_hit': after_hit,
                       'total': 0, 'by_pc': {}, 'point': {'type': 0, 'points': []},
                       'covers': f'{length} bytes (hardware)',
                       'note': 'Native mode cannot freeze the game, so "Pause on hit" ends the watch after the '
                               'first hit and keeps its details.' if after_hit == 'pause' else ''}
        self._start_watcher()
        return self._status()

    def _poll(self):
        """Turn the next hardware event into the hit dict the shared trace code consumes."""
        try:
            event = self._events.get_nowait()
        except queue.Empty:
            return None
        words = event['regs']
        address = int(self._trace['address'], 16) if self._trace.get('address') else None
        mode = self._trace.get('mode')
        length = int(self._trace.get('length') or 4)
        guess = bool(words[16] & 0x20)
        best = None
        for thumb in (guess, not guess):        # reg[16] can be stale; the instruction decides
            regs = self._regs_from(words, thumb)
            self._regs, self._stop_pc = regs, regs['pc']
            access = self._find_access(regs['pc'], regs, thumb, mode, address) if address is not None else None
            if access and access.get('confirmed'):
                best = (thumb, regs)
                break
            if best is None:
                best = (thumb, regs)
        thumb, regs = best
        self._regs, self._stop_pc = regs, regs['pc']
        self._stop = {'reason': 'watch', 'mode': mode, 'address': address}
        return {'mode': mode, 'address': address, 'reason': 'watch', 'length': length}

    def _service_trace(self):
        if self._socket is not None:
            try:
                self._verify()
            except GbaDebugError:
                self._close()
                return
        super()._service_trace()

    def _stop_trace(self, final):
        self._clear_watch()
        self._end_trace(final)

    def _do_trace_stop(self, _args):
        self._require()
        if self._trace.get('state') == 'armed':
            self._stop_trace('stopped')
        return self._status()


class VbamDebugRouter:
    """The one VBA-M debugger object main.py talks to: Native mode by default, GDB only when asked for.

    Native mode cannot crash the emulator (it never sends a GDB packet). GDB mode keeps breakpoints, step and
    pause for VBA-M builds without _FORTIFY_SOURCE and stays behind the hardened build check.
    """

    def __init__(self, patch_dir=None):
        self.native = VbamNativeDebugger(patch_dir=patch_dir)
        self.gdb = GbaDebugger('vbam', patch_dir=patch_dir)
        self.active = None

    @property
    def port(self):
        return self.gdb.port

    def _current(self):
        if self.active == 'gdb' and self.gdb._socket is not None:
            return self.gdb, 'gdb'
        return self.native, 'native'

    @staticmethod
    def _tag(reply, mode):
        if reply.get('ok') and isinstance(reply.get('result'), dict):
            reply['result'].setdefault('mode', mode)
            reply['result']['modes'] = ['native', 'gdb']
        return reply

    def request(self, action, args=None):
        args = args if isinstance(args, dict) else {}
        if action == 'connect':
            mode = args.get('mode', 'native')
            if mode not in ('native', 'gdb'):
                return {'ok': False, 'error': 'Choose Native or GDB mode'}
            chosen, other = (self.native, self.gdb) if mode == 'native' else (self.gdb, self.native)
            if other._socket is not None:
                other.close()
            reply = chosen.request('connect', args)
            if reply.get('ok'):
                self.active = mode
            return self._tag(reply, mode)
        dbg, mode = self._current()
        return self._tag(dbg.request(action, args), mode)

    def close(self):
        self.native.close()
        self.gdb.close()
        self.active = None
