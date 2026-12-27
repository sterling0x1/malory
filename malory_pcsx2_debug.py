"""Malory PS2 debugger for a STOCK PCSX2 (no custom build, no plug-in, no GDB stub in the emulator). GPL-3.0-or-later.

PCSX2 has no remote debugger. Malory therefore runs its own small GDB server (``Pcsx2Stub``) inside the plugin
and answers the existing MIPS debugger client (the one used for DuckStation) from three stock facilities:

  memory     the 32 MiB EE RAM, located in the PCSX2 process by matching PINE reads (malory_pcsx2)
  registers  PCSX2's EE register file ``cpuRegs``, located by shape
  stops      x86 hardware debug registers set with ptrace on the host bytes that back guest RAM:
               * write/read watch  -> a trap the moment the emulated CPU touches the watched bytes
               * breakpoint        -> a READ watch on the instruction word: PCSX2's EE INTERPRETER fetches every
                                      instruction from RAM, so the trap fires as the instruction is fetched and before
                                      it runs. The thread is then kept stopped (a real pause) until Continue.
               * pause / step      -> the same fetch trap on the instruction(s) the CPU will fetch next

What needs PCSX2's EE Interpreter (Settings > Advanced > EmotionEngine: Interpreter): breakpoints, pause, step and
exact register values. With the recompiler the compiled code does not fetch instructions from RAM and keeps
registers in host registers, so Malory falls back to a "soft" stop: the game keeps running, memory and
patching still work, a watch hit names the compiled block it happened in, and the status says so.

Not verified against a real PCSX2: PINE framing, the cpuRegs layout and the interpreter's fetch order (it advances
pc by 4 before fetching) are modelled by tests/fixtures/ps2/fake_pcsx2.c from PCSX2's source as recalled.
"""
from __future__ import annotations

import errno
import os
import queue
import re
import select
import signal
import socket
import struct
import threading
import time

from malory_gba_debug import GbaDebugError, PROFILES
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process
from malory_mips import decode_mips, effective_address, mem_access, touched_range, written_regs
from malory_pcsx2 import (EE_RAM_SIZE, REGS_SIZE, PC_OFF, CP0_OFF, HI_OFF, LO_OFF, Pcsx2Error, ee_offset,
                              locate_instance, locate_regs, parse_regs, probe, read_big, view_hosts)
from malory_pine import PineClient, PineError
from malory_ps1_debug import NOP, Ps1Debugger, format_mips_registers
from malory_vbam_native_debug import (DR_OFFSET, PTRACE_ATTACH, PTRACE_CONT, PTRACE_DETACH, PTRACE_PEEKUSER,
                                          PTRACE_POKEUSER, SYS_TGKILL, WALL_FLAG, NativeDebugUnavailable, _libc)
import ctypes

RW_WRITE, RW_ACCESS = 0b01, 0b11
LEN_BITS = {1: 0b00, 2: 0b01, 4: 0b11, 8: 0b10}
SLOTS = 4
PAUSE_ROUNDS, PAUSE_WAIT = 6, 0.15
STEP_WAIT = 1.0

PROFILE = {
    'label': 'PCSX2', 'port': 0, 'interrupt': True, 'read_chunk': 4096, 'write_chunk': 512,
    'watch_width': True, 'rom_writes': False, 'mode_locked_breaks': False,
    'enable': 'Open the game in PCSX2 with PINE enabled (Settings > Advanced > PINE), bind it in Find, then connect. '
              'For breakpoints, pause and step also set Settings > Advanced > EmotionEngine to Interpreter.',
}
PROFILES['pcsx2'] = PROFILE
SLOTS_FULL = ('No free CPU debug slot: PCSX2 breakpoints and watches share four (a breakpoint can need two until '
              'Malory has seen which RAM mapping the CPU uses). Clear one first.')
STUB_ERRORS = {'E0E': SLOTS_FULL, 'E11': 'Breakpoints and watches work on PS2 main RAM only (0x00000000-0x01FFFFFF), '
                                         'aligned to their width.',
               'E12': 'That instruction sits in a branch delay slot. Put the breakpoint on the branch just before it.',
               'E13': 'Malory cannot place a breakpoint on this exact instruction safely (its trap would straddle a '
                      'CPU cache line). Use the instruction just before or after it.'}
INTERPRETER_HINT = ('Optional: PCSX2\'s EE Interpreter (Tools > Show Advanced Settings, then Settings > Advanced > '
                    'EmotionEngine: untick Enable Recompiler) makes stops use CPU debug registers instead of a code '
                    'loop, but runs far slower. Malory does not need it.')
RECOMPILER_NOTE = ('Full-speed mode (PCSX2 recompiler): breakpoints, Pause and Step park the EE on a two-instruction '
                   'loop that Malory writes over the instruction and removes again; the registers PCSX2 stores '
                   'there are exact. A watch hit is proven by briefly trapping the candidate instructions of that '
                   'block, so the first row may say "candidate" for a moment before it says "confirmed".')


# ============================================================================ ptrace
class EeTracer:
    """Owns every ptrace call (they are bound to one thread). Attached only while a point is armed or a thread is
    held, so an idle debugger costs PCSX2 nothing."""

    def __init__(self, pid, regs_host, read_fn=read_process, decide=None, capture=None):
        self.pid, self.regs_host, self.read_fn = pid, regs_host, read_fn
        self.decide = decide or (lambda event: 'continue')
        self.capture = capture        # optional: extra fields for a hit, read while the thread is stopped
        self._cmds = queue.Queue()
        self._thread = None
        self._attached = {}
        self._points = []          # [(host, length, rw)]
        self.held = None           # (tid, event)
        self.held_event = threading.Event()
        self.halt = threading.Event()
        self.hits = 0

    # ------------------------------------------------------------- any thread
    def _ensure(self):
        if self._thread is None or not self._thread.is_alive():
            self.halt.clear()
            self._thread = threading.Thread(target=self._run, name='pcsx2-ptrace', daemon=True)
            self._thread.start()

    def call(self, op, *args, timeout=6.0):
        self._ensure()
        done, box = threading.Event(), {}
        self._cmds.put((op, args, done, box))
        if not done.wait(timeout):
            raise NativeDebugUnavailable('The PCSX2 debug thread did not answer')
        if 'error' in box:
            raise box['error']
        return box.get('result')

    def set_points(self, points):
        return self.call('points', list(points))

    def resume(self):
        return self.call('resume')

    def wait_hold(self, timeout):
        return self.held if self.held_event.wait(timeout) else None

    def close(self):
        if self._thread is not None and self._thread.is_alive():
            try:
                self.call('close', timeout=8)
            except Exception:
                pass
            self.halt.set()
            self._thread.join(5)

    # ------------------------------------------------------------- ptrace thread
    @staticmethod
    def _pt(request, tid, addr=0, data=0):
        ctypes.set_errno(0)
        result = _libc.ptrace(request, tid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
        if result == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        return result

    @staticmethod
    def _wait(tid, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
            except ChildProcessError:
                return None
            if got:
                return status
            time.sleep(0.0002)
        return None

    def _dr7(self):
        value = 0
        for slot, (_host, length, rw) in enumerate(self._points[:SLOTS]):
            value |= (1 << (2 * slot)) | (rw << (16 + 4 * slot)) | (LEN_BITS[length] << (18 + 4 * slot))
        return value

    def _arm(self, tid):
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
        for slot, (host, _length, _rw) in enumerate(self._points[:SLOTS]):
            self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + slot * 8, host)
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
        self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, self._dr7())

    def _attach(self):
        for name in sorted(os.listdir(f'/proc/{self.pid}/task'), key=int):
            tid = int(name)
            try:
                self._pt(PTRACE_ATTACH, tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                self._detach_all()
                raise NativeDebugUnavailable(f'ptrace is not permitted on PCSX2 ({exc.strerror})') from exc
            status = self._wait(tid, 2.0)
            if status is None or not os.WIFSTOPPED(status):
                try:
                    self._pt(PTRACE_DETACH, tid)
                except OSError:
                    pass
                continue
            self._attached[tid] = True
            try:
                self._arm(tid)
            except OSError as exc:
                self._detach_all()
                raise NativeDebugUnavailable(f'This system refused the hardware debug registers ({exc.strerror})') from exc
            self._pt(PTRACE_CONT, tid, 0, 0)
        if not self._attached:
            raise NativeDebugUnavailable('Could not attach to any PCSX2 thread')

    def _stop_thread(self, tid):
        """Bring a running tracee to a SIGSTOP stop. Racing traps are dropped (one hit may be missed)."""
        _libc.syscall(SYS_TGKILL, self.pid, tid, signal.SIGSTOP)
        for _ in range(8):
            status = self._wait(tid, 1.0)
            if status is None:
                return False
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                self._attached.pop(tid, None)
                return False
            if os.WSTOPSIG(status) == signal.SIGSTOP:
                return True
            if os.WSTOPSIG(status) == signal.SIGTRAP:
                self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                self._pt(PTRACE_CONT, tid, 0, 0)
            else:
                self._pt(PTRACE_CONT, tid, 0, os.WSTOPSIG(status))
        return False

    def _rearm_all(self):
        held = self.held[0] if self.held else None
        for tid in list(self._attached):
            try:
                if tid == held:
                    self._arm(tid)
                elif self._stop_thread(tid):
                    self._arm(tid)
                    self._pt(PTRACE_CONT, tid, 0, 0)
            except OSError:
                self._attached.pop(tid, None)

    def _detach_all(self):
        held = self.held[0] if self.held else None
        for tid in list(self._attached):
            try:
                if tid == held or self._stop_thread(tid):
                    self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 7 * 8, 0)
                    self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    self._pt(PTRACE_DETACH, tid, 0, 0)
            except OSError:
                pass
            self._attached.pop(tid, None)
        self.held = None
        self.held_event.clear()

    def _command(self, op, args):
        if op == 'points':
            self._points = list(args[0])[:SLOTS]
            if self._points and not self._attached:
                self._attach()
            elif self._attached:
                self._rearm_all()
                if not self._points and self.held is None:
                    self._detach_all()
            return True
        if op == 'resume':
            if self.held:
                tid = self.held[0]
                self.held = None
                self.held_event.clear()
                try:
                    self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    self._pt(PTRACE_CONT, tid, 0, 0)
                except OSError:
                    self._attached.pop(tid, None)
            if not self._points and self._attached:
                self._detach_all()
            return True
        if op == 'close':
            self._points = []
            self._detach_all()
            self.halt.set()
            return True
        raise ValueError(op)

    def _poll(self):
        busy = False
        held = self.held[0] if self.held else None
        for tid in list(self._attached):
            if tid == held:
                continue
            try:
                got, status = os.waitpid(tid, os.WNOHANG | WALL_FLAG)
            except ChildProcessError:
                self._attached.pop(tid, None)
                continue
            if not got:
                continue
            busy = True
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                self._attached.pop(tid, None)
                continue
            sig, inject = os.WSTOPSIG(status), 0
            try:
                if sig == signal.SIGTRAP:
                    dr6 = self._pt(PTRACE_PEEKUSER, tid, DR_OFFSET + 6 * 8)
                    self._pt(PTRACE_POKEUSER, tid, DR_OFFSET + 6 * 8, 0)
                    if dr6 & 0xF:
                        self.hits += 1
                        try:
                            raw = self.read_fn(self.pid, self.regs_host, REGS_SIZE) if self.regs_host else b''
                        except (OSError, DirectUnavailable):
                            raw = b''
                        event = {'tid': tid, 'slots': dr6 & 0xF, 'raw': raw, 'time': time.time()}
                        if self.capture is not None:
                            try:
                                event.update(self.capture(tid))
                            except Exception:
                                pass
                        if self.held is None and self.decide(event) == 'hold':
                            self.held = (tid, event)
                            self.held_event.set()
                            held = tid
                            continue
                elif sig != signal.SIGSTOP:
                    inject = sig
                self._pt(PTRACE_CONT, tid, 0, inject)
            except OSError:
                self._attached.pop(tid, None)
        return busy

    def _run(self):
        try:
            while not self.halt.is_set():
                busy = False
                while True:
                    try:
                        op, args, done, box = self._cmds.get_nowait()
                    except queue.Empty:
                        break
                    busy = True
                    try:
                        box['result'] = self._command(op, args)
                    except Exception as exc:          # handed back to the caller
                        box['error'] = exc
                    done.set()
                if self._attached:
                    busy |= self._poll()
                if not busy:
                    time.sleep(0.0003 if self._attached else 0.003)
        finally:
            try:
                self._detach_all()
            except Exception:
                pass


# ============================================================================ GDB server
def _checksum(data):
    return f'{sum(data) & 255:02x}'.encode()


def _branch_target(word, address, regs):
    """Where a MIPS branch/jump at ``address`` goes when taken (regs: r0..r31 values), else None."""
    op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
    imm = word & 0xFFFF
    rel = (address + 4 + ((imm - 0x10000 if imm & 0x8000 else imm) << 2)) & 0xFFFFFFFF
    if op in (2, 3):
        return ((address + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
    if op == 0 and (word & 0x3F) in (8, 9):
        return regs.get(f'r{rs}', 0) & 0xFFFFFFFC
    if op in (4, 5, 6, 7, 20, 21, 22, 23) or (op == 1 and rt in (0, 1, 2, 3, 16, 17, 18, 19)):
        return rel
    return None


LOOP_WORD = 0x1000FFFF                 # beq zero, zero, -1: branch to itself
LOOP_BYTES = struct.pack('<II', LOOP_WORD, 0)       # + nop in its delay slot
LOOP4, NOP4 = struct.pack('<I', LOOP_WORD), bytes(4)
LOOP_POLL = 0.002
LOOP_PAUSE_ROUNDS, LOOP_PAUSE_WAIT = 5, 0.25
LEAVE_WAIT = 0.3
CONFIRM_SECONDS = 3.0


def splits_line(address):
    """A loop's two words would straddle a 64-byte cache line: one write cannot change both at the same instant."""
    return address % 64 == 60


def _is_branch(word):
    op, rt = word >> 26, (word >> 16) & 31
    return (op in (2, 3, 4, 5, 6, 7, 20, 21, 22, 23) or (op == 0 and (word & 0x3F) in (8, 9))
            or (op == 1 and rt in (0, 1, 2, 3, 16, 17, 18, 19)))


def _signed64(value):
    value &= 0xFFFFFFFFFFFFFFFF
    return value - (1 << 64) if value >> 63 else value


def _taken(word, gpr):
    """Would this branch be taken with these 64-bit registers? Jumps always are."""
    op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
    a, b = _signed64(gpr[rs]), _signed64(gpr[rt])
    if op in (2, 3) or (op == 0 and (word & 0x3F) in (8, 9)):
        return True
    if op in (4, 20):
        return a == b
    if op in (5, 21):
        return a != b
    if op in (6, 22):
        return a <= 0
    if op in (7, 23):
        return a > 0
    if op == 1:
        return a < 0 if rt in (0, 2, 16, 18) else a >= 0
    return False


class Pcsx2Stub:
    """A GDB remote server over a socketpair. One thread serves the client; the EeTracer owns ptrace.

    Two ways to stop the EE, chosen automatically:
      interpreter  hardware read-trap on the instruction fetch (exact, no code change)
      recompiler   a two-word trap loop (``beq zero,zero,-1; nop``) written through PINE, so PCSX2 recompiles it.
                   The loop is its own compiled block, so PCSX2 has stored every register when the CPU spins there:
                   registers are exact and the game runs at full speed until it reaches the loop.
    """

    def __init__(self, pid, inst, regs_host, read_fn=read_process, write_fn=write_process, pine_path=None):
        self.pid, self.inst, self.regs_host = pid, inst, regs_host
        self.read_fn, self.write_fn = read_fn, write_fn
        self.pine_path = pine_path or inst.socket_path
        self.bases = list(inst.bases)
        self.views = [(d, list(r)) for d, r in (inst.views or tuple((b, ((0, EE_RAM_SIZE),)) for b in inst.bases))]
        self.write_deltas = None    # views the EE was SEEN writing through (learn_paths); None = not learned
        self.dr_ok = None           # a CPU debug register trap fired at all (on PCSX2's own pc store)
        self.learn_note = ''
        self._probe_hits = []
        self.error = ''             # last failure inside the server thread (shown in the status)
        self.arm_seq = 0
        self.write_note = ''
        self.cpu_sample = {}
        self.armed_watches = 0
        self.server, self.client = socket.socketpair()
        self.tracer = EeTracer(pid, regs_host, read_fn, decide=self._decide)
        self.breaks = {}            # guest address -> True
        self.watches = {}           # (guest address, length) -> 2 write | 3 read | 4 access
        self.state = 'soft'         # soft (nothing stopped) | running | held
        self.interp = None          # PCSX2 EE interpreter in use: True / False / None (not known yet)
        self.alias = None           # host RAM base the interpreter fetches from
        self.temp = None            # {'kind': 'pause'|'step', 'addresses': set()} while pausing or stepping
        self._meta = []             # per armed slot: dict(kind, guest, alias, length, z)
        self.stop = None            # last stop: dict(kind, address, pc, ...)
        self.note = ''
        self.force_hard = False     # next interrupt tries a real pause even after the recompiler was detected
        self.loops = set()          # trap loops currently written (start addresses), derived by _sync()
        self.saved = {}             # word address -> the game's own 4 bytes under a word Malory changed
        self.written = {}           # word address -> the 4 bytes Malory last wrote there
        self.wanted = set()         # temporary loops (pause / step targets)
        self.leaving = None         # breakpoint just released; kept out until the EE has left it
        self.spin = None            # guest address the EE is spinning on (recompiler stop)
        self.closing = False
        self.loops_ok = None        # PCSX2 recompiled a trap loop written over PINE: True / None (not seen yet)
        self.confirming = {}        # candidate address -> block pc, while proving which store hit a watch
        self.confirm_until = 0.0
        self.confirmed = {}         # block pc -> {'address', 'text', 'ea', 'kind'}
        self.closed = threading.Event()
        self._lock = threading.RLock()
        self._thread = threading.Thread(target=self._serve, name='pcsx2-gdb', daemon=True)
        self._thread.start()

    # ---------------------------------------------------------------- memory
    def _host(self, guest, length, base=None):
        offset = ee_offset(guest, length)
        if offset is None:
            return None
        return (base if base is not None else self.bases[0]) + offset

    def _raw_read(self, address, length):
        host = self._host(address, length)
        if host is None:
            return None
        try:
            data = self.read_fn(self.pid, host, length)
        except (OSError, DirectUnavailable):
            return None
        return bytes(data) if len(data) == length else None

    def _overlay(self, address, data):
        """Show the game's own bytes where Malory wrote a trap loop."""
        if not self.saved or data is None:
            return data
        out = bytearray(data)
        for at, original in self.saved.items():
            for i in range(4):
                index = at + i - address
                if 0 <= index < len(out):
                    out[index] = original[i]
        return bytes(out)

    def read_guest(self, address, length):
        data = self._raw_read(address, length)
        if data is None and self.state != 'held':
            try:
                pine = PineClient(self.pine_path, timeout=0.5)
                try:
                    data = pine.read_bytes(address, length)
                finally:
                    pine.close()
            except PineError:
                data = None
        return self._overlay(address, data)

    def _direct_write(self, host, data):
        try:
            self.write_fn(self.pid, host, data)
            return True
        except (OSError, DirectUnavailable):
            pass
        try:                                   # a write-protected (translated) page: /proc/<pid>/mem may still write
            fd = os.open(f'/proc/{self.pid}/mem', os.O_RDWR)
            try:
                return os.pwrite(fd, data, host) == len(data)
            finally:
                os.close(fd)
        except OSError:
            return False

    def _pine_write(self, address, data):
        """PCSX2's own memory write (recompiled code that covers it is dropped), then a direct read-back."""
        try:
            pine = PineClient(self.pine_path, timeout=0.8)
            try:
                pine.write_bytes(address, data)
            finally:
                pine.close()
        except PineError:
            return False
        return self._raw_read(address, len(data)) == data

    def write_guest(self, address, data):
        # A byte under a trap loop belongs to the saved original until the loop goes; memory keeps the loop.
        data = bytearray(data)
        for at in list(self.saved):
            saved = bytearray(self.saved[at])
            touched = False
            for i in range(4):
                index = at + i - address
                if 0 <= index < len(data):
                    saved[i] = data[index]
                    data[index] = self.written[at][i]
                    touched = True
            if touched:
                self.saved[at] = bytes(saved)
        data = bytes(data)
        if self.state != 'held' or self.spin is not None:
            if self._pine_write(address, data):
                return True
        hosts = [self._host(address, len(data), base) for base in self.bases]
        if None in hosts:
            return False
        return self._direct_write(hosts[0], data)

    def live_regs(self):
        if not self.regs_host:
            return None
        try:
            raw = self.read_fn(self.pid, self.regs_host, REGS_SIZE)
        except (OSError, DirectUnavailable):
            return None
        return parse_regs(raw) if len(raw) >= REGS_SIZE else None

    def live_pc(self):
        if not self.regs_host:
            return None
        try:
            raw = self.read_fn(self.pid, self.regs_host + PC_OFF, 4)
        except (OSError, DirectUnavailable):
            return None
        return struct.unpack('<I', raw)[0] if len(raw) == 4 else None

    def regs_view(self):
        """{'r0'..'r31','sr','lo','hi','badvaddr','cause','pc'} as the MIPS client expects (low 32 bits)."""
        regs = self.live_regs()
        if regs is None:                    # registers not found in this PCSX2: keep the debugger usable, zeros
            return {**{f'r{i}': 0 for i in range(32)}, 'sr': 0, 'lo': 0, 'hi': 0, 'badvaddr': 0, 'cause': 0, 'pc': 0}
        out = {f'r{i}': regs['gpr'][i] & 0xFFFFFFFF for i in range(32)}
        out.update(sr=regs['cp0'][12], lo=regs['lo'] & 0xFFFFFFFF, hi=regs['hi'] & 0xFFFFFFFF,
                   badvaddr=regs['cp0'][8], cause=regs['cp0'][13], pc=regs['pc'])
        if self.state == 'held' and self.stop and self.stop.get('kind') in ('break', 'pause', 'step'):
            out['pc'] = self.stop['address']         # stopped BEFORE this instruction ran
        return out

    # ---------------------------------------------------------------- trap loops (recompiler)
    def _loop_mode(self):
        return self.interp is not True

    def _word(self, address):
        data = self.read_guest(address, 4)
        return int.from_bytes(data, 'little') if data else None

    def in_delay_slot(self, address):
        word = self._word((address - 4) & 0xFFFFFFFF)
        return word is not None and _is_branch(word)

    def _effective(self):
        """Loops to have in memory now. The spin location first; a loop is skipped when its words would touch
        another chosen loop (its delay slot would hold a branch) or it sits in a delay slot itself."""
        if self.closing:
            return []                               # teardown: every loop goes, atomically restored by _emit
        here = self._match(self.live_pc(), self.loops) if self.loops else None
        current = here if here is not None and here != self.leaving else None   # never pull a loop out from under the EE
        order = ([current] if current is not None else []) + ([self.spin] if self.spin is not None else [])
        order += sorted(self.wanted) + sorted(self.confirming)
        if self._loop_mode():
            order += sorted(self.breaks)
        chosen = []
        for address in order:
            if address is None or address == self.leaving or address in chosen:
                continue
            if any(abs(address - other) == 4 for other in chosen):
                continue
            if address not in (self.spin, current) and (self.in_delay_slot(address) or splits_line(address)):
                continue
            chosen.append(address)
        return chosen

    def _emit(self, changes):
        """Order the word changes so the EE never runs a half-written loop:
        each loop's two words change in one 64-bit write; changes away from the loop the EE is in go first."""
        physical = self.spin if self.spin is not None else self.leaving
        busy = {physical, physical + 4} if physical is not None else set()
        ops, done = [], set()
        for address in sorted(changes):
            if address in done:
                continue
            pair = address + 4
            if pair in changes and pair not in done and not splits_line(address):
                ops.append((address, changes[address] + changes[pair]))
                done.update((address, pair))
            else:
                ops.append((address, changes[address]))
                done.add(address)
        return sorted(ops, key=lambda op: bool({op[0], op[0] + len(op[1]) - 4} & busy))

    def _sync(self):
        """Make memory match the wanted loops: new loop words first, then put the game's code back."""
        chosen = self._effective()
        desired = {}
        for address in chosen:
            desired.setdefault(address + 4, NOP4)
        for address in chosen:
            desired[address] = LOOP4
        changes, sets = {}, []
        for address, word in desired.items():
            if address not in self.saved:
                current = self._raw_read(address, 4)
                if current is None:
                    continue
                self.saved[address], self.written[address] = current, current
            if self.written[address] != word:
                changes[address] = word
                sets.append((address, word))
        for address in list(self.saved):
            if address in desired:
                continue
            current = self._raw_read(address, 4)
            if current == self.written[address] and current != self.saved[address]:
                changes[address] = self.saved[address]
            # else: never ours to restore (the game rewrote it) or already the original
            self.saved.pop(address, None)
            self.written.pop(address, None)
        items = self._emit(changes)
        if items:
            self._write_items(items)
            for address, word in sets:
                self.written[address] = word
        self.loops = {a for a in chosen if self.written.get(a) == LOOP4}
        return self.loops

    def _write_items(self, items):
        """PINE batch first (PCSX2's own write: recompiled code covering it is dropped). If PCSX2 refuses it, the
        ops go one by one; a refused 64-bit op is split into two 32-bit writes (second word first: never a
        branch in a delay slot). Direct process writes only as the very last resort, and that is reported, because
        the recompiler would not notice them."""
        try:
            pine = PineClient(self.pine_path, timeout=0.8)
        except PineError as exc:
            pine, failed = None, str(exc)
        try:
            if pine is not None:
                try:
                    pine.write_words(items)
                    self.write_note = ''
                    return True
                except PineError as exc:
                    failed = str(exc)
                for address, data in items:
                    try:
                        pine.write_words([(address, data)])
                        continue
                    except PineError:
                        pass
                    if len(data) == 8:
                        try:
                            pine.write_words([(address + 4, data[4:]), (address, data[:4])])
                            self.write_note = 'PCSX2 refused a 64-bit PINE write; Malory used two 32-bit writes.'
                            continue
                        except PineError:
                            pass
                    self._direct_write(self._host(address, len(data)), data)
                    self.write_note = ('PCSX2 refused a PINE write; the code was changed directly, which the '
                                       'recompiler may not notice (' + failed + ').')
                return False
            for address, data in items:
                self._direct_write(self._host(address, len(data)), data)
            self.write_note = 'PINE unavailable; code changed directly, the recompiler may not notice (' + failed + ').'
            return False
        finally:
            if pine is not None:
                pine.close()

    def loop_report(self):
        """[(address, in_memory)] for the trap loops Malory believes are written."""
        out = []
        for address in sorted(self.loops):
            out.append((address, self._raw_read(address, 8) == LOOP_BYTES))
        return out

    def classify_cpu(self, samples=160):
        """Interpreter or recompiler, decided by sampling: PCSX2's interpreter stores ``code`` (the instruction
        it is executing) and advances ``pc`` every instruction, so code == RAM[pc-4] almost always and pc takes many
        values. The recompiler leaves ``code`` stale and stores pc only at block ends."""
        if not self.regs_host:
            return None
        matches, pcs, seen = 0, set(), 0
        for _ in range(samples):
            regs = self.live_regs()
            if regs is None:
                break
            seen += 1
            pcs.add(regs['pc'])
            word = self._raw_read((regs['pc'] - 4) & 0xFFFFFFFF, 4)
            if word is not None and int.from_bytes(word, 'little') == regs['code']:
                matches += 1
            time.sleep(0.001)
        if seen < samples // 2:
            return None
        self.cpu_sample = {'samples': seen, 'code_matches': matches, 'distinct_pc': len(pcs)}
        return matches >= seen * 0.4 and len(pcs) >= 3     # sampling races; recompiler stays near 0 %

    def _remove_all_loops(self):
        physical = self.spin if self.spin is not None else self._match(self.live_pc(), self.loops)
        self.spin, self.leaving, self.closing = physical, None, True
        self.wanted.clear()
        try:
            self._sync()
            if self.saved:                          # PINE failed: the direct fallback in _sync already ran once
                self._sync()
        finally:
            self.spin = None

    @staticmethod
    def _match(pc, addresses):
        """The loop address ``pc`` is parked on, comparing PHYSICAL RAM offsets: a game may run that code through a
        mirror (0x0012xxxx, 0x2012xxxx, 0x8012xxxx are the same instruction)."""
        if pc is None:
            return None
        here = ee_offset(pc, 4)
        if here is None:
            return None
        for address in addresses:
            if ee_offset(address, 4) == here:
                return address
        return None

    def _wait_spin(self, addresses, timeout):
        """Address the EE is spinning on (pc parked there across two reads), else None."""
        end = time.monotonic() + timeout
        last = None
        while time.monotonic() < end and not self.closed.is_set():
            pc = self.live_pc()
            hit = self._match(pc, addresses)
            if hit is not None and pc == last:
                return hit
            last = pc
            time.sleep(LOOP_POLL)
        return None

    def _loop_pause(self):
        for _ in range(LOOP_PAUSE_ROUNDS):
            pc = self.live_pc()
            if pc is None or ee_offset(pc, 8) is None or pc % 4 or self.in_delay_slot(pc) or splits_line(pc):
                time.sleep(0.02)
                continue
            self.wanted = {pc}
            active = self._sync()
            if not active:
                self.wanted.clear()
                continue
            hit = self._wait_spin(active, LOOP_PAUSE_WAIT)
            self.wanted.clear()
            if hit is not None:
                self.loops_ok = True
                self.spin = hit
                kind = 'break' if hit in self.breaks and hit != pc else 'pause'
                self.stop = {'kind': kind, 'address': hit, 'pc': hit, 'time': time.time()}
                self._sync()
                return True
            self._sync()
        return False

    def _leave_spin(self):
        """Let the EE run past the loop it spins on; a breakpoint's loop comes back once it has left."""
        spin, self.spin = self.spin, None
        if spin is None:
            return
        self.leaving = spin
        self._sync()
        if spin in self.breaks or spin in self.confirming:
            end = time.monotonic() + LEAVE_WAIT
            while time.monotonic() < end and self._match(self.live_pc(), [spin]) is not None:
                time.sleep(LOOP_POLL)
        self.leaving = None
        self._sync()

    # ---------------------------------------------------------------- hardware points
    def _fetch_aliases(self):
        return [self.alias] if self.alias is not None else [d for d, _r in self.views[:2]]

    def _fetch_hosts(self, guest):
        phys = ee_offset(guest, 4)
        if phys is None:
            return []
        hosts = view_hosts([v for v in self.views if v[0] in self._fetch_aliases()], phys, 4)
        return [(h, h - phys) for h in hosts]

    def _data_hosts(self, guest, length):
        """Where the EE's stores to ``guest`` land in PCSX2's memory: the views learned at connect (the ones the CPU
        was seen writing through), else every view of that page, main view first."""
        phys = ee_offset(guest, length)
        if phys is None:
            return []
        views = self.views
        if self.write_deltas:
            views = [v for v in self.views if v[0] in self.write_deltas] or self.views
        elif self.interp and self.alias is not None:
            views = [v for v in self.views if v[0] == self.alias] or self.views
        return [(h, h - phys) for h in view_hosts(views, phys, length)]

    def slots_needed(self, breaks=None, watches=None):
        breaks = self.breaks if breaks is None else breaks
        watches = self.watches if watches is None else watches
        hardware_breaks = 0 if self._loop_mode() else sum(len(self._fetch_hosts(a)) for a in breaks)
        return hardware_breaks + sum(len(self._data_hosts(a, n)) for (a, n) in watches)

    def _arm(self, fetch_addresses, include_points=True):
        points, meta = [], []
        for guest in fetch_addresses:
            for host, delta in self._fetch_hosts(guest):
                points.append((host, 4, RW_ACCESS))
                meta.append({'kind': 'fetch', 'guest': guest, 'alias': delta})
        if include_points:
            if not self._loop_mode():
                for guest in self.breaks:
                    for host, delta in self._fetch_hosts(guest):
                        points.append((host, 4, RW_ACCESS))
                        meta.append({'kind': 'break', 'guest': guest, 'alias': delta})
            for (guest, length), z in self.watches.items():
                for host, delta in self._data_hosts(guest, length):
                    points.append((host, length, RW_WRITE if z == 2 else RW_ACCESS))
                    meta.append({'kind': 'watch', 'guest': guest, 'alias': delta, 'length': length, 'z': z})
        points, meta = points[:SLOTS], meta[:SLOTS]
        self._rearm(points, meta)
        self.armed_watches = sum(1 for m in meta if m['kind'] == 'watch')
        self.arm_seq += 1

    def _rearm(self, points, meta):
        """A trap from the previous arming can still be in flight; with no meta it is ignored, never misread."""
        self._meta = []
        self.tracer.set_points(points)
        self._meta = meta

    # ---------------------------------------------------------------- learning PCSX2's memory paths
    def learn_paths(self, wait=0.3):
        """Prove the pipeline once at connect: (1) a CPU debug register trap fires on PCSX2's own pc store;
        (2) find a RAM word the game is changing and see which host view(s) the EE writes it through."""
        notes = []
        mode = self.classify_cpu()
        if mode is not None:
            self.interp = mode
            notes.append('EE interpreter' if mode else 'EE recompiler')
        try:
            if self.regs_host:
                self._rearm([(self.regs_host + PC_OFF, 4, RW_WRITE)], [{'kind': 'probe', 'alias': None}])
                self._probe_hits = []
                end = time.monotonic() + wait
                while time.monotonic() < end and not self._probe_hits:
                    time.sleep(0.01)
                self.dr_ok = bool(self._probe_hits) or None
            words = self._live_words()
            for word in words:
                hosts = [(h, h - word) for h in view_hosts(self.views, word, 4)]
                seen = set()
                for i in range(0, len(hosts), SLOTS):
                    group = hosts[i:i + SLOTS]
                    self._rearm([(host, 4, RW_WRITE) for host, _d in group],
                                [{'kind': 'probe', 'alias': delta} for _h, delta in group])
                    self._probe_hits = []
                    end = time.monotonic() + wait
                    while time.monotonic() < end and not self._probe_hits:
                        time.sleep(0.01)
                    time.sleep(0.02)
                    seen.update(d for d in self._probe_hits if d is not None)
                if seen:
                    self.dr_ok = True
                    self.write_deltas = set(seen)
                    names = ['main view' if d == self.bases[0] else f'view 0x{d:X}' for d in sorted(seen)]
                    notes.append(f'game writes RAM through: {", ".join(names)} (live word 0x{word:08X})')
                    break
            else:
                notes.append('no write to a changing RAM word was caught' if words
                             else 'no RAM word changed while testing (game paused in a menu?)')
        except Exception as exc:                  # never block connecting over the self-test
            notes.append(f'self-test failed: {exc}')
        finally:
            self._meta = []
            try:
                self.tracer.set_points([])
            except Exception:
                pass
        if self.dr_ok is None and self.regs_host:
            notes.append('no CPU debug-register trap fired at all')
        self.learn_note = '; '.join(notes)
        return self.write_deltas

    def _live_words(self, limit=4):
        """A few aligned EE RAM words that change within ~50 ms (a frame counter, a timer...)."""
        base = self.bases[0]
        try:
            first = read_big(self.pid, base, EE_RAM_SIZE, self.read_fn)
            time.sleep(0.05)
            second = read_big(self.pid, base, EE_RAM_SIZE, self.read_fn)
        except (OSError, DirectUnavailable):
            return []
        if len(first) != EE_RAM_SIZE or len(second) != EE_RAM_SIZE:
            return []
        words = []
        chunk = 1 << 16
        for at in range(0x80000, EE_RAM_SIZE, chunk):     # skip the kernel area
            if first[at:at + chunk] == second[at:at + chunk]:
                continue
            for word in range(at, at + chunk, 4):
                if first[word:word + 4] != second[word:word + 4]:
                    words.append(word)
                    break
            if len(words) >= limit:
                break
        return words

    # ---------------------------------------------------------------- tracer callback (ptrace thread)
    def _decide(self, event):
        raw = event.get('raw') or b''
        regs = parse_regs(raw) if len(raw) >= REGS_SIZE else None
        pc = regs['pc'] if regs else 0
        for slot, meta in enumerate(self._meta):
            if not event['slots'] >> slot & 1:
                continue
            if meta['kind'] == 'probe':
                self._probe_hits.append(meta['alias'])
                return 'continue'
            if meta['kind'] in ('fetch', 'break'):
                if regs is None:
                    continue
                fetched = (pc - 4) & 0xFFFFFFFF
                if ee_offset(fetched, 4) != ee_offset(meta['guest'], 4) or self.interp is False:
                    continue                     # a read of the code word (recompiler, checks), not an execution
                self.interp, self.alias = True, meta['alias']
                kind = 'break' if meta['kind'] == 'break' else (self.temp or {}).get('kind', 'pause')
                self.stop = {'kind': kind, 'address': meta['guest'], 'pc': meta['guest'], 'time': event['time']}
                return 'hold'
            if meta['kind'] == 'watch':
                exact = self._attribute(regs, meta) if (regs and self.interp) else None
                if meta['z'] == 3 and exact and exact['kind'] != 'load':
                    return 'continue'          # a read watch: x86 also traps the stores; skip them
                mode = {2: 'watch', 3: 'rwatch', 4: 'awatch'}[meta['z']]
                self.stop = {'kind': 'watch', 'mode': mode, 'address': meta['guest'], 'pc': pc, 'exact': exact,
                             'length': meta['length'], 'time': event['time'], 'view': meta['alias']}
                if exact:
                    self.alias = meta['alias']
                return 'hold'
        return 'continue'

    @staticmethod
    def _attribute(regs, meta):
        """With the interpreter ``code`` is the instruction making this access; check it really touches the bytes."""
        word, at = regs['code'], (regs['pc'] - 4) & 0xFFFFFFFF
        return Pcsx2Stub._touches(word, at, regs['gpr'], meta['guest'], meta['length'])

    @staticmethod
    def _touches(word, at, gpr, guest, length):
        info = mem_access(word)
        if not info:
            return None
        values = {f'r{i}': gpr[i] & 0xFFFFFFFF for i in range(32)}
        ea = effective_address(word, values)
        span = touched_range(word, ea) if ea is not None else None
        if not span or ee_offset(span[0]) is None or ee_offset(guest) is None:
            return None
        first, last = ee_offset(span[0]), ee_offset(span[0]) + (span[1] - span[0])
        if first <= ee_offset(guest) + length - 1 and ee_offset(guest) <= last:
            return {'address': at, 'kind': info['kind'], 'ea': ea}
        return None

    # ---------------------------------------------------------------- exact attribution with the recompiler
    def _plan_confirmation(self):
        """After a recompiler watch hit, trap the candidate loads/stores of that block once to prove the writer."""
        stop = self.stop or {}
        if stop.get('kind') != 'watch' or stop.get('exact') or not self._loop_mode():
            return
        block = stop['pc']
        if block in self.confirmed or any(b == block for b in self.confirming.values()):
            return
        want = 'load' if stop['mode'] == 'rwatch' else ('store' if stop['mode'] == 'watch' else None)
        start = block & ~3
        data = self.read_guest(start, 64 * 4)
        if not data:
            return
        picked, branch_at = [], None
        for i in range(0, len(data), 4):
            at = start + i
            word = int.from_bytes(data[i:i + 4], 'little')
            info = mem_access(word)
            if info and (want is None or info['kind'] == want):
                # A loop cannot sit in a delay slot: for a store there (Crash-style `b loop; sw v1,(v0)`, see
                # alpha.62-64 on PS1) the CPU is parked on the branch instead; its registers are the store's.
                picked.append((at - 4, at) if self.in_delay_slot(at) else (at, None))
            if branch_at is not None and at >= branch_at + 4:
                break
            if branch_at is None and _is_branch(word):
                branch_at = at
        for spin, store_at in picked[:4]:
            if spin not in self.breaks:
                self.confirming[spin] = {'block': block, 'guest': stop['address'], 'length': stop.get('length', 4),
                                         'mode': stop['mode'], 'store_at': store_at}
        self.confirm_until = time.monotonic() + CONFIRM_SECONDS

    def _check_confirmation(self, at):
        """The EE spins on candidate ``at``: registers are exact here, so compute its address and release it."""
        job = self.confirming.pop(at, None)
        regs = self.live_regs()
        store_at = (job or {}).get('store_at')
        original = self.saved.get(store_at if store_at is not None else at)
        gpr = list(regs['gpr']) if regs else None
        if store_at is not None and gpr is not None and self.saved.get(at):
            for reg in written_regs(int.from_bytes(self.saved[at], 'little')):     # jal / bal / jalr link first
                gpr[reg] = (at + 8) & 0xFFFFFFFF
        at_store = store_at if store_at is not None else at
        if job and regs and original:
            word = int.from_bytes(original, 'little')
            found = self._touches(word, at_store, gpr, job['guest'], job['length'])
            if found and (job['mode'] != 'rwatch' or found['kind'] == 'load'):
                rows = decode_mips(original, at_store, ee=True)
                values = {f'r{i}': gpr[i] & 0xFFFFFFFF for i in range(32)}
                values.update(sr=regs['cp0'][12], lo=regs['lo'] & 0xFFFFFFFF, hi=regs['hi'] & 0xFFFFFFFF,
                              badvaddr=regs['cp0'][8], cause=regs['cp0'][13], pc=at_store)
                rt = (word >> 16) & 31
                how = ('confirmed: Malory stopped on this instruction and its address matched (PCSX2 recompiler)'
                       if store_at is None else
                       f'confirmed: it is in the delay slot of the branch at 0x{at:08X}; Malory stopped on that '
                       f'branch and this store\'s address matched (PCSX2 recompiler)')
                self.confirmed[job['block']] = {'address': f'0x{at_store:08X}', 'text': rows[0]['text'] if rows else '',
                                                'kind': found['kind'], 'ea': f"0x{found['ea']:08X}",
                                                'confirmed': True, 'bytes': original.hex().upper(),
                                                'registers': format_mips_registers(values),
                                                'value_register': f'r{rt}',
                                                'value': f"0x{gpr[rt] & 0xFFFFFFFF:08X}",
                                                'note': how}
                for other, other_job in list(self.confirming.items()):
                    if other_job['block'] == job['block']:
                        self.confirming.pop(other, None)
        self.spin = at
        self._leave_spin()

    def _expire_confirmation(self):
        if self.confirming and time.monotonic() > self.confirm_until:
            self.confirming.clear()
            self._sync()

    # ---------------------------------------------------------------- run control (stub thread)
    def _resume(self):
        if self.state == 'held':
            if self.spin is not None:
                self._leave_spin()
            if self.tracer.held:
                self.tracer.resume()
        self.state = 'running'

    def _continue(self):
        self.temp = None
        self.wanted.clear()
        if self._loop_mode():
            self._plan_confirmation()
            self._sync()
        self._arm([], include_points=True)
        self._resume()

    def _held_reply(self):
        stop = self.stop or {}
        if stop.get('kind') == 'watch':
            return f"T05{stop['mode']}:{stop['address']:08x};"
        if stop.get('kind') == 'break':
            return 'T05swbreak:;'
        if stop.get('kind') == 'pause':
            return 'T02'
        return 'T05'

    def settle(self):
        """Turn a recompiler watch stop (EE held inside compiled code, registers from the block start) into a clean
        trap-loop stop with exact registers a few instructions later."""
        with self._lock:
            if not (self.state == 'held' and self.tracer.held and self._loop_mode()):
                return False
            self._arm([], include_points=True)
            self.tracer.resume()
            self.state = 'running'
            if self._loop_pause():
                self.state = 'held'
                return True
            self.state = 'soft'
            return False

    def pause(self, hard=True):
        """Real pause when possible: hardware fetch trap (interpreter) or a trap loop (recompiler). Else soft."""
        if self.state == 'held':
            return self._held_reply()
        if not hard:
            self.state = 'soft'
            return 'S02'
        if self.interp is True or (self.interp is None and not self.regs_host):
            rounds = PAUSE_ROUNDS
            for _ in range(rounds):
                regs = self.live_regs()
                if regs is None:
                    break
                pc = regs['pc'] & ~3
                per = SLOTS // max(1, len(self._fetch_hosts(pc & ~3)) or 1)
                near = [a for a in (pc, pc + 4, pc - 4, pc + 8) if ee_offset(a, 4) is not None][:per]
                if not near:
                    break
                self.temp = {'kind': 'pause', 'addresses': set(near)}
                self._arm(near, include_points=False)
                if self.tracer.wait_hold(PAUSE_WAIT):
                    self.state = 'held'
                    self.temp = None
                    return self._held_reply()
            self.temp = None
            if self.interp is None:
                self.interp = False
            self._arm([], include_points=self.state == 'running')
        if self.regs_host and self._loop_pause():
            self.state = 'held'
            self.note = ''
            return self._held_reply()
        self.state = 'soft'
        self.note = ('PCSX2 kept running: Malory could not stop it this time (it changes the code at the current '
                     'PC, which must run again soon). Values shown are live.')
        return 'S02'

    def step(self):
        if self.state != 'held':
            return self.pause(hard=True)
        regs = self.live_regs()
        if regs is None or not self.stop:
            return 'S05'
        if self.spin is not None:
            return self._loop_step(regs)
        values = {f'r{i}': regs['gpr'][i] & 0xFFFFFFFF for i in range(32)}
        if self.stop.get('kind') == 'watch':
            here = regs['pc']                    # the access already ran; the next fetch is pc (or a branch target)
            prev = (here - 8) & 0xFFFFFFFF
        else:
            here = (self.stop['address'] + 4) & 0xFFFFFFFF
            prev = self.stop['address']
        wanted = [here, (here + 4) & 0xFFFFFFFF]
        data = self.read_guest(prev, 4)
        if data:
            target = _branch_target(int.from_bytes(data, 'little'), prev, values)
            if target is not None:
                wanted.insert(1, target)
        wanted = [a for a in dict.fromkeys(wanted) if ee_offset(a, 4) is not None]
        wanted = wanted[:SLOTS // max(1, len(self._fetch_hosts(wanted[0])) if wanted else 1)]
        self.temp = {'kind': 'step', 'addresses': set(wanted)}
        self._arm(wanted, include_points=False)
        self.tracer.resume()
        self.state = 'running'
        if self.tracer.wait_hold(STEP_WAIT):
            self.state = 'held'
            self.temp = None
            return 'T05'
        self.temp = None
        return self.pause(hard=True)

    def _loop_step(self, regs):
        """Run the instruction under the loop (a branch together with its delay slot) and stop on the next one."""
        here = self.spin
        word = int.from_bytes(self.saved.get(here) or self.read_guest(here, 4), 'little')
        values = {f'r{i}': regs['gpr'][i] & 0xFFFFFFFF for i in range(32)}
        if _is_branch(word):
            target = _branch_target(word, here, values)
            nxt = target if (target is not None and _taken(word, regs['gpr'])) else (here + 8) & 0xFFFFFFFF
        else:
            nxt = (here + 4) & 0xFFFFFFFF
        if ee_offset(nxt, 8) is None:
            return self._held_reply()
        self.temp = {'kind': 'step', 'addresses': {nxt}}
        self.wanted = {nxt}
        self.spin, self.leaving = None, here         # write the next loop first, then give back this one
        active = self._sync()
        hit = self._wait_spin(active, STEP_WAIT) if nxt in active else None
        self.temp, self.leaving = None, None
        self.wanted.clear()
        if hit is None:
            self._sync()
            self.state = 'running'
            return self.pause(hard=True)
        self.spin = hit
        self.stop = {'kind': 'break' if hit in self.breaks and hit != nxt else 'step', 'address': hit, 'pc': hit,
                     'time': time.time()}
        self._sync()
        self.state = 'held'
        return 'T05'

    # ---------------------------------------------------------------- packets
    def _reply(self, payload):
        data = payload.encode('ascii')
        try:
            self.server.sendall(b'$' + data + b'#' + _checksum(data))
        except OSError:
            self.closed.set()

    def _regs_packet(self):
        regs = self.regs_view()
        if regs is None:
            return 'E01'
        order = [regs[f'r{i}'] for i in range(32)] + [regs[k] for k in ('sr', 'lo', 'hi', 'badvaddr', 'cause', 'pc')]
        return ''.join(struct.pack('<I', v & 0xFFFFFFFF).hex() for v in order)

    def handle(self, packet):
        with self._lock:
            return self._handle(packet)

    def _handle(self, packet):
        if packet.startswith('qSupported'):
            return 'PacketSize=4000;swbreak+;hwbreak+'
        if packet == '?':
            return self._held_reply() if self.state == 'held' else 'S05'
        if packet == 'g':
            return self._regs_packet()
        if packet.startswith('m'):
            m = re.fullmatch(r'm([0-9a-fA-F]+),([0-9a-fA-F]+)', packet)
            if not m:
                return 'E01'
            data = self.read_guest(int(m.group(1), 16), min(int(m.group(2), 16), 0x1000))
            return data.hex() if data is not None else 'E14'
        if packet.startswith('M'):
            m = re.fullmatch(r'M([0-9a-fA-F]+),([0-9a-fA-F]+):([0-9a-fA-F]*)', packet)
            if not m:
                return 'E01'
            data = bytes.fromhex(m.group(3))
            return 'OK' if self.write_guest(int(m.group(1), 16), data) else 'E0F'
        m = re.fullmatch(r'([Zz])([0-4]),([0-9a-fA-F]+),([0-9a-fA-F]+)', packet)
        if m:
            add, kind, address, length = m.group(1) == 'Z', int(m.group(2)), int(m.group(3), 16), int(m.group(4), 16)
            if kind in (0, 1):
                address &= ~3
                if not add:
                    self.breaks.pop(address, None)
                    if self.state != 'held' or self.spin is None:
                        self._sync()
                    return 'OK'
                if ee_offset(address, 8) is None:
                    return 'E11'
                if self._loop_mode() and self.in_delay_slot(address):
                    return 'E12'
                if self._loop_mode() and splits_line(address):
                    return 'E13'
                if self.slots_needed(breaks={**self.breaks, address: True}) > SLOTS:
                    return 'E0E'
                self.breaks[address] = True
                return 'OK'
            if length not in (1, 2, 4, 8) or address % length or ee_offset(address, length) is None:
                return 'E11'
            key = (address, length)
            if not add:
                self.watches.pop(key, None)
                return 'OK'
            if self.slots_needed(watches={**self.watches, key: kind}) > SLOTS:
                return 'E0E'
            self.watches[key] = kind
            return 'OK'
        if packet in ('qC',):
            return 'QC1'
        if packet == 'qAttached':
            return '1'
        if packet.startswith('H') or packet.startswith('T'):
            return 'OK'
        if packet == 'D':
            self.shutdown()
            return 'OK'
        return ''

    def _watch_loops(self):
        """While running: notice the EE spinning on a breakpoint or a confirmation loop."""
        if self.state != 'running' or not self.loops:
            return
        self._expire_confirmation()
        raw_pc = self.live_pc()
        pc = self._match(raw_pc, self.loops)
        if pc is None:
            return
        time.sleep(LOOP_POLL)
        if self.live_pc() != raw_pc:
            return
        self.loops_ok = True
        if pc in self.confirming:
            self._check_confirmation(pc)
            return
        if pc in self.breaks:
            self.spin = pc
            self.stop = {'kind': 'break', 'address': pc, 'pc': pc, 'time': time.time()}
            self.state = 'held'
            self._sync()
            self._reply(self._held_reply())

    def _serve(self):
        buffer = bytearray()
        try:
            while not self.closed.is_set():
                wait = LOOP_POLL if (self.loops and self.state == 'running') else 0.01
                ready = select.select([self.server], [], [], wait)[0]
                if ready:
                    block = self.server.recv(65536)
                    if not block:
                        break
                    buffer += block
                    self._drain(buffer)
                with self._lock:
                    try:
                        if self.state == 'running' and self.tracer.held_event.is_set():
                            self.state = 'held'
                            self._reply(self._held_reply())
                        else:
                            self._watch_loops()
                    except Exception as exc:
                        self.error = type(exc).__name__ + ': ' + str(exc)
        except OSError:
            pass
        finally:
            self.shutdown()

    def _drain(self, buffer):
        while buffer:
            first = buffer[0]
            if first in (ord('+'), ord('-')):
                del buffer[0]
                continue
            if first == 3:
                del buffer[0]
                with self._lock:
                    hard = self.force_hard or self.interp is not False
                    self.force_hard = False
                    self._reply(self.pause(hard=hard))
                continue
            if first != ord('$'):
                del buffer[0]
                continue
            end = buffer.find(b'#')
            if end < 0 or len(buffer) < end + 3:
                return
            payload = bytes(buffer[1:end]).decode('ascii', 'replace')
            del buffer[:end + 3]
            try:
                self.server.sendall(b'+')
            except OSError:
                self.closed.set()
                return
            try:
                if payload == 'c':
                    with self._lock:
                        self._continue()
                    continue
                if payload == 's':
                    with self._lock:
                        self._reply(self.step())
                    continue
                if payload == 'k':
                    self.shutdown()
                    return
                self._reply(self.handle(payload))
            except Exception as exc:              # report instead of letting the server thread die silently
                self.error = type(exc).__name__ + ': ' + str(exc)
                if payload == 'c':
                    self.state = 'running'
                elif payload != 'k':
                    self._reply('E7F')

    def shutdown(self):
        """Always put the game's own code back first: a loop left behind would freeze the game."""
        with self._lock:
            if self.closed.is_set() and not self.tracer._attached and not self.saved:
                return
            self.closed.set()
            self.breaks, self.watches, self.confirming = {}, {}, {}
            try:
                self._remove_all_loops()
            except Exception:
                pass
            try:
                self.tracer.close()
            except Exception:
                pass
            self.state = 'soft'
            try:
                self.server.close()
            except OSError:
                pass


# ============================================================================ debugger
class Ps2Peeker:
    """Direct EE RAM reads for the patch keeper and library checks (never pauses)."""

    def __init__(self, debugger):
        self.debugger = debugger

    def __call__(self, address, length):
        stub = self.debugger._stub
        if stub is None:
            return None
        try:
            return stub._overlay(address, stub._raw_read(address, length))   # never shows a trap loop
        except (OSError, DirectUnavailable):
            return None

    def reset(self):
        pass


class Ps2Debugger(Ps1Debugger):
    """The DuckStation MIPS debugger, pointed at Malory's own GDB server for PCSX2."""

    LOOKBACK = 6
    MIPS_CPU = 'ee'

    def __init__(self, service=None, patch_dir=None, read_fn=read_process, write_fn=write_process, **kwargs):
        super().__init__(service=service, patch_dir=patch_dir, **kwargs)
        self.emulator = 'pcsx2'
        self.profile = PROFILE
        self.read_fn, self.write_fn = read_fn, write_fn
        self.peek = Ps2Peeker(self)
        self._stub = None
        self._pid = None
        self._started = None
        self._instance = None
        self._regs_host = None
        self._regs_note = ''

    # ---------------------------------------------------------------- session
    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        pid = args.get('pid')
        if type(pid) is not int or pid <= 0:
            raise GbaDebugError('Bind the PCSX2 game in Find first.')
        try:
            inst = locate_instance(pid, self.read_fn)
        except (Pcsx2Error, PineError, DirectUnavailable, OSError) as exc:
            raise GbaDebugError(str(exc)) from exc
        try:
            regs_host = locate_regs(pid, self.read_fn)
            self._regs_note = ''
        except (Pcsx2Error, OSError, DirectUnavailable) as exc:
            regs_host, self._regs_note = None, str(exc)
        self._pid, self._started, self._instance, self._regs_host = pid, start_time(pid), inst, regs_host
        self._stub = Pcsx2Stub(pid, inst, regs_host, self.read_fn, self.write_fn)
        sock = self._stub.client
        sock.settimeout(5)
        self._socket = sock
        self._incoming = bytearray()
        self._console, self._pending = [], []
        try:
            self._send('qSupported:swbreak+;hwbreak+')
            self._stopped(self._send('?', expect_stop=True))
            if args.get('calibrate', True):
                with self._stub._lock:
                    self._stub.learn_paths()
            if regs_host is not None and args.get('calibrate', True):
                self._calibrate()
        except Exception:
            self._close()
            raise
        if args.get('resume', True) and self._state == 'stopped':
            self._continue()
        return self._status()

    def _calibrate(self):
        """One real pause at connect tells whether the EE interpreter runs (breakpoints possible) or not."""
        self._state = 'running'
        self._stub.force_hard = True
        self._socket.sendall(b'\x03')
        self._wait_stop(3)

    def _verify_owner(self):
        if self._pid is None or start_time(self._pid) != self._started:
            raise GbaDebugError('PCSX2 exited or restarted. Bind the game again in Find.')

    def _require(self):
        super()._require()
        self._verify_owner()

    def _close(self):
        stub, self._stub = self._stub, None
        if stub is not None:
            stub.shutdown()
        super()._close()

    def _keep_owner_current(self):
        if self._pid is None or self._stub is None:
            return False
        try:
            return start_time(self._pid) == self._started
        except (OSError, DirectUnavailable):
            return False

    # ---------------------------------------------------------------- status
    def _capabilities(self):
        stub = self._stub
        interp = stub.interp if stub else None
        stops = bool(self._regs_host) if stub else True
        return {'interrupt': True, 'rom_writes': False, 'watch_width': True, 'mode_locked_breaks': False,
                'architecture': 'MIPS R5900 (PS2 Emotion Engine)', 'address_space': 'PS2 EE',
                'exact_hits': stops, 'breakpoints': stops, 'pause': stops, 'step': stops, 'interpreter': interp,
                'stop_method': 'fetch trap' if interp else 'trap loop', 'slots': SLOTS,
                'loops_confirmed': bool(stub and stub.loops_ok)}

    def _status(self):
        status = super()._status()
        stub = self._stub
        status['emulator'] = 'pcsx2'
        status['label'] = 'PCSX2'
        status['console'] = 'PS2'
        status['interpreter'] = stub.interp if stub else None
        status['soft_stop'] = bool(stub and stub.state == 'soft' and self._state == 'stopped')
        if self._instance is not None:
            status['game'] = {'serial': self._instance.serial, 'title': self._instance.title,
                              'crc': self._instance.crc, 'version': self._instance.version}
        notes = []
        if stub is None:
            notes.append('Malory debugs a stock PCSX2 from the outside at full speed: memory through PINE and the '
                         'process, watches with CPU debug registers, breakpoints with a short code loop.')
        elif stub.interp:
            notes.append('EE Interpreter detected: stops use CPU debug registers. The PC of a watch hit is the NEXT '
                         'instruction; the access itself is checked against the registers.')
        else:
            notes.append(RECOMPILER_NOTE)
            if stub.loops_ok is None and stub.interp is False:
                notes.append('Not yet seen: PCSX2 picking up a trap loop. If Pause keeps saying the game kept '
                             'running, this PCSX2 may not recompile code changed over PINE; please report it.')
        if self._regs_note:
            notes.append(self._regs_note)
        if status['soft_stop']:
            notes.append('Soft stop: the game is still running, so register values are a live snapshot.'
                         + (' ' + stub.note if stub and stub.note else ''))
        status['note'] = ' '.join(notes)
        status['slots_used'] = stub.slots_needed() if stub else 0
        if stub is not None:
            status['cpu_mode'] = {True: 'interpreter', False: 'recompiler'}.get(stub.interp, 'unknown')
            status['cpu_sample'] = stub.cpu_sample
            status['loops'] = [{'address': f'0x{a:08X}', 'in_memory': ok} for a, ok in stub.loop_report()]
            if stub.write_note:
                status['note'] += ' ' + stub.write_note
            if any(not row['in_memory'] for row in status['loops']):
                status['note'] += (' A breakpoint loop is not in memory (the game or PCSX2 rewrote it); it will be '
                                   'written again on Continue.')
            status['self_test'] = {'debug_registers': stub.dr_ok, 'note': stub.learn_note,
                                   'write_views': sorted(f'0x{d:X}' for d in (stub.write_deltas or ())),
                                   'views': len(stub.views), 'traps_seen': stub.tracer.hits}
            if stub.error:
                status['note'] += ' Debugger server error: ' + stub.error
            if self._trace.get('state') == 'armed' and not self._trace.get('total'):
                status['trace_detail'] = (f'{stub.tracer.hits} CPU debug traps so far; watching '
                                          f'{len(stub._meta)} host address(es)')
        return status

    def _do_probe(self, args):
        pid = args.get('pid') or self._pid
        if type(pid) is not int:
            raise GbaDebugError('Bind the PCSX2 game in Find first.')
        steps = probe(pid, self.read_fn)
        if self._stub is not None:
            stub = self._stub
            steps.append({'step': 'CPU debug registers', 'ok': bool(stub.dr_ok),
                          'detail': 'a hardware trap fired on PCSX2\'s own pc update' if stub.dr_ok else
                          ('no trap fired: watches cannot work on this system' if self._regs_host else
                           'not tested (EE registers not found)')})
            steps.append({'step': 'Watch path', 'ok': bool(stub.write_deltas), 'detail': stub.learn_note or 'not tested'})
            if stub.interp:
                steps.append({'step': 'Breakpoints', 'ok': True, 'detail': 'EE Interpreter: CPU debug-register stops.'})
            else:
                steps.append({'step': 'Breakpoints (full speed)', 'ok': bool(stub.loops_ok),
                              'detail': 'PCSX2 recompiled a Malory trap loop: pause, step and breakpoints work.'
                              if stub.loops_ok else 'Not confirmed yet: press Pause once while the game runs.'})
        else:
            steps.append({'step': 'Watch self-test', 'ok': False,
                          'detail': 'Connect the debugger: it tests CPU debug registers and the RAM write path.'})
        return {'steps': steps, **self._status()}

    # ---------------------------------------------------------------- addresses
    def _writable(self, address, size):
        if ee_offset(address, size) is None:
            raise GbaDebugError('Code patches are limited to PS2 main RAM (0x00000000-0x01FFFFFF); the BIOS is read-only')
        return 'ram'

    def _watch_points(self, address, length):
        if ee_offset(address, length) is None:
            return [(address, length)]
        first, last = address & ~3, (address + length - 1) & ~3
        if length == 8 and address % 8 == 0:
            return [(address, 8)]
        return [(word, 4) for word in range(first, last + 1, 4)]

    @staticmethod
    def _plain(exc):
        text = str(exc)
        for code, message in STUB_ERRORS.items():
            if code in text:
                return GbaDebugError(message)
        return exc

    def _do_trace_start(self, args):
        stub = self._stub
        if stub is not None:
            stub.error = ''
            stub.armed_watches = 0
        try:
            result = super()._do_trace_start(args)
        except GbaDebugError as exc:
            raise self._plain(exc) from exc
        if stub is not None:                     # Continue is asynchronous: wait until the watch is really armed
            end = time.monotonic() + 2.0
            while time.monotonic() < end and not stub.error and not stub.armed_watches \
                    and self._trace.get('state') == 'armed' and not self._trace.get('total'):
                time.sleep(0.01)
            if stub.error:
                message = stub.error
                try:
                    self._stop_trace('stopped')
                except Exception:
                    pass
                raise GbaDebugError('PCSX2 watch could not be armed: ' + message)
            if not stub.armed_watches and self._trace.get('state') == 'armed' and not self._trace.get('total'):
                raise GbaDebugError('PCSX2 watch armed no CPU debug register (no host view of that address).')
            result = self._status()
        return result

    def _do_break_set(self, args):
        try:
            return super()._do_break_set(args)
        except GbaDebugError as exc:
            raise self._plain(exc) from exc

    def _run_to_patch(self, address, patch, wait):
        try:
            return super()._run_to_patch(address, patch, wait)
        except GbaDebugError as exc:
            raise self._plain(exc) from exc

    def _do_pause(self, args):
        if self._stub is not None:
            self._stub.force_hard = True          # the Pause button always tries a real pause
        return super()._do_pause(args)

    def _decode_one(self, data, address):
        try:
            return decode_mips(data, address, ee=True)[0]['text']
        except Exception:
            return data.hex().upper()

    def _do_disassemble(self, args):
        out = super()._do_disassemble(args)
        start = int(out['start'], 16)
        data = bytes.fromhex(''.join(row['bytes'] for row in out['rows']))
        fresh = decode_mips(data, start, ee=True)
        for old, new in zip(out['rows'], fresh):
            for key in ('mnemonic', 'operands', 'text', 'target', 'delay'):
                old[key] = new[key]
        return out

    def _hit_record(self, hit):
        record = super()._hit_record(hit)
        stub = self._stub
        if stub is not None and self._trace.get('address'):
            try:
                watched = int(self._trace['address'], 16)
                width = int(self._trace.get('length') or 4)
                data = stub._raw_read(watched, width)
                if data is not None:
                    record['value_now'] = f"0x{int.from_bytes(data, 'little'):0{width * 2}X}"
            except (ValueError, TypeError):
                pass
        if stub is not None and not self._regs_host:
            record['registers_note'] = ('EE registers were not found in this PCSX2 version: the hit is real, but the '
                                        'instruction and registers cannot be shown')
            record['approximate'] = True
            return record
        exact = (stub.stop or {}).get('exact') if stub else None
        if exact and record.get('access'):
            record['access']['confirmed'] = True
            record['access']['note'] = 'exact: the EE interpreter was executing this instruction'
        elif stub and not exact and stub.interp is not True:
            proven = stub.confirmed.get(int(record['pc'], 16))
            if proven:
                return self._proven_record(record, proven)
            record['approximate'] = True
            record['registers_note'] = 'registers as PCSX2 stored them at the start of this compiled block'
            candidates = self._block_candidates(int(record['pc'], 16), record.get('mode'))
            if candidates:
                record['candidates'] = candidates
                if not (record.get('access') or {}).get('confirmed'):
                    record['access'] = dict(candidates[0])
            if record.get('access'):
                record['access']['confirmed'] = False
                record['access']['note'] = ('candidate: Malory is proving which instruction of this compiled '
                                            'block made the access (it traps them once)')
        return record

    @staticmethod
    def _proven_record(record, proven):
        """A recompiler hit proven by the trap on the store: show the registers captured AT that store (exact),
        including the register holding the value written."""
        access = {k: v for k, v in proven.items() if k not in ('registers',)}
        out = dict(record, access=access, approximate=False)
        if proven.get('registers'):
            out['registers'] = proven['registers']
            out['registers_note'] = (f"registers captured at {proven['address']} just before it stored "
                                     f"{proven.get('value_register', '')} = {proven.get('value', '')} (one earlier "
                                     'run of that store)')
        return out

    def _trace_view(self):
        view = super()._trace_view()
        stub = self._stub
        if stub is not None and stub.confirmed:
            for row in view.get('by_pc', []):
                proven = stub.confirmed.get(int(row['pc'], 16))
                if proven:
                    row['access'] = {k: v for k, v in proven.items() if k != 'registers'}
            hit = view.get('hit')
            if isinstance(hit, dict) and hit.get('pc'):
                proven = stub.confirmed.get(int(hit['pc'], 16))
                if proven:
                    view['hit'] = self._proven_record(hit, proven)
        return view

    def _finish_hit(self, hit):
        super()._finish_hit(hit)
        stub = self._stub
        if stub is not None and stub.settle():
            # Recompiler: the EE now spins on a trap loop a few instructions after the access, registers exact.
            self._regs = self._read_registers()
            self._stop_pc = self._regs['pc'] if self._regs else None
            self._trace['note'] = ('Paused just after the access (PCSX2 recompiler); registers are exact from here.')

    def _block_candidates(self, pc, mode, before=4, after=32):
        """Loads/stores of the right kind in the compiled block around a recompiler watch hit (unconfirmed)."""
        want = {'watch': 'store', 'write': 'store', 'rwatch': 'load', 'read': 'load'}.get(mode)
        start = (pc - before * 4) & 0xFFFFFFFC
        data = self.peek(start, (before + after) * 4) if self.peek else None
        if not data:
            return []
        out = []
        for row in decode_mips(data, start, ee=True):
            word = int.from_bytes(bytes.fromhex(row['bytes']), 'little')
            info = mem_access(word)
            if info and (want is None or info['kind'] == want):
                out.append({'address': row['address'], 'text': row['text'], 'bytes': row['bytes'],
                            'kind': info['kind'], 'confirmed': False, 'skid': None, 'effective_address': None})
        return out[:6]

    # ---------------------------------------------------------------- cheats (PCSX2 .pnach)
    def _do_patch_cheat(self, args):
        wanted = args.get('address')
        if wanted:
            address = int(wanted, 16) if isinstance(wanted, str) else int(wanted)
            if address not in self._patches:
                raise GbaDebugError('Apply the patch first, then save it')
            chosen = [address]
        else:
            chosen = sorted(self._patches)
        if not chosen:
            raise GbaDebugError('No applied patches to save')
        lines, notes = [], []
        for address in chosen:
            item = self._patches[address]
            offset = ee_offset(address, len(item['patched']))
            for at in range(0, len(item['patched']), 4):
                word = int.from_bytes(item['patched'][at:at + 4], 'little')
                lines.append(f'patch=1,EE,{offset + at:08X},word,{word:08X}')
            notes.append(f"0x{address:08X}: {self._decode_one(item['original'], address)} -> "
                         f"{self._decode_one(item['patched'], address)}")
        name = f'Patch 0x{chosen[0]:08X}' if len(chosen) == 1 else f'{len(chosen)} code patches'
        inst = self._instance
        filename = f'{inst.serial}_{inst.crc.upper()}.pnach' if inst and inst.serial and inst.crc else ''
        return {'code': '\n'.join(lines), 'name': name, 'notes': '\n'.join(notes),
                'addresses': [f'0x{a:08X}' for a in chosen], 'ram_patches': [], 'format': 'pnach',
                'pnach_file': filename,
                'warnings': ['A pnach "patch=1" line rewrites the word every frame. Put it under a [name] group in '
                             'PCSX2\'s cheats folder file ' + (filename or 'SERIAL_CRC.pnach') + ' and enable it '
                             'in the game\'s Cheats settings.']}

    def _do_patch_export(self, args):
        if not self.patch_dir:
            raise GbaDebugError('Export is unavailable outside the installed plugin')
        contents = self._do_patch_cheat(args)
        folder = os.path.join(self.patch_dir, self.emulator)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        filename = contents['pnach_file'] or f'PS2-{time.time_ns()}.pnach'
        path = os.path.join(folder, filename)
        if os.path.exists(path):
            path = os.path.join(folder, f'{os.path.splitext(filename)[0]}-{time.time_ns()}.pnach')
        title = (self._instance.title if self._instance else '') or 'PS2 game'
        with open(path, 'x', encoding='utf-8') as target:
            target.write(f"gametitle={title}\n\n[Malory {contents['name']}]\n"
                         f"// {contents['notes'].replace(chr(10), chr(10) + '// ')}\n{contents['code']}\n")
        return {'path': path, 'size': os.path.getsize(path), 'name': os.path.basename(path),
                'hint': 'Copy this file into PCSX2\'s cheats folder (keep the SERIAL_CRC name), then enable the '
                        'cheat in the game\'s properties > Cheats.'}


__all__ = ['Ps2Debugger', 'Pcsx2Stub', 'EeTracer', 'INTERPRETER_HINT', 'NOP', 'EE_RAM_SIZE', 'PC_OFF', 'CP0_OFF',
           'HI_OFF', 'LO_OFF']
