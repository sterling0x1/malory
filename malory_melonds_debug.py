"""Malory melonDS debugger (Nintendo DS: ARM9 ARMv5TE and ARM7 ARMv4T).

Two cooperating mechanisms, chosen from what melonDS really provides:

* **melonDS's built-in GDB stub** (one TCP port per CPU: ARM9 3333, ARM7 3334) is used for registers,
  memory, single-step, execution breakpoints, pause/continue and code patches. melonDS only starts
  the stub while its JIT recompiler is OFF.
* **Write/access watchpoints use a host hardware watch** (ptrace debug registers on the process-local
  shared-memory view of guest RAM), not the stub: melonDS accepts ``Z2/Z3/Z4`` packets but never
  evaluates them (``GdbStub::CheckWatchpt`` has no caller), so a stub watchpoint would silently never
  fire. At a hit the CPU register file is read straight from emulator memory, giving the exact
  writing instruction, and the hit is only called *confirmed* when the decoded instruction's effective
  address matches the watched address.

Safety rules: the GDB port must be owned by the bound melonDS PID; the game identity must still match
what the scanner bound; only RAM can be patched; every write is read back.
"""
from __future__ import annotations

import re
import socket
import struct
import threading
import time

from malory_azahar_gdb import decode_arm, format_registers, locate_access, patch_gateway
from malory_gba_debug import (REG_NAMES, WATCH_TYPES, GbaDebugError, GbaDebugger,
                                  gba_stub_owned_by)
from malory_mgba_direct import DirectUnavailable, maps_for, read_process
from malory_melonds import (A7WRAM_GUEST, A7WRAM_OFFSET, A7WRAM_SIZE, MAIN_BASE, MelonError,
                                SWRAM_GUEST, SWRAM_OFFSET, SWRAM_SIZE, locate_instance)
from malory_vbam_native_debug import HwWatch, NativeDebugUnavailable

ENABLE_HINT = ('In melonDS open Config > Emu settings > Devtools and enable the GDB stub (ARM9 port 3333, ARM7 '
               'port 3334). The stub only starts while the JIT recompiler is off (Emu settings > CPU), and the '
               'game must be restarted after changing either setting.')
PROFILES_DS = {
    'arm9': {'label': 'melonDS ARM9', 'port': 3333, 'interrupt': True, 'read_chunk': 512, 'write_chunk': 256,
             'watch_width': True, 'rom_writes': False, 'mode_locked_breaks': False, 'enable': ENABLE_HINT,
             'arch': 'ARM946E-S (ARMv5TE, ARM+Thumb)'},
    'arm7': {'label': 'melonDS ARM7', 'port': 3334, 'interrupt': True, 'read_chunk': 512, 'write_chunk': 256,
             'watch_width': True, 'rom_writes': False, 'mode_locked_breaks': False, 'enable': ENABLE_HINT,
             'arch': 'ARM7TDMI (ARMv4T, ARM+Thumb)'},
}
_CPSR_MODES = {0x10, 0x11, 0x12, 0x13, 0x17, 0x1B, 0x1F}
_ADDR = re.compile(r'0x[0-9a-fA-F]{1,8}')
_WATCHING = {}                      # pid -> debugger that owns the single ptrace session
_WATCH_GUARD = threading.Lock()


# ------------------------------------------------------------------ guest <-> host
def guest_to_host(instance, cpu, address, length=1):
    """Host address of a guest RAM byte as seen by `cpu`, or None when it is not plain RAM."""
    def one(a):
        if 0x02000000 <= a < 0x03000000:
            return instance.base + ((a - MAIN_BASE) & (instance.main_size - 1))
        if 0x03000000 <= a < 0x04000000:
            if cpu == 'arm7' and a >= A7WRAM_GUEST:
                return instance.base + A7WRAM_OFFSET + ((a - A7WRAM_GUEST) & (A7WRAM_SIZE - 1))
            return instance.base + SWRAM_OFFSET + ((a - SWRAM_GUEST) & (SWRAM_SIZE - 1))
        return None
    first, last = one(address), one(address + max(length, 1) - 1)
    if first is None or last is None or last - first != max(length, 1) - 1:
        return None
    return first


# ------------------------------------------------------- register-file discovery
def find_register_blocks(pid, regs, read_fn=read_process, budget=1 << 30, chunk=1 << 20):
    """Addresses of melonDS's ``u32 R[16]; u32 CPSR`` for a halted CPU whose registers are `regs`.

    The stub's ``g`` reply gives r0-r14 and CPSR while the emulator is frozen; the matching 17-word run
    in the emulator's heap is that CPU's live register file. Guest RAM and stacks are skipped."""
    thumb = bool(regs['cpsr'] & 0x20)
    words = [regs[name] for name in REG_NAMES[:15]]
    if len({w for w in words if w}) < 4:
        raise NativeDebugUnavailable('The CPU registers are too uniform to find them safely; '
                                     'catch a breakpoint where the game is busy and try again.')
    needle = struct.pack('<15I', *words)
    r15 = (regs['pc'] + (2 if thumb else 4)) & 0xFFFFFFFF
    found, spent = [], 0
    for m in maps_for(pid):
        if not m.perms.startswith('rw') or 'melondsfastmem' in m.name or m.name.startswith('[stack'):
            continue
        if m.name and not (m.name.startswith('[heap]') or m.name.startswith('[anon')):
            continue
        for start in range(m.start, m.end, chunk):
            size = min(chunk + len(needle) + 8, m.end - start)
            if spent + size > budget:
                return found
            try:
                data = read_fn(pid, start, min(size, 1 << 20)) if size <= (1 << 20) else b''.join(
                    read_fn(pid, start + at, min(1 << 20, size - at)) for at in range(0, size, 1 << 20))
            except (OSError, DirectUnavailable):
                continue
            spent += size
            at = data.find(needle)
            while at >= 0:
                if at % 4 == 0 and at + 68 <= len(data):
                    tail = struct.unpack_from('<2I', data, at + 60)
                    if tail[0] == r15 and tail[1] == regs['cpsr']:
                        found.append(start + at)
                at = data.find(needle, at + 4)
    return sorted(set(found))


def choose_active_block(pid, found, read_fn=read_process, samples=6, pause=0.03):
    """Pick the register file the running emulator really updates; refuse ties."""
    if not found:
        raise NativeDebugUnavailable('The CPU register file was not found in melonDS memory')
    activity = dict.fromkeys(found, 0)
    previous = {}
    for round_ in range(samples):
        for address in found:
            try:
                words = struct.unpack('<17I', read_fn(pid, address, 68))
            except (OSError, DirectUnavailable, struct.error):
                continue
            if (words[16] & 0x1F) not in _CPSR_MODES:
                continue
            if address in previous and words != previous[address]:
                activity[address] += 1
            previous[address] = words
        if round_ + 1 < samples:
            time.sleep(pause)
    live = [a for a in found if activity[a] > 0]
    if len(live) == 1:
        return live[0]
    if not live and len(found) == 1:
        return found[0]        # a CPU idling in a tight loop legitimately changes nothing
    raise NativeDebugUnavailable(f'{len(found)} possible CPU register files and {len(live)} are changing; '
                                 'refusing to guess which belongs to this CPU')


# ---------------------------------------------------------------------- debugger
class MelonDebugger(GbaDebugger):
    """One CPU (ARM9 or ARM7) of one melonDS process."""

    mode = 'gdb'

    # A hot guest address can trigger the host watch thousands of times per
    # second. Keep only a small number of register snapshots per status tick;
    # count every event, and keep the watch running until Stop / timeout.
    WATCH_SNAPSHOT_BUDGET = 32
    WATCH_PC_BUDGET = 64

    ARM_V5TE = True                      # ARM9 (the ARM7 stays ARMv4T, see _check_isa)

    def __init__(self, cpu='arm9', service=None, port=None, host='127.0.0.1', patch_dir=None, read_fn=read_process):
        if cpu not in PROFILES_DS:
            raise ValueError('Unsupported DS CPU')
        super().__init__('mgba', service=service, port=port or PROFILES_DS[cpu]['port'], host=host,
                         patch_dir=patch_dir)
        self.cpu = cpu
        self.emulator = 'melonds'
        self.profile = PROFILES_DS[cpu]
        self.read_fn = read_fn
        self._pid = None
        self._instance = None
        self._block = None
        self._watch = None
        self._events = []
        self._events_lock = threading.Lock()
        self._event_count = 0
        self._reported_event_count = 0

    # ------------------------------------------------------------ connection
    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        port = int(args.get('port') or self.port)
        if not 1 <= port <= 65535:
            raise ValueError('Invalid GDB port')
        pid = args.get('pid')
        if type(pid) is int:
            if not gba_stub_owned_by(pid, port):
                raise GbaDebugError(f'GDB port {port} is not owned by the selected melonDS process (PID {pid}). '
                                    + self.profile['enable'])
            self._pid = pid
        try:
            sock = socket.create_connection((self.host, port), timeout=1.5)
        except OSError as exc:
            raise GbaDebugError(f"{self.profile['label']}'s GDB stub is not listening on port {port}. "
                                + self.profile['enable']) from exc
        sock.settimeout(5)
        self._socket, self.port = sock, port
        self._incoming = bytearray()
        self._console, self._pending = [], []
        try:
            # melonDS's stub waits (1 s) for the client's first '+' and answers with its own.
            sock.sendall(b'+')
            self._await_ack(3.0)
            self._send('qSupported:hwbreak+')
            self._stopped(self._send('?', expect_stop=True))
        except Exception:
            self._close()
            raise
        if self._state == 'exited':
            self._close()
            raise GbaDebugError(f"{self.profile['label']} reports no running game")
        if args.get('resume', True):
            self._continue()
        return self._status()

    def _close(self):
        self._stop_native_watch()
        self._block = None
        super()._close()

    # ------------------------------------------------------------- registers
    def _read_registers(self):
        packet = self._send('g')
        if not re.fullmatch(r'[0-9a-fA-F]+', packet or '') or len(packet) < 17 * 8:
            raise GbaDebugError('Unexpected register packet from melonDS')
        words = struct.unpack('<17I', bytes.fromhex(packet[:17 * 8]))
        regs = {name: words[i] for i, name in enumerate(REG_NAMES)}
        regs['cpsr'] = words[16]
        self._regs = regs
        return regs

    def _capabilities(self):
        p = self.profile
        return {'interrupt': True, 'rom_writes': False, 'watch_width': True, 'mode_locked_breaks': False,
                'architecture': p['arch'], 'address_space': 'DS guest', 'cpu': self.cpu,
                'watch': 'host hardware watch (the melonDS stub ignores watchpoints)'}

    def _status(self):
        status = super()._status()
        status['cpu'] = self.cpu
        status['note'] = ('melonDS interprets DS code while the stub is on: the instruction that touched the '
                          'address is the one executed just before the reported PC. ' + (
                              'Writes by the other CPU or by DMA are not attributed to this CPU unless the '
                              'decoded instruction confirms them.'))
        if self._watch is not None:
            status['native_watch'] = {'hits': self._watch.hits}
        return status

    # ----------------------------------------------------------------- patches
    def _writable(self, address, size):
        region = address >> 24
        if region == 2 and address + size <= 0x03000000:
            return 'ram'
        if region == 3 and address + size <= 0x04000000:
            return 'ram'
        raise GbaDebugError('Code patches are limited to main RAM and WRAM (cartridge ROM is not patchable live)')

    def _do_patch_cheat(self, args):
        """Export applied patches as Action Replay codes (melonDS's cheat engine) guarded by the original bytes."""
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
        lines, notes, warnings = [], [], []
        for address in chosen:
            item = self._patches[address]
            thumb = bool(item.get('thumb'))
            try:
                before = decode_arm(item['original'] + b'\0\0', address, thumb)[0]['text']
                after = decode_arm(item['patched'] + b'\0\0', address, thumb)[0]['text']
            except Exception:
                before, after = item['original'].hex().upper(), item['patched'].hex().upper()
            notes.append(f'0x{address:08X}{" (Thumb)" if thumb else ""}: {before} -> {after}')
            lines.append(patch_gateway(address, item['original'], item['patched'], thumb))
        if self.cpu == 'arm7':
            warnings.append('melonDS cheat codes write through the ARM7 bus; the code is valid for ARM7 and ARM9 '
                            'RAM, but code only loaded after the cheat runs is not patched.')
        warnings.append('Action Replay codes are re-evaluated every frame; the guard (IF original == ...) '
                        'stops them rewriting after the game moves or replaces that code.')
        name = (f'Patch 0x{chosen[0]:08X}: {notes[0].split("-> ", 1)[1]}' if len(chosen) == 1
                else f'{len(chosen)} code patches')
        return {'code': '\n'.join(lines), 'name': name[:80], 'notes': '\n'.join(notes), 'warnings': warnings,
                'addresses': [f'0x{a:08X}' for a in chosen], 'format': 'Action Replay (melonDS)'}

    def _do_patch_export(self, _args):
        raise GbaDebugError('DS code lives in RAM, so there is no IPS file to export. Use the Action Replay '
                            'code from Save patch instead.')

    # ---------------------------------------------------------------- watching
    def _locate_instance(self):
        if self._pid is None:
            raise GbaDebugError('Bind melonDS in Find first so Malory knows which process to watch')
        try:
            inst = locate_instance(self._pid, self.read_fn)
        except (MelonError, DirectUnavailable, OSError) as exc:
            raise GbaDebugError(str(exc)) from exc
        self._instance = inst
        return inst

    def _peek_guest(self, address, length):
        try:
            inst = self._instance or self._locate_instance()
            host = guest_to_host(inst, self.cpu, address, length)
            return self.read_fn(self._pid, host, length) if host is not None else None
        except (GbaDebugError, DirectUnavailable, OSError):
            return None

    def _ensure_block(self):
        """Locate (once) this CPU's live register file. Needs the CPU halted at the stub."""
        if self._block is not None:
            try:
                words = struct.unpack('<17I', self.read_fn(self._pid, self._block, 68))
                if (words[16] & 0x1F) in _CPSR_MODES:
                    return self._block
            except (OSError, DirectUnavailable, struct.error):
                pass
            self._block = None
        if self._state != 'stopped':
            raise GbaDebugError('Pause the game to prepare the hardware watch')
        regs = self._regs or self._read_registers()
        found = find_register_blocks(self._pid, regs, self.read_fn)
        # sample while running so a stale copy of the registers cannot be mistaken for the live one
        self._continue()
        try:
            block = choose_active_block(self._pid, found, self.read_fn)
        finally:
            try:
                self._pause()
            except (GbaDebugError, OSError, socket.timeout):
                pass
        self._block = block
        return block

    def _on_event(self, event):
        with self._events_lock:
            self._event_count += 1
            if len(self._events) >= self.WATCH_SNAPSHOT_BUDGET:
                # Pause-on-hit keeps the FIRST event. Log-and-continue keeps
                # the most recent snapshots instead of returning stale hits.
                if self._trace.get('after_hit') != 'continue':
                    return
                self._events.pop(0)
            self._events.append(event)

    def _stop_native_watch(self):
        watch, self._watch = self._watch, None
        if watch is not None:
            try:
                watch.stop()
            finally:
                with _WATCH_GUARD:
                    if _WATCHING.get(self._pid) is self:
                        del _WATCHING[self._pid]

    def _clear_watch(self):
        self._stop_native_watch()
        self._trace.pop('point', None)

    def _do_trace_start(self, args):
        self._require()
        address = args.get('address')
        if not isinstance(address, str) or not _ADDR.fullmatch(address):
            raise ValueError('Enter a DS address (0x…)')
        address = int(address, 16)
        length = args.get('length', 4)
        mode = args.get('mode', 'write')
        if length not in (1, 2, 4, 8) or mode not in WATCH_TYPES:
            raise ValueError('Choose a width of 1, 2, 4 or 8 bytes and write, read or access')
        if address % length:
            raise ValueError('The address must be aligned to the watch width')
        seconds = min(max(int(args.get('seconds', 60)), 5), 300)
        after_hit = args.get('after_hit', 'pause')
        if after_hit not in ('pause', 'continue'):
            raise ValueError('After a hit: pause or continue')
        if self._trace.get('state') in ('armed', 'stopping'):
            raise GbaDebugError('A watchpoint is already armed; stop it first')
        if self._pid is None:
            raise GbaDebugError('Bind melonDS in Find first so Malory knows which process to watch')
        inst = self._locate_instance()
        host = guest_to_host(inst, self.cpu, address, length)
        if host is None:
            raise GbaDebugError('Watchpoints are limited to main RAM and WRAM')
        self._ensure_stopped('Start a watchpoint')
        block = self._ensure_block()
        with _WATCH_GUARD:
            if self._pid in _WATCHING and _WATCHING[self._pid] is not self:
                raise GbaDebugError('Another melonDS CPU already has the hardware watch. Stop it first.')
            _WATCHING[self._pid] = self
        with self._events_lock:
            self._events, self._event_count, self._reported_event_count = [], 0, 0
        watch = HwWatch(self._pid, host, length, mode != 'write', block, self._on_event, self.read_fn)
        watch.thread.name = 'melonds-hwwatch'
        try:
            watch.start()
        except (NativeDebugUnavailable, GbaDebugError):
            with _WATCH_GUARD:
                _WATCHING.pop(self._pid, None)
            raise
        self._watch = watch
        self._pending = []
        self._trace = {'state': 'armed', 'mode': mode, 'address': f'0x{address:08X}', 'length': length,
                       'seconds': seconds, 'started': time.monotonic(), 'after_hit': after_hit,
                       'total': 0, 'sampled': 0, 'skipped': 0, 'by_pc': {}, 'covers': f'{length} bytes',
                       'note': ('Hardware watch on the emulator\'s copy of guest RAM. "read" and "access" report '
                                'both reads and writes (x86 cannot watch reads alone).' if mode != 'write' else
                                'Hardware watch on the emulator\'s copy of guest RAM.')}
        self._continue()
        self._start_watcher()
        return self._status()

    def _find_access(self, pc, regs, thumb, mode, data_address):
        step = 2 if thumb else 4
        length = int(self._trace.get('length') or 4)
        start = (pc - self.LOOKBACK * step) & 0xFFFFFFFF
        data = self._peek_guest(start, self.LOOKBACK * step)
        if data is None and self._state == 'stopped':
            try:
                data = self._gdb_read(start, self.LOOKBACK * step)
            except (GbaDebugError, OSError):
                data = None
        if not data:
            return None
        try:
            rows = decode_arm(data, start, thumb)
            if not rows:
                return None
            found = locate_access(rows, int(rows[-1]['address'], 16), regs,
                                  mode if mode in ('write', 'read') else 'access', data_address, length, thumb)
            if found:
                found['note'] = 'instruction executed just before the reported PC'
            return found
        except Exception:      # best effort: never lose the hit over the hint
            return None

    def _native_record(self, event):
        words = event['regs']
        thumb = bool(words[16] & 0x20)
        pc = (words[15] - (2 if thumb else 4)) & 0xFFFFFFFF
        regs = {name: words[i] for i, name in enumerate(REG_NAMES)}
        regs['pc'], regs['cpsr'] = pc, words[16]
        data_address = int(self._trace['address'], 16)
        mode = self._trace.get('mode')
        access = self._find_access(pc, regs, thumb, mode, data_address) if (words[16] & 0x1F) in _CPSR_MODES else None
        return {'access': access, 'mode': mode, 'data_address': self._trace['address'], 'pc': f'0x{pc:08X}',
                'lr': f"0x{regs['lr']:08X}", 'thumb': thumb, 'registers': format_registers(regs),
                'time': time.strftime('%H:%M:%S'), 'cpu': self.cpu,
                'attribution': 'confirmed' if access and access.get('confirmed') else 'unconfirmed'}

    def _service_trace(self):
        # A breakpoint/step stop arrives through the stub; consume it so status reflects reality.
        if self._pending:
            self._pending.pop(0)
        else:
            self._poll()
        if self._trace.get('state') != 'armed':
            return
        with self._events_lock:
            events, self._events = self._events, []
            observed = self._event_count - self._reported_event_count
            self._reported_event_count = self._event_count
        trace = self._trace
        if trace['after_hit'] == 'continue':
            # No auto-disarm at 500 events: a hot address can reach that limit
            # before the next UI refresh, making it appear the watch never armed.
            # The 60-second timer and explicit Stop remain the safety bounds.
            trace['total'] += observed
            trace['skipped'] += max(0, observed - len(events))
        for event in events:
            record = self._native_record(event)
            self._hits = (self._hits + [record])[-16:]
            trace['sampled'] += 1
            if trace['after_hit'] == 'pause':
                trace['total'] += 1
            entry = trace['by_pc'].get(record['pc'])
            if entry:
                entry['count'] += 1
                entry['last'] = record
                if record.get('access') and (not entry.get('access') or record['access'].get('confirmed')):
                    entry['access'] = record['access']
            elif len(trace['by_pc']) < self.WATCH_PC_BUDGET:
                trace['by_pc'][record['pc']] = {'pc': record['pc'], 'count': 1, 'thumb': record['thumb'],
                                                'first_time': record['time'], 'last': record,
                                                'access': record.get('access')}
            trace['hit'] = record
            if trace['after_hit'] == 'pause':
                self._stop_native_watch()
                try:
                    self._pause()
                except (GbaDebugError, OSError, socket.timeout):
                    pass
                self._trace = {'state': 'hit', 'mode': record['mode'], 'address': trace.get('address'),
                               'hit': record, 'after_hit': 'pause', 'total': 1,
                               'note': 'The game was paused a moment after the write; the registers shown are '
                                       'the ones captured at the write.'}
                return
        self._check_trace_timeout()

    def _stop_trace(self, final):
        self._stop_native_watch()
        self._end_trace(final)


# ----------------------------------------------------------------------- router
class MelonDebugRouter:
    """Bind a CPU to GDB (JIT off) or native (JIT on), preserving game identity checks.

    The original GDB debugger remains untouched, including bounded continuous
    event sampling and timeout handling added in alpha.3.
    """

    MODES = ('auto', 'gdb', 'native')

    def __init__(self, scanner=None, patch_dir=None, read_fn=read_process):
        # Imported lazily because the native implementation inherits MelonDebugger.
        from malory_melonds_native_debug import MelonNativeDebugger
        self.scanner = scanner
        self._gdb = {cpu: MelonDebugger(cpu, patch_dir=patch_dir, read_fn=read_fn) for cpu in PROFILES_DS}
        self._native = {cpu: MelonNativeDebugger(cpu, patch_dir=patch_dir, read_fn=read_fn) for cpu in PROFILES_DS}
        self._debuggers = self._gdb  # compatibility for existing GDB-only callers/tests
        self._active = 'arm9'
        self._mode = {}
        self._lock = threading.RLock()

    @property
    def port(self):
        return self._gdb[self._active].port

    def _guard(self, action, args):
        """Bound-process/game checks (the equivalent of main.py's _gba_debug_backend)."""
        if self.scanner is None or '__bound_pid' not in args:
            return None
        pid, initial = args.get('__bound_pid'), args.get('__bound_game')
        selected = getattr(self.scanner, 'selected', None)
        if type(pid) is not int or not isinstance(selected, tuple) or selected[0] != pid:
            return 'melonDS process selection changed. Bind the emulator again in Find.'
        if action == 'disconnect':
            return None
        current = self.scanner.request('status', {})
        result = current.get('result') if current.get('ok') else None
        game = (result or {}).get('game'), (result or {}).get('code')
        if not all(isinstance(x, str) and x.strip() for x in game):
            return 'The loaded DS game could not be identified. Start the game and Bind again in Find.'
        identity = (game[0].strip(), game[1].strip())
        if not isinstance(initial, (tuple, list)) or len(initial) != 2:
            if action == 'status':
                return None
            return 'The DS game was not identified when it was bound. Start the game and Bind again in Find.'
        if identity != tuple(initial):
            self.close()
            return 'The DS game changed or could not be verified. Bind the game again in Find.'
        return None

    def _pick(self, cpu, requested, args, bound):
        if requested != 'auto':
            return requested
        port = int(args.get('port') or self._gdb[cpu].profile['port'])
        pid = bound if type(bound) is int else args.get('pid')
        # A missing stub is *normal* with JIT enabled. Never fall into GDB just
        # because the binding PID was omitted by a standalone caller.
        return 'gdb' if type(pid) is int and gba_stub_owned_by(pid, port) else 'native'

    def request(self, action, args=None):
        args = dict(args) if isinstance(args, dict) else {}
        with self._lock:
            problem = self._guard(action, args)
            if problem:
                return {'ok': False, 'error': problem}
            bound = args.get('__bound_pid')
            args = {k: v for k, v in args.items() if not k.startswith('__bound_')}
            cpu = args.pop('cpu', None) or self._active
            if cpu not in self._gdb:
                return {'ok': False, 'error': 'Choose the ARM9 or ARM7 CPU'}
            if action == 'connect':
                # Only connect uses `mode` for the *debugger transport*.
                # Watchpoints also send mode='write'/'access', and assembly
                # previews send mode='assembly'/'hex'. Never consume or
                # validate those command-specific modes in the router.
                requested = args.pop('mode', 'auto')
                if requested not in self.MODES:
                    return {'ok': False, 'error': 'Choose Auto, Native (JIT on) or GDB (JIT off)'}
                self._active = cpu
                if type(bound) is int:
                    args['pid'] = bound
                chosen = self._pick(cpu, requested, args, bound)
                alternate = (self._native if chosen == 'gdb' else self._gdb)[cpu]
                if alternate._socket is not None:
                    alternate.close()
                self._mode.pop(cpu, None)
                debugger = (self._gdb if chosen == 'gdb' else self._native)[cpu]
                reply = debugger.request(action, args)
                if reply.get('ok'):
                    self._mode[cpu] = chosen
            else:
                chosen = self._mode.get(cpu, 'gdb')
                debugger = (self._gdb if chosen == 'gdb' else self._native)[cpu]
                reply = debugger.request(action, args)
                if action == 'disconnect':
                    self._mode.pop(cpu, None)
            result = reply.get('result')
            if isinstance(result, dict):
                result.setdefault('cpu', cpu)
                result['mode'] = chosen
                result['modes'] = ['gdb', 'native']
                if action in ('status', 'connect', 'disconnect'):
                    result['cpus'] = {name: (self._native if self._mode.get(name) == 'native' else self._gdb)[name]
                                      ._status()['state'] for name in self._gdb}
            return reply

    def close(self):
        for group in (self._gdb, self._native):
            for debugger in group.values():
                debugger.close()
        self._mode.clear()
