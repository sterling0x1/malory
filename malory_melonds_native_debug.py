"""melonDS debugger that works with the JIT ON (no GDB stub).

melonDS only starts its GDB stub while the JIT is off, which makes the emulator much slower. This mode never
talks to the stub. It reads guest RAM and the two CPU register files straight out of the emulator process and
finds writes with an x86 hardware watch, exactly like the VBA-M Native mode.

What the experimental JIT-on path attempts (headless-core test cases are included):
  * Registers are only flushed by the recompiler at block boundaries, so PC and some registers can be stale.
    A write watch therefore reconstructs the writer: it decodes forward from the last flushed PC and keeps a
    store only when its effective address matches the watched address (otherwise the hit is "unconfirmed").
  * Execution breakpoints and single-step are impossible; use melonDS's own pause.
  * A host-side write to guest RAM does NOT invalidate compiled blocks, so live code edits use a guest instruction
    stub at a JIT boundary, which performs a write through the emulated bus. If that is definitively refused,
    patches are staged for Action Replay; an uncertain timeout is an error, never a verified live patch.

CPU register files are found by their layout in melonDS's ARM class: ``u32 Num`` (0 = ARM9, 1 = ARM7), six more
words, then ``u32 R[16]; u32 CPSR``. A candidate must also have a valid mode, plausible PC, and (when running) change.
"""
from __future__ import annotations

import re
import struct
import threading
import time
from collections import defaultdict

from malory_azahar_gdb import (_STORE, _LOAD, _block_end, _effective_address, _written_regs,
                                   decode_arm, format_registers)
from malory_gba_debug import GAME_REPLACED_NOTE, REG_NAMES, GbaDebugError, PatchConflict, WATCH_TYPES
from malory_mgba_direct import DirectUnavailable, maps_for, read_process, start_time, write_process
from malory_melonds_boundary import BoundaryError
from malory_melonds_inject import CavePicker, InjectError, LiveWriteConflict, live_write, set_registers, sp_usable
from malory_melonds import MAIN_BASE, MelonError
from malory_melonds_debug import (_ADDR, _CPSR_MODES, _WATCH_GUARD, _WATCHING, MelonDebugger,
                                      guest_to_host)
from malory_vbam_native_debug import HwWatch, NativeDebugUnavailable, _Link

# Num(4) + 6 more u32 fields precede R[16] in melonDS's ARM class.
NUM_TO_R = 28
def _byte_class(values):
    return b'[' + b''.join(b'\\x%02x' % v for v in sorted(values)) + b']'


_MODE_BYTES = [b for b in range(256) if (b & 0x1F) in _CPSR_MODES]
_FLAG_BYTES = [b for b in range(256) if b & 0x07 == 0]          # CPSR bits 24-26 are reserved zero
_SIGNATURE = re.compile(
    rb'(?=([\x00\x01]\x00\x00\x00(?s:.{84})(?s:...)[\x00-\x03\xff]'
    + _byte_class(_MODE_BYTES) + rb'\x00\x00' + _byte_class(_FLAG_BYTES) + rb'))')
WINDOW = 24            # instructions decoded forward from the last flushed PC


FAST_SPAN = 1 << 32     # one 4 GiB JIT virtual address space per DS CPU


def fastmem_bases(pid, inst, maps=maps_for):
    """Locate the two JIT views relative to melonDS's verified shared-memory mapping.

    On Linux, ARMJIT_Memory places ARM9 immediately after MemoryBase and
    ARM7 one 4 GiB virtual region later. Do not trust this layout unless
    /proc/PID/maps also exposes the same shared-memory file within a view.
    """
    rows = list(maps(pid))
    base = next((m for m in rows if m.start == inst.base), None)
    if base is None:
        return None
    fast9, fast7 = base.end, base.end + FAST_SPAN
    seen9 = seen7 = False
    for m in rows:
        if m is base or m.name != base.name:
            continue
        seen9 |= fast9 <= m.start < fast9 + FAST_SPAN
        seen7 |= fast7 <= m.start < fast7 + FAST_SPAN
    if not (seen9 or seen7):
        return None
    return fast9 if seen9 else None, fast7 if seen7 else None


def watch_alias_plan(pid, inst, cpu, address, length, maps=maps_for):
    """Prioritise up to four x86 watch slots and describe any incomplete coverage.

    A main-RAM mirror can have five possible host addresses: the canonical
    shared mapping plus the exact and canonical guest-address aliases in each
    JIT CPU view. Always protect the original guest address in *both* CPU views
    before spending the fourth slot on a canonical mirror for the selected CPU.
    A missing page is diagnostic, not a hard failure: melonDS maps JIT pages
    lazily and the hardware watch may become active when the mapping appears.
    """
    empty = {'selected': [], 'omitted': [], 'details': [], 'fastmem_found': False}
    if address >= 0x03800000 and cpu != 'arm7':
        return empty               # ARM9 cannot access ARM7 internal WRAM
    host = guest_to_host(inst, cpu, address, length)
    if host is None:
        return empty
    rows = list(maps(pid))
    main_map = next((m for m in rows if m.start == inst.base), None)
    wanted = main_map.name if main_map is not None else ''
    views = fastmem_bases(pid, inst, maps=lambda _pid: rows)
    candidates = [('host', host)]
    canonical = address
    if MAIN_BASE <= address < 0x03000000:
        canonical = MAIN_BASE + ((address - MAIN_BASE) & (inst.main_size - 1))
    available = []
    if views:
        for name, base in (('arm9', views[0]), ('arm7', views[1])):
            if base is not None and (address < 0x03800000 or name == 'arm7'):
                available.append((name, base))
        available.sort(key=lambda item: item[0] != cpu)
        # Both CPUs' exact guest aliases take priority over mirror fallbacks.
        candidates += [(name, base + address) for name, base in available]
        if canonical != address:
            candidates += [(name, base + canonical) for name, base in available]
    selected, omitted = candidates[:4], candidates[4:]

    def detail(label, addr):
        vma = next((m for m in rows if m.start <= addr and addr + length <= m.end and
                    (not wanted or m.name == wanted)), None)
        return {'label': label, 'address': f'0x{addr:X}', 'mapped_now': vma is not None,
                'perms': vma.perms if vma is not None else ''}

    return {'selected': selected, 'omitted': [detail(*entry) for entry in omitted],
            'details': [detail(*entry) for entry in selected], 'fastmem_found': bool(views)}


def watch_aliases(pid, inst, cpu, address, length, maps=maps_for):
    """Compatibility helper: ordered (CPU-view label, host pointer) watch addresses."""
    return watch_alias_plan(pid, inst, cpu, address, length, maps)['selected']


class PendingLivePatch(GbaDebugError):
    """The injected store might still execute; do not claim it is only staged."""


def _guest_pc_credible(pc, num):
    """Reject host pointers and obvious random data; allow normal DS code regions."""
    if not pc or pc & 1:
        return False
    if pc < 0x00010000:                         # ARM BIOS / ARM9 ITCM
        return True
    if 0x02000000 <= pc < 0x04000000:          # main RAM, shared and ARM7 WRAM
        return True
    if 0x06000000 <= pc < 0x07000000:          # executable VRAM configurations
        return True
    if 0x08000000 <= pc < 0x10000000:          # legacy Slot-2 regions
        return True
    return num == 0 and 0xFFFF0000 <= pc <= 0xFFFFFFFF  # ARM9 high vectors


def _guest_sp_credible(sp, num):
    """Validate DS stack locations, including mirrors of the 4 MiB main RAM.

    This is for read-only CPU discovery; live stub injection deliberately uses
    the stricter `sp_usable` validation before writing to the guest stack.
    """
    if sp & 3:
        return False
    if 0x02000100 <= sp < 0x03000000:       # main RAM, including high mirrors / ARM9 DTCM vicinity
        return True
    if 0x03000100 <= sp < 0x03800000:       # mirrored shared WRAM
        return True
    return num == 1 and 0x03800100 <= sp <= 0x03810000  # ARM7 internal WRAM


def _validate_object(pid, num_address, read_fn, *, maps=(), executable=()):
    """Validate the ARM class identity instead of accepting any numeric lookalike.

    The host object has a vtable pointer just before Num. On a real mapped
    process, the vtable must be readable, backed by an ELF image and have a
    virtual method in executable memory. If no executable mappings are
    available (the fake-memory tests), retain the structural-only check.
    """
    try:
        raw = read_fn(pid, num_address - 8, 8 + 192)
    except (OSError, DirectUnavailable, struct.error):
        return None
    if len(raw) < 8 + 192:
        return None
    vptr = struct.unpack_from('<Q', raw, 0)[0]
    if vptr < 0x10000 or vptr >> 47 or vptr & 7:
        return None
    num = struct.unpack_from('<I', raw, 8)[0]
    exception_base = struct.unpack_from('<I', raw, 8 + 28 + 40 * 4)[0]
    if exception_base != 0 and not (num == 0 and exception_base == 0xFFFF0000):
        return None
    if executable:
        containing = next((m for m in maps if m.start <= vptr and vptr + 8 <= m.end), None)
        if containing is None or 'r' not in containing.perms or not containing.name.startswith('/'):
            return None
        try:
            first_virtual = struct.unpack('<Q', read_fn(pid, vptr, 8))[0]
        except (OSError, DirectUnavailable, struct.error):
            return None
        if not any(m.start <= first_virtual < m.end for m in executable):
            return None
    return vptr


def find_cpu_blocks(pid, read_fn=read_process, budget=1 << 30, chunk=(1 << 20) - 128, progress=None):
    """{0: [addresses of ARM9 R[16]], 1: [addresses of ARM7 R[16]]} candidate register files."""
    found = {0: [], 1: []}
    spent = 0
    all_maps = maps_for(pid)
    executable = [m for m in all_maps if 'x' in m.perms]

    def eligible(m):
        # rwx mappings are the JIT code cache: compiled code never holds a CPU's register file, and skipping them
        # saves most of the scan on a running game.
        if not m.perms.startswith('rw') or 'x' in m.perms or 'melondsfastmem' in m.name or m.name.startswith('[stack'):
            return False
        return not m.name or m.name.startswith('[heap]') or m.name.startswith('[anon')
    total = min(budget, sum(m.end - m.start for m in all_maps if eligible(m))) or 1
    for m in all_maps:
        if not eligible(m):
            continue
        for start in range(m.start, m.end, chunk):
            size = min(chunk + 96, m.end - start)
            if spent + size > budget:
                return found
            try:
                data = read_fn(pid, start, size)
            except (OSError, DirectUnavailable):
                continue
            spent += size
            if progress is not None:
                progress(spent, total)
            if not data.strip(b'\0'):
                continue                        # untouched zero pages cannot hold a live register file
            for hit in _SIGNATURE.finditer(data):
                at = hit.start()
                if at % 4 or at + 96 > len(data):
                    continue
                words = struct.unpack_from('<24I', data, at)
                num = words[0]
                r15 = words[7 + 15]
                cpsr = words[7 + 16]
                sp = words[7 + 13]
                if not (_guest_pc_credible(r15, num) and _guest_sp_credible(sp, num)):
                    continue                    # R15 and SP must be addresses inside real DS CPU regions
                if ((cpsr & 0x1F) not in _CPSR_MODES or (cpsr & 0x07FFFF00) or
                        words[2] & ~0x01010101):
                    continue                    # StopExecution holds three 0/1 flag bytes
                num_address = start + at
                if _validate_object(pid, num_address, read_fn, maps=all_maps, executable=executable) is None:
                    continue
                found[num].append(num_address + NUM_TO_R)
    return found


def choose_blocks(pid, found, read_fn=read_process, samples=6, pause=0.03):
    """One live register file per CPU. A CPU with no unique choice maps to None (never guessed)."""
    flat = [a for lst in found.values() for a in lst]
    activity = dict.fromkeys(flat, 0)
    previous = {}
    for round_ in range(samples):
        for address in flat:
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
    chosen = {}
    for num, addresses in found.items():
        live = [a for a in addresses if activity[a] > 0]
        if len(live) == 1:
            chosen[num] = live[0]
        elif not live and len(addresses) == 1:
            chosen[num] = addresses[0]          # a halted CPU legitimately never changes
        else:
            chosen[num] = None
    return chosen


def attribute_write(rows, regs, thumb, mode, data_address, length, prefer='first'):
    """Which instruction in the decoded block can have touched data_address, given flushed registers.

    Returns (best, candidates). `best['confirmed']` is True only when exactly the effective address matches."""
    kind = _STORE if mode == 'write' else _LOAD if mode == 'read' else None
    clobbered, candidates = set(), []
    for row in rows:
        m = row['mnemonic'].split('.')[0]
        wanted = (kind.match(m) if kind else (_STORE.match(m) or _LOAD.match(m)))
        if wanted:
            base = re.search(r'\[\s*(\w+)', row['operands'].lower())
            ea = None
            if base and base.group(1) not in clobbered:
                ea = _effective_address(row, regs, thumb)
            hit = ea is not None and ea < data_address + length and data_address < ea + 8
            candidates.append({'address': row['address'], 'text': row['text'], 'thumb': thumb,
                               'confirmed': bool(hit), 'ea': f'0x{ea:08X}' if ea is not None else None,
                               'size': row['size']})
        clobbered |= _written_regs(row)
        if _block_end(row):
            break
    confirmed = [c for c in candidates if c['confirmed']]
    if confirmed:
        return (confirmed[0] if prefer == 'first' else confirmed[-1]), candidates
    return (candidates[0] if candidates else None), candidates


_PICKERS = {}
# The two CPU register files of one melonDS process are found by ONE memory scan, shared by the ARM9 and ARM7
# debuggers and kept for the life of the process. Reconnecting, or switching CPU, never repeats it; a CPU that was
# not unique at the time is re-judged from the cached candidates (cheap) instead of re-reading the whole process.
_LOCATED = {}
_LOCATE_LOCKS = defaultdict(threading.Lock)
RESCAN_AFTER = 30.0




class MelonNativeDebugger(MelonDebugger):
    """Same request envelope and result shapes as MelonDebugger, JIT-on experimental."""

    mode = 'native'

    def __init__(self, cpu='arm9', write_fn=write_process, **kwargs):
        super().__init__(cpu, **kwargs)
        self.write_fn = write_fn
        self.profile = dict(self.profile, interrupt=False, label=self.profile['label'] + ' (native)',
                            enable='Open the game in melonDS, bind it in Find, then connect. No GDB setup and no '
                                   'JIT change needed.')
        self._started = None
        self._blocks = {}
        self._note = ''
        self._both = None
        self._last_discovery = 0.0
        self._ready = threading.Event()
        self._ready.set()
        self._progress = None
        self._wait_seconds = 25.0
        self.background_locate = True

    # -------------------------------------------------------------- session
    def _capabilities(self):
        return {'interrupt': False, 'pause': False, 'step': False, 'breakpoints': False, 'rom_writes': False,
                'watch_width': True, 'watch_modes': ['write', 'access'], 'native': True, 'jit_safe': True,
                'live_patch': True, 'register_edit': True, 'architecture': self.profile['arch'], 'address_space': 'DS guest',
                'cpu': self.cpu}

    def _status(self):
        out = super()._status()
        out['staged_patches'] = [f'0x{a:08X}' for a, p in self._patches.items() if p.get('staged')]
        out['patches'] = [f'0x{a:08X}' for a, p in self._patches.items() if not p.get('staged')]
        out['mode'] = 'native'
        out['pid'] = self._pid
        if self._note:
            out['registers_unavailable'] = self._note
        if not self._ready.is_set():
            done, total = self._progress or (0, 1)
            out['locating'] = {'percent': min(99, int(100 * done / max(1, total)))}
        out['note'] = ('Native mode works with the JIT on: it reads the running game directly and finds writes with a '
                       'hardware watch. Code patches and register edits are applied live between compiled blocks '
                       '(the game itself performs the store so the JIT drops its stale copy). It cannot pause, step '
                       'or set breakpoints. With the JIT, PC and registers are only exact at compiled-block '
                       'boundaries, so a hit is marked confirmed only when the decoded instruction\'s address '
                       'matches.')
        return out

    def _verify(self):
        if self._pid is None or start_time(self._pid) != self._started:
            raise GbaDebugError('melonDS exited or restarted. Bind the game again in Find.')

    def _require(self):
        if self._socket is None:
            raise GbaDebugError('Connect to melonDS first.')
        self._verify()

    def _do_connect(self, args):
        if self._socket is not None:
            return self._status()
        pid = args.get('pid')
        if type(pid) is not int or pid <= 1:
            raise GbaDebugError('Bind the melonDS process in Find first.')
        self._pid, self._started = pid, start_time(pid)
        try:
            self._locate_instance()
        except GbaDebugError:
            self._pid = None
            raise
        self._blocks, self._note, self._progress = {}, '', None
        self._socket, self._state = _Link(), 'running'
        if self.background_locate:
            self._locate_in_background()
        else:
            self._discover_blocks()
        self._stop_reason = 'Running (native mode)'
        return self._status()

    def _on_progress(self, done, total):
        self._progress = (done, total)

    def _locate_in_background(self):
        """Connecting must not wait for the memory scan: it can take a while on a big melonDS process."""
        pid, started = self._pid, self._started
        self._ready.clear()

        def work():
            try:
                self._discover_blocks()
            except Exception as exc:            # noqa: BLE001 - never leave a waiter hanging
                if self._pid == pid:
                    self._blocks, self._note = {}, f'CPU register search failed: {exc}'
            finally:
                if self._pid == pid and self._started == started:
                    self._ready.set()
        threading.Thread(target=work, name='melonds-locate', daemon=True).start()

    def _wait_blocks(self):
        if self._ready.is_set():
            return
        if not self._ready.wait(self._wait_seconds):
            done, total = self._progress or (0, 1)
            raise GbaDebugError(f'Still locating the CPU registers ({min(99, int(100 * done / max(1, total)))}%). '
                                'This happens once per melonDS session; try again in a few seconds.')

    def _discover_blocks(self):
        self._last_discovery = time.monotonic()
        pid, started = self._pid, self._started
        key = (pid, started)
        want = 0 if self.cpu == 'arm9' else 1
        try:
            with _LOCATE_LOCKS[key]:
                entry = _LOCATED.get(key)
                stale = (entry is not None and time.monotonic() - entry['at'] >= RESCAN_AFTER and
                         not entry['found'].get(want))
                if entry is None or stale:
                    entry = {'found': find_cpu_blocks(pid, self.read_fn, progress=self._on_progress),
                             'at': time.monotonic()}
                    _LOCATED[key] = entry
                found = entry['found']
                chosen = choose_blocks(pid, found, self.read_fn)
                if chosen.get(want) is None and found.get(want) and \
                        time.monotonic() - entry['at'] >= RESCAN_AFTER:
                    # every cached candidate went bad (freed or reused): look again, once
                    entry = {'found': find_cpu_blocks(pid, self.read_fn, progress=self._on_progress),
                             'at': time.monotonic()}
                    _LOCATED[key] = entry
                    found = entry['found']
                    chosen = choose_blocks(pid, found, self.read_fn)
        except (OSError, DirectUnavailable, NativeDebugUnavailable) as exc:
            if self._pid == pid:
                self._blocks, self._note = {}, str(exc)
            return
        if self._pid != pid:
            return
        self._blocks = chosen
        if self._blocks.get(want) is None:
            counts = {num: len(found.get(num, ())) for num in (0, 1)}
            selected = counts[want]
            reason = 'no candidates passed structural validation' if selected == 0 else 'more than one candidate remains'
            self._note = (f'{self.cpu.upper()} CPU registers unavailable ({reason}; '
                          f'ARM9: {counts[0]}, ARM7: {counts[1]} candidates after validation). '
                          'Malory will not guess a live CPU-state pointer.')
        else:
            self._note = ''

    def _native_block(self):
        self._wait_blocks()
        num = 0 if self.cpu == 'arm9' else 1
        if self._blocks.get(num) is None and time.monotonic() - self._last_discovery >= 5.0:
            self._verify()
            self._discover_blocks()
        return self._blocks.get(num)

    def _do_disconnect(self, _args):
        self._close()
        return self._status()

    def _close(self):
        super()._close()
        self._pid = self._started = None
        self._blocks = {}
        self._progress = None
        self._ready.set()                       # nothing may wait on a search for a process we let go of

    # -------------------------------------------------- execution control: unavailable
    def _pause(self):
        return False

    def _continue(self):
        return None

    def _ensure_stopped(self, _what):
        return False

    def _poll(self):
        return None

    def _do_pause(self, _args):
        raise GbaDebugError('Native mode cannot pause melonDS. Use melonDS\'s own pause, or GDB mode (JIT off).')

    def _do_continue(self, _args):
        return self._status()

    def _do_step(self, _args):
        raise GbaDebugError('Native mode cannot single-step because the JIT runs compiled blocks. Use GDB mode '
                            '(JIT off) for stepping.')

    def _do_break_set(self, _args):
        raise GbaDebugError('Native mode has no execution breakpoints with the JIT on. Use a write watch to find the '
                            'code, or GDB mode (JIT off).')

    def _do_break_clear(self, _args):
        raise GbaDebugError('Native mode has no execution breakpoints.')

    def _clear_breaks(self):
        self._breaks = {}

    # ------------------------------------------------------------------ memory
    def _gdb_read(self, address, length):
        self._verify()
        out = bytearray()
        try:
            while len(out) < length:
                take = min(4096, length - len(out))
                host = guest_to_host(self._instance or self._locate_instance(), self.cpu, address + len(out), take)
                if host is None:
                    raise GbaDebugError(f'0x{address + len(out):08X} is not main RAM or WRAM (native mode)')
                out += self.read_fn(self._pid, host, take)
        except (OSError, DirectUnavailable) as exc:
            raise GbaDebugError(f'Cannot read DS memory at 0x{address:08X}: {exc}') from exc
        return bytes(out)

    def _gdb_write(self, address, data):
        raise GbaDebugError('Native mode does not write guest code: the JIT would keep running the old compiled '
                            'blocks.')

    def _read_code(self, address, length):
        self._require()
        return self._gdb_read(address, length)

    def _read_registers(self):
        block = self._native_block()
        if block is None:
            raise GbaDebugError(self._note or 'CPU registers could not be located')
        words = struct.unpack('<17I', self.read_fn(self._pid, block, 68))
        thumb = bool(words[16] & 0x20)
        regs = {name: words[i] for i, name in enumerate(REG_NAMES)}
        regs['pc'] = (words[15] - (2 if thumb else 4)) & 0xFFFFFFFF
        regs['cpsr'] = words[16]
        self._regs = regs
        self._stop_pc = regs['pc']
        return regs

    def _do_registers(self, _args):
        self._require()
        regs = self._read_registers()
        return {'registers': format_registers(regs), 'pc': f"0x{regs['pc']:08X}", 'thumb': bool(regs['cpsr'] & 0x20),
                'live': True, 'jit_note': 'With the JIT these are the values at the last compiled-block boundary.'}

    # ----------------------------------------------------------------- patches
    def _cpu_for(self, address, size):
        """Which CPU must perform a store to ``address`` and where its register file is."""
        self._wait_blocks()
        num = 1 if 0x03800000 <= address and address + size <= 0x03810000 else (0 if self.cpu == 'arm9' else 1)
        block = self._blocks.get(num)
        if block is None:
            self._verify()
            self._discover_blocks()
            block = self._blocks.get(num)
        if block is None:
            raise GbaDebugError(self._note or f"The {'ARM9' if num == 0 else 'ARM7'} register file could not be "
                                              'identified, so a live change is not possible.')
        return num, block

    def _release_watch_for_ptrace(self):
        """An active hardware watch owns ptrace; release it before a live change.

        Preserve the recorded hits and explain why the watch was stopped.
        """
        if self._trace.get('state') in ('armed', 'stopping'):
            self._stop_trace('stopped')
            self._trace['note'] = ('The watchpoint was stopped automatically so the live change could run (only one '
                                   'ptrace session can hold the game). Arm it again if you still need it.')

    def _live_write(self, address, data, expected=None):
        """Write ``data`` into guest memory so that the JIT sees it. Returns ('stub'|'interpreter', info)."""
        inst = self._instance or self._locate_instance()
        _, block = self._cpu_for(address, len(data))
        picker = _PICKERS.setdefault((self._pid, self._started), CavePicker())
        region = (MAIN_BASE, inst.base, min(inst.main_size, 0x1000000))
        host = guest_to_host(inst, self.cpu, address, len(data))
        if host is None:
            raise GbaDebugError('That address is not main RAM or WRAM')
        self._release_watch_for_ptrace()
        try:
            out = live_write(self._pid, block, region, picker, [(address, data)], read_fn=self.read_fn,
                             write_fn=self.write_fn, checks=((host, expected),) if expected is not None else (),
                             direct_writes=[(host, data)])
        except LiveWriteConflict as exc:
            raise PatchConflict(str(exc)) from exc
        except BoundaryError as exc:
            raise GbaDebugError(f'Live patch not possible: {exc}') from exc
        except InjectError as exc:
            raise GbaDebugError(f'Live patch not possible: {exc}')
        if not out.get('done'):
            raise PendingLivePatch('Live patch timed out before completion was confirmed. The guest stub may still '
                                   'execute later. Do not immediately retry or assume the bytes are unchanged; '
                                   'inspect them and restart the test game if uncertain.')
        return out.get('via', 'stub'), out

    def _do_patch_apply(self, args):
        """Apply live between compiled blocks; fall back to staging for an Action Replay export when that is impossible."""
        self._require()
        address, thumb, new = self._patch_bytes(args)
        self._writable(address, len(new))
        current = self._gdb_read(address, len(new))
        original = self._patch_original(address, thumb, new, current, args.get('expected_hex'))
        try:
            via, details = self._live_write(address, new, expected=current)
        except (PendingLivePatch, PatchConflict):
            # We cannot honestly call this staged: the guest stub may already
            # be queued to apply the store after our polling deadline.
            raise
        except GbaDebugError as exc:
            self._patches[address] = {'original': original, 'patched': new, 'thumb': thumb, 'region': 'ram',
                                      'staged': True}
            return {**self._status(), 'address': f'0x{address:08X}', 'after_hex': new.hex().upper(),
                    'verified': False, 'staged': True, 'live': False, 'region': 'ram',
                    'note': f'{exc} The patch is staged only: use Save patch to get an Action Replay code.'}
        if self._gdb_read(address, len(new)) != new:
            raise GbaDebugError('Code write did not verify')
        self._patches[address] = {'original': original, 'patched': new, 'thumb': thumb, 'region': 'ram', 'live': True}
        return {**self._status(), 'address': f'0x{address:08X}', 'after_hex': new.hex().upper(), 'verified': True,
                'staged': False, 'live': True, 'via': via, 'region': 'ram',
                **({'note': details['cleanup_note']} if details.get('cleanup_note') else {})}

    def _do_patch_restore(self, args):
        raw = args.get('address')
        if not isinstance(raw, str) or not _ADDR.fullmatch(raw):
            raise ValueError('Select a patched instruction')
        address = int(raw, 16)
        item = self._patches.get(address)
        if not item:
            raise GbaDebugError('No Malory patch at this address')
        if item.get('live'):
            self._require()
            current = self._gdb_read(address, len(item['original']))
            if current not in (item['original'], item['patched']):
                del self._patches[address]      # game's own code now; never overwrite it, just forget our record
                return {'address': f'0x{address:08X}', 'restored': False, **self._status(), 'note': GAME_REPLACED_NOTE}
            if current != item['original']:
                self._live_write(address, item['original'], expected=current)
            if self._gdb_read(address, len(item['original'])) != item['original']:
                raise GbaDebugError('Restore did not verify')
        del self._patches[address]
        return {'address': f'0x{address:08X}', 'restored': True, 'live': bool(item.get('live')), **self._status()}

    # --------------------------------------------------------------- registers
    def _do_registers_set(self, args):
        """Change registers while the game is parked between compiled blocks (r0-r12, sp, lr, pc, cpsr flags)."""
        self._require()
        raw = args.get('values')
        if raw is None and args.get('register') is not None:
            raw = {args['register']: args.get('value')}
        if not isinstance(raw, dict) or not raw or len(raw) > 17:
            raise ValueError('Give registers and values, for example {"r0": "0x1234"}')
        values = {}
        for name, text in raw.items():
            key = str(name).lower()
            if key not in REG_NAMES and key != 'cpsr':
                raise ValueError(f'Unknown register {name}')
            try:
                value = int(text, 16) if isinstance(text, str) else int(text)
            except (TypeError, ValueError):
                raise ValueError(f'{name}: enter a hex value such as 0x1234')
            if not 0 <= value <= 0xFFFFFFFF:
                raise ValueError(f'{name}: out of range')
            index = 16 if key == 'cpsr' else REG_NAMES.index(key)
            if index == 15 and value & 1:
                raise ValueError('pc must be even; the ARM/Thumb state is not changed here')
            values[index] = value
        block = self._native_block()
        if block is None:
            raise GbaDebugError(self._note or 'CPU registers could not be located')
        self._release_watch_for_ptrace()
        try:
            set_registers(self._pid, block, values, read_fn=self.read_fn, write_fn=self.write_fn)
        except BoundaryError as exc:
            if exc.jit_inactive:
                raise GbaDebugError('The JIT is off, so edit registers in GDB mode (pause first).')
            raise GbaDebugError(f'Register edit not possible: {exc}')
        except InjectError as exc:
            raise GbaDebugError(str(exc))
        regs = self._read_registers()
        return {'changed': sorted(('cpsr' if i == 16 else REG_NAMES[i]) for i in values), 'registers': format_registers(regs),
                'pc': f"0x{regs['pc']:08X}", 'live': True,
                'note': 'Applied while the game was parked between compiled blocks. Only the flag and interrupt bits '
                        'of cpsr change; mode and ARM/Thumb state are never altered.'}

    # ---------------------------------------------------------------- watching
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
        inst = self._locate_instance()
        alias_plan = watch_alias_plan(self._pid, inst, self.cpu, address, length)
        aliases = alias_plan['selected']
        if not aliases:
            raise GbaDebugError('Watchpoints are limited to main RAM and WRAM')
        host = aliases[0][1]
        block = self._native_block()
        if block is None:
            raise GbaDebugError('This CPU\'s registers could not be located, so a hit could not be attributed to an '
                                'instruction. ' + (self._note or ''))
        others = [b for n, b in self._blocks.items() if b and b != block]
        with _WATCH_GUARD:
            if self._pid in _WATCHING and _WATCHING[self._pid] is not self:
                raise GbaDebugError('Another melonDS CPU already has the hardware watch. Stop it first.')
            _WATCHING[self._pid] = self
        with self._events_lock:
            self._events, self._event_count, self._reported_event_count = [], 0, 0
            self._both = None
        reader = self.read_fn

        def capture(pid, at, size):
            data = reader(pid, at, size)
            if at == block and size == 68:
                extra = {}
                for other in others:
                    try:
                        extra[other] = struct.unpack('<17I', reader(pid, other, 68))
                    except (OSError, DirectUnavailable, struct.error):
                        pass
                self._both = extra
            return data

        labels = [label for label, _ in aliases]

        def on_event(event):
            event['others'] = self._both or {}
            event['via'] = sorted({labels[i] for i in range(len(labels)) if event.get('slots', 0) >> i & 1})
            self._on_event(event)

        watch = HwWatch(self._pid, host, length, mode != 'write', block, on_event, capture,
                        extra_hosts=[value for _, value in aliases[1:]])
        watch.thread.name = 'melonds-native-hwwatch'
        try:
            watch.start()
        except (NativeDebugUnavailable, GbaDebugError):
            with _WATCH_GUARD:
                _WATCHING.pop(self._pid, None)
            raise
        self._watch = watch
        notes = []
        if after_hit == 'pause':
            notes.append('Native mode cannot freeze the game; the first hit ends the watch and saves its details.')
        if not alias_plan['fastmem_found']:
            notes.append('JIT Fastmem aliases were not identified; only the main guest-RAM mapping is monitored.')
        if alias_plan['omitted']:
            notes.append(f"{len(alias_plan['omitted'])} mirrored alias(es) could not fit in the four hardware slots.")
        if any(not entry['mapped_now'] for entry in alias_plan['details']):
            notes.append('Some JIT pages are not mapped yet; melonDS may map them when the game accesses them.')
        self._trace = {'state': 'armed', 'mode': mode, 'address': f'0x{address:08X}', 'length': length,
                       'seconds': seconds, 'started': time.monotonic(), 'after_hit': after_hit,
                       'total': 0, 'sampled': 0, 'skipped': 0, 'by_pc': {}, 'covers': f'{length} bytes (hardware)',
                       'aliases': list(dict.fromkeys(labels)), 'alias_details': alias_plan['details'],
                       'alias_omitted': alias_plan['omitted'], 'note': ' '.join(notes)}
        self._start_watcher()
        return self._status()

    def _decode_block(self, pc, thumb):
        step = 2 if thumb else 4
        data = self._peek_guest(pc & ~(step - 1), WINDOW * step)
        if not data:
            return []
        return decode_arm(data, pc & ~(step - 1), thumb)

    def _decode_before(self, pc, thumb, count=1):
        """The instruction just before pc: with the interpreter the registers are current, so only it can be checked."""
        step = 2 if thumb else 4
        start = (pc & ~(step - 1)) - count * step
        data = self._peek_guest(start, count * step)
        return decode_arm(data, start, thumb) if data else []

    def _native_record(self, event):
        mode = self._trace.get('mode')
        data_address = int(self._trace['address'], 16)
        length = int(self._trace.get('length') or 4)
        own = {0: 'arm9', 1: 'arm7'}
        sources = [(self.cpu, event['regs'])]
        for address, words in (event.get('others') or {}).items():
            for num, name in own.items():
                if self._blocks.get(num) == address and name != self.cpu:
                    sources.append((name, list(words)))
        via = [name for name in (event.get('via') or ()) if name in ('arm9', 'arm7')]
        if len(via) == 1:   # the triggered JIT view identifies which guest CPU performed the write
            sources.sort(key=lambda entry: entry[0] != via[0])
        best = None
        for cpu_name, words in sources:
            if (words[16] & 0x1F) not in _CPSR_MODES:
                continue
            for thumb in (bool(words[16] & 0x20),):
                regs = {name: words[i] for i, name in enumerate(REG_NAMES)}
                pc = (words[15] - (2 if thumb else 4)) & 0xFFFFFFFF
                regs['pc'], regs['cpsr'] = pc, words[16]
                saved = self.cpu
                self.cpu = cpu_name                  # code is read through this CPU's address view
                try:
                    rows = self._decode_block(pc, thumb)
                finally:
                    self.cpu = saved
                found, candidates = attribute_write(rows, regs, thumb, mode, data_address, length)
                if not (found and found['confirmed']):
                    self.cpu = cpu_name
                    try:
                        back = self._decode_before(pc, thumb, 1)
                    finally:
                        self.cpu = saved
                    again, more = attribute_write(back, regs, thumb, mode, data_address, length, prefer='last')
                    if again and again['confirmed']:
                        found, candidates = again, more + candidates
                entry = (cpu_name, regs, thumb, found, candidates, pc)
                if found and found['confirmed']:
                    best = entry
                    break
                if best is None and cpu_name == self.cpu:
                    best = entry
            if best and best[3] and best[3]['confirmed']:
                break
        if best is None:
            return {'access': None, 'mode': mode, 'data_address': self._trace['address'], 'pc': '0x00000000',
                    'lr': '0x00000000', 'thumb': False, 'registers': [], 'time': time.strftime('%H:%M:%S'),
                    'cpu': self.cpu, 'attribution': 'unconfirmed', 'precision': 'none'}
        cpu_name, regs, thumb, found, candidates, flushed_pc = best
        confirmed = bool(found and found['confirmed'])
        shown_pc = flushed_pc
        if confirmed:
            shown_pc = (int(found['address'], 16) + found['size']) & 0xFFFFFFFF
        record_regs = dict(regs, pc=shown_pc)
        return {'access': found if confirmed else None, 'mode': mode, 'data_address': self._trace['address'],
                'pc': f'0x{shown_pc:08X}', 'lr': f"0x{regs['lr']:08X}", 'thumb': thumb,
                'registers': format_registers(record_regs), 'time': time.strftime('%H:%M:%S'), 'cpu': cpu_name,
                'attribution': 'confirmed' if confirmed else 'unconfirmed', 'precision': 'jit-block',
                'candidates': [] if confirmed else candidates[:4],
                'flushed_pc': f'0x{flushed_pc:08X}'}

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
