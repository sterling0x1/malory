"""PC (host x86-64) Debug on the shared Watch / Code / Patches layout (0.9.4-alpha.70).

The PC debugger was the oldest screen (engine.js) with its own layout and a tiny x86 assembler. This backend gives the
new ui/src/pc.js the same kind of contract the emulator debuggers have (PSP's is the model), on top of what already
exists:
- RegLatch (project/RegLatch) through the plugin's host debug channel: attach, hardware watchpoints (many hits per
  watch, registers captured at each), disassembly, verified code edits, the code cave (0.1.4), breakpoints.
- malory_host_watch: aligned windows for unaligned values and ``find_writer`` (which instruction ending at the
  trap RIP wrote the watched bytes, checked against the captured registers).
- The bundled Keystone (full Intel-syntax x86-64 assembler) and Capstone (decode of what will be written).
- malory_pc_patch_library: saved patches, module-relative, so they survive ASLR.

Every request is for the game bound in Find (main's native target identity).
"""
from __future__ import annotations

import asyncio
import os
import re
import time

from malory_host_watch import aligned_windows
from malory_pc_access import classify, read_stop

ADDRESS = re.compile(r'^(0x)?[0-9a-fA-F]{1,16}$')
WATCH_SECONDS = 60
WATCH_MAX_HITS = 500
SITES_SHOWN = 40


class PcDebugError(ValueError):
    pass


def _int(text):
    text = str(text or '').strip()
    if not ADDRESS.match(text):
        raise PcDebugError(f'Not an address: {text!r}')
    return int(text, 16)


def hex_address(value):
    return f'0x{value:X}'


def _keystone():
    from malory_eden_guest import _arm64_assembler       # the bundled Keystone, loaded under a private name
    return _arm64_assembler()


def _capstone():
    from malory_eden_guest import _arm64_decoder
    return _arm64_decoder()[0]


def assemble_x86(text, address, bits=64):
    """Intel-syntax x86-64 through the bundled Keystone. Several instructions: separate them with ';'."""
    ks = _keystone()
    engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32 if bits == 32 else ks.KS_MODE_64)
    try:
        encoded, _ = engine.asm(str(text), address)
    except Exception as exc:                   # keystone raises KsError
        raise PcDebugError(f'Cannot assemble "{text}": {exc}') from exc
    if not encoded:
        raise PcDebugError('The assembler produced no bytes')
    return bytes(encoded)


def decode_x86(data, address, limit=64, bits=64):
    cs = _capstone()
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32 if bits == 32 else cs.CS_MODE_64)
    rows = []
    for insn in engine.disasm(bytes(data), address):
        rows.append({'address': hex_address(insn.address), 'bytes': insn.bytes.hex().upper(),
                     'text': f'{insn.mnemonic} {insn.op_str}'.strip(), 'size': insn.size})
        if len(rows) >= limit:
            break
    return rows


def fit_patch(new, original_size):
    """New bytes padded with NOPs to the original instruction's size; longer ones require a wider preview."""
    if len(new) > original_size:
        raise PcDebugError(f'The new code is {len(new)} bytes but the instruction is {original_size}: it would '
                           'overwrite the next instruction. Use Auto fit in PC Debug → Code.')
    return new + b'\x90' * (original_size - len(new))


def _registers(snapshot):
    order = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14',
             'r15', 'rip', 'eflags')
    regs = {str(k).lower(): v for k, v in (snapshot or {}).items()}
    out = [[name, str(regs[name])] for name in order if name in regs]
    out += [[k, str(v)] for k, v in sorted(regs.items()) if k not in order]
    return out


class PcDebug:
    """One per plugin. ``main`` is the Plugin: its host debug request path (target sync, RegLatch), the host watch
    keeper and the native target identity."""

    def __init__(self, main):
        self.main = main
        self.watch = None              # {'address', 'length', 'mode', 'since', 'started', 'seconds', ...}
        self.sites = {}                # writer address -> site
        self.decodes = {}  # cleared before every batch, never cache a register-dependent verdict
        self.seen = 0
        self.live = {}                 # address -> {'before', 'after', 'kind': 'edit' | 'cave', 'cave'}
        self.plan = None
        self.applied = {}              # saved patch id -> address it was switched on at (this run)

    # ------------------------------------------------------------------ plumbing
    def _identity(self):
        identity = getattr(getattr(self.main, '_native_target', None), 'identity', None)
        if not identity:
            raise PcDebugError('Bind the PC game in Find first.')
        return identity

    async def _call(self, action, args=None):
        await self.main._native_target.bridge_bound()
        reply = await self.main.malory_request(action, args or {})
        if not isinstance(reply, dict) or not reply.get('ok'):
            raise PcDebugError(str((reply or {}).get('error') or f'{action} failed'))
        return reply.get('result')

    async def _watch_call(self, action, args):
        await self.main._native_target.bridge_bound()
        reply = await self.main._host_watch_request(action, args)
        if not isinstance(reply, dict) or not reply.get('ok'):
            raise PcDebugError(str((reply or {}).get('error') or f'{action} failed'))
        return reply.get('result')

    async def _state(self):
        state = await self._call('debug_state', {}) or {}
        self._sync_live(state)
        return state

    def _sync_live(self, state):
        """RegLatch restores every code edit when it detaches (also when a watch ends and auto-detaches): forget
        the edits it no longer holds, so the screen never shows a live edit that is gone."""
        held = set((state.get('code_patches') or {}).keys()) if state.get('pid') else set()
        for address in [a for a in self.live if self._key(a) not in held and self.live[a].get('via') != 'mem']:
            self.live.pop(address, None)

    async def _detach_if_idle(self):
        """While RegLatch is attached, every signal any game thread gets stops it until RegLatch resumes it: on
        shadPS4 that ran the game at 3-4 fps (Deck, 25 Nov 2026). Detach as soon as nothing needs the debugger."""
        state = await self._state()
        if (not state.get('pid') or state.get('breakpoints') or state.get('code_patches')
                or state.get('watchpoints')):
            return False
        if self.watch and self.watch.get('running') and self.watch.get('engine') != 'kernel':
            return False
        await self._call('debug_detach', {})
        return True

    def _mem_write(self, address, data):
        """Write game code without leaving the debugger attached (malory_code_edit.mem_write)."""
        from malory_code_edit import mem_write
        return mem_write(self._identity()['pid'], address, data)

    async def _attached(self):
        state = await self._state()
        if not state.get('pid'):
            await self._call('debug_attach', {})
            await self._call('debug_continue', {})
            state = await self._state()
        return state

    async def request(self, action, args):
        handler = getattr(self, '_do_' + str(action), None)
        if handler is None:
            return {'ok': False, 'error': f'Unknown PC debug action {action!r}'}
        try:
            return {'ok': True, 'result': await handler(args or {})}
        except (PcDebugError, ValueError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}

    # ------------------------------------------------------------------ status
    async def _do_status(self, _args):
        identity = self._identity()
        try:
            comm = open(f"/proc/{identity['pid']}/comm").read().strip()
        except OSError:
            comm = ''
        state = await self._state()
        paused = bool(state.get('pid')) and bool(state.get('threads')) and all((state.get('threads') or {}).values())
        return {'pid': identity['pid'], 'appid': identity['appid'], 'title': comm or f"PID {identity['pid']}",
                'attached': bool(state.get('pid')), 'paused': paused,
                'breakpoints': [hex_address(int(k)) if str(k).isdigit() else str(k)
                                for k in (state.get('breakpoints') or {})],
                'live': self._live_view()}

    async def _do_attach(self, _args):
        await self._attached()
        return await self._do_status({})

    async def _do_detach(self, _args):
        if self.watch and self.watch.get('running'):
            await self._do_watch_stop({})
        await self._call('debug_detach', {})
        return await self._do_status({})

    async def _do_pause(self, _args):
        await self._attached()
        await self._call('debug_pause', {})
        return await self._do_status({})

    async def _do_continue(self, _args):
        await self._call('debug_continue', {})
        return await self._do_status({})

    async def _do_step(self, _args):
        await self._call('debug_step', {})
        return await self._do_status({})

    async def _do_registers(self, _args):
        was_attached = bool((await self._state()).get('pid'))
        state = await self._attached()
        paused = bool(state.get('threads')) and all((state.get('threads') or {}).values())
        if not paused:
            await self._call('debug_pause', {})
        try:
            regs = await self._call('debug_regs', {})
        finally:
            if not paused:
                await self._call('debug_continue', {})
            if not was_attached:
                await self._detach_if_idle()        # attached only to read: never leave the game slowed
        return {'registers': _registers(regs),
                'note': ('A random moment of the game\'s main thread (brief pause). For registers that matter, use the '
                         'ones captured at a watch hit.') if not paused else 'Registers of the paused game.'}

    # ------------------------------------------------------------------ watch
    async def _do_watch_start(self, args):
        address = _int(args.get('address'))
        length = int(args.get('length') or 4)
        if length not in (1, 2, 4, 8):
            raise PcDebugError('Watch size is 1, 2, 4 or 8 bytes')
        mode = 'write' if args.get('mode', 'write') == 'write' else 'access'
        if self.watch and self.watch.get('running'):
            await self._do_watch_stop({})
        self.perf_note = ''
        perf = None if args.get('engine') == 'debugger' else await self._perf_watch_start(address, length, mode)
        if perf:
            return perf
        was_attached = bool((await self._state()).get('pid'))
        if not was_attached:
            await self._attached()
        before = await self._call('debug_events', {'brief': True}) or []
        since = max([0] + [int(e.get('sequence') or 0) for e in before if isinstance(e, dict)])
        reply = await self.main._host_watch_request('watch_set', {
            'slot': 0, 'address': hex_address(address), 'length': length, 'mode': mode,
            'max_hits': WATCH_MAX_HITS, 'seconds': WATCH_SECONDS})
        if not reply.get('ok'):
            if not was_attached:
                await self._detach_if_idle()
            raise PcDebugError(str(reply.get('error') or 'The watch could not be armed'))
        self.watch = {'address': hex_address(address), 'length': length, 'mode': mode, 'since': since,
                      'started': time.monotonic(), 'running': True, 'hits': 0, 'ended': '',
                      'note': ' '.join(filter(None, [getattr(self, 'perf_note', ''), reply.get('note'), 'When the watch ends the debugger detaches, which '
                                                     'restores live edits (saved patches can be switched on again).'
                                                     if self.live else ''])), 'lo': address, 'hi': address + length}
        self.watch.update(engine='debugger', slots=reply.get('slots') or [0],
                          windows=[start for start, size in aligned_windows(address, length)])
        self.sites, self.seen = {}, since
        return {'watch': self._watch_view()}

    async def _perf_watch_start(self, address, length, mode):
        """Kernel (perf) hardware watch: the game never stops. None when unavailable (then the RegLatch watch)."""
        from malory_perf_watch import PerfWatch, aligned_window
        try:
            aligned_window(address, length)
        except ValueError:
            self.perf_note = 'Crosses an aligned window. Using Debugger with two slots.'
            return None
        pid = self._identity()['pid']
        try:
            perf = await asyncio.to_thread(PerfWatch, pid, address, length, mode, WATCH_MAX_HITS)
        except OSError as exc:
            self.perf_note = f'Kernel watch unavailable ({exc}); using the debugger watch, which pauses the game ' \
                             'on every hit and can make it lag.'
            return None
        try:
            await self.main._native_target.bridge_bound()
        except BaseException:
            perf.close()
            raise
        self._perf_pending = []
        self.perf = perf
        loop = asyncio.get_running_loop()
        self.perf_timer = loop.call_later(WATCH_SECONDS, lambda: asyncio.ensure_future(self._perf_timeout(perf)))
        self.watch = {'pid': pid, 'address': hex_address(address), 'length': length, 'mode': mode, 'since': 0,
                      'started': time.monotonic(), 'running': True, 'hits': 0, 'ended': '', 'engine': 'kernel',
                      'note': 'Kernel sampling active.', 'lo': address,
                      'hi': address + length}
        self.sites = {}
        self.perf_stats = {}
        return {'watch': self._watch_view()}

    async def _perf_timeout(self, perf):
        # Under the same lock as every request, so it never closes the ring while a request is reading it.
        lock = getattr(self.main, '_pc_debug_lock', None) or asyncio.Lock()
        async with lock:
            if getattr(self, 'perf', None) is perf:
                self.perf_timer = None
                self._perf_close(f'The watch ended after {WATCH_SECONDS} s.')

    def _perf_close(self, why=''):
        perf, self.perf = getattr(self, 'perf', None), None
        timer, self.perf_timer = getattr(self, 'perf_timer', None), None
        if timer:
            timer.cancel()
        if perf:
            self._perf_pending = getattr(self, '_perf_pending', []) + perf.hits()
            self.perf_stats = {'traps': perf.traps(), 'samples': perf.samples_all, 'game': perf.samples_game,
                               'lost': perf.lost, 'throttled': getattr(perf, 'throttled', 0), 'mode': perf.how, 'events': len(perf.rings),
                               'others': sorted(getattr(perf, 'other_pids', set()))[:4]}
            try:
                import malory_scan_trace
                malory_scan_trace.trace('kernel-watch', address=self.watch.get('address') if self.watch else '',
                                        hits=self.watch.get('hits') if self.watch else 0,
                                        skipped=self.watch.get('skipped', 0) if self.watch else 0, **{
                                            k: v for k, v in self.perf_stats.items() if k != 'others'})
            except Exception:
                pass
            perf.close()
        if self.watch and self.watch.get('running') and self.watch.get('engine') == 'kernel':
            self.watch['running'] = False
            self.watch['ended'] = why or 'Stopped.'

    async def _perf_watch_hits(self):
        perf = getattr(self, 'perf', None)
        hits, self._perf_pending = getattr(self, '_perf_pending', []), []
        if perf:
            hits += await asyncio.to_thread(perf.hits)
        self.decodes.clear()
        for hit in hits:
            if self.watch['hits'] >= WATCH_MAX_HITS:
                break
            await self._add_hit(hit)
        if perf and self.watch['hits'] >= WATCH_MAX_HITS:
            self._perf_close(f'The watch ended after {WATCH_MAX_HITS} hits.')
            perf = None
        if perf:
            traps = await asyncio.to_thread(perf.traps)
            self.perf_stats = {'traps': traps, 'samples': perf.samples_all, 'game': perf.samples_game,
                               'lost': perf.lost, 'throttled': getattr(perf, 'throttled', 0), 'mode': perf.how, 'events': len(perf.rings),
                               'others': sorted(getattr(perf, 'other_pids', set()))[:4]}
        st = getattr(self, 'perf_stats', None) or {}
        lost = st.get('lost', 0)
        self.watch['stats'] = st
        self.watch['note'] = (f"{lost} samples lost. " if lost else '') + (
            f"Sampling throttled {st['throttled']} times." if st.get('throttled') else '')
        return {'watch': self._watch_view()}

    async def _do_watch_stop(self, _args):
        if self.watch and self.watch.get('engine') == 'kernel':
            self._perf_close('Stopped.')
            return await self._perf_watch_hits()
        if self.watch and self.watch.get('running'):
            try:
                await self.main._host_watch_request('watch_remove', {'slot': 0})
                # The UI stops polling immediately on Stop. Drain already queued hits.
                await self._do_watch_hits({})
            finally:
                self.watch['running'] = False
                self.watch['ended'] = 'Stopped.'
                await self._detach_if_idle()
        return {'watch': self._watch_view()}

    async def _do_watch_hits(self, _args):
        if not self.watch:
            return {'watch': None}
        if self.watch.get('engine') == 'kernel':
            return await self._perf_watch_hits()
        if self.watch['running']:
            await self.main._native_target.bridge_bound()
            # Straight from RegLatch: the keeper's per-hit writer annotation would disassemble ~16 times for every
            # one of up to 500 hits; here instruction decoding is shared per distinct RIP.
            reply = await self.main._host_debug.request('debug_events', {'since': self.seen})
            if not reply.get('ok'):
                raise PcDebugError(str(reply.get('error') or 'Cannot read watch hits'))
            events = reply.get('result') or []
            self.decodes.clear()
            for event in events:
                if not isinstance(event, dict):
                    continue
                seq = int(event.get('sequence') or 0)
                if seq and seq <= self.seen:
                    continue
                self.seen = max(self.seen, seq)
                kind = event.get('kind')
                if kind == 'watchpoint':
                    slot = int(event.get('watch_slot') or 0)
                    at = event.get('address')
                    if slot not in self.watch.get('slots', [0]):
                        continue
                    if at and 'windows' in self.watch and _int(at) not in self.watch['windows']:
                        continue
                    await self._add_hit(event)
                elif kind in ('trace_auto_stop', 'detached', 'exited'):
                    self.watch['running'] = False
                    self.watch['ended'] = {'trace_auto_stop': 'The watch ended (time or hit limit).',
                                           'detached': 'The debugger was detached.',
                                           'exited': 'The game exited.'}[kind]
            async with self.main._host_watch.lock:
                await self.main._host_watch.check(events)
            if time.monotonic() - self.watch['started'] > WATCH_SECONDS + 5 and self.watch['running']:
                await self.main._host_watch_request('watch_remove', {'slot': 0})
                self.watch['running'] = False
                await self._detach_if_idle()
                self.watch['ended'] = f'The watch ended after {WATCH_SECONDS} s.'
        return {'watch': self._watch_view()}

    async def _add_hit(self, event):
        rip = int(str(event.get('rip')), 16) if event.get('rip') else 0
        regs = {str(k).lower(): v for k, v in (event.get('registers') or {}).items()}
        if rip and regs:
            fetch = self.main._host_debug.request
            if rip not in self.decodes:
                self.decodes[rip] = await read_stop(fetch, rip, _capstone)
            writer = await classify(fetch, self.decodes[rip], rip, regs, self.watch['lo'], self.watch['hi'],
                                    self.watch.get('mode', 'write'), self.watch.get('pid'))
        else:
            writer = {'verified': False, 'note': 'No register snapshot for this hit.'}
        if writer.get('neighbour'):
            self.watch['skipped'] = self.watch.get('skipped', 0) + 1
            return
        at = writer.get('address') or hex_address(rip)
        # A fallback stop can have the same address as a different, confirmed writer.
        site_id = at if writer.get('verified') else 'stop-' + hex_address(rip) + '-' + at
        site = self.sites.get(site_id)
        if site is None:
            site = self.sites[site_id] = {'id': site_id, 'pc': at, 'count': 0,
                                     'stop_rip': hex_address(rip) if rip else '', 'module': event.get('module') or '',
                                     'module_offset': event.get('module_offset') or ''}
        site['count'] += 1
        site.update(access=writer.get('access'), effective=writer.get('effective') or writer.get('written'),
                    width=writer.get('width') or writer.get('written_size'), proof=writer.get('proof'),
                    candidates=writer.get('candidates') or [], thread=str(event.get('tid') or regs.get('tid') or ''),
                    verified=bool(writer.get('verified')), note=writer.get('note') or '',
                    instruction=(f"{len(writer['candidates'])} candidate(s)" if writer.get('ambiguous')
                                 else writer.get('mnemonic') or 'Stop PC'))
        site['registers'] = _registers(regs)
        site['last'] = event.get('timestamp_ms')
        site['sample_ns'] = event.get('time')
        self.watch['hits'] += 1

    def _watch_view(self):
        if not self.watch:
            return None
        w = self.watch
        sites = sorted(self.sites.values(), key=lambda s: -s['count'])
        elapsed = int(time.monotonic() - w['started'])
        return {'engine': w.get('engine','debugger'), 'stats': w.get('stats') or {},
                'address': w['address'], 'length': w['length'], 'mode': w['mode'], 'running': w['running'],
                'hits': w['hits'], 'elapsed': elapsed, 'seconds': WATCH_SECONDS, 'ended': w['ended'],
                'note': w.get('note', ''), 'skipped': w.get('skipped', 0),
                'sites': sites[:SITES_SHOWN], 'dropped': sum(s['count'] for s in sites[SITES_SHOWN:])}

    # ------------------------------------------------------------------ code
    async def _do_disassemble(self, args):
        address = _int(args.get('address'))
        bits = args.get('bits', 64)
        if bits not in (32, 64) or (bits == 32 and address >= 1 << 32):
            raise PcDebugError('Check the x86 mode for this address.')
        count = max(1, min(40, int(args.get('count') or 10)))
        await self._state()
        if args.get('before'):
            reply = await self.main.malory_request('disasm_before', {'address': hex_address(address),
                                                                         'limit': min(count,10), 'mode': bits})
            if reply.get('ok') and isinstance(reply.get('result'), list) and reply['result']:
                address = int(str(reply['result'][0].get('address')), 16)
        rows = await self._call('disasm', {'address': hex_address(address), 'length': min(4096, count * 15 + 15),
                                           'limit': count, 'mode': bits}) or []
        out = []
        for r in rows:
            row = {'address': r.get('address'), 'bytes': str(r.get('bytes') or '').upper(), 'size': r.get('size'),
                   'text': r.get('mnemonic') or '', 'target': r.get('target') or ''}
            live = self.live.get(int(str(row['address']), 16))
            if live:
                row['live'] = live['kind']
            out.append(row)
        return {'address': hex_address(address), 'rows': out, 'bits': bits, 'decoder': f'x86-{bits} (RegLatch)'}

    def _target_stamp(self):
        identity = self._identity()
        return identity['pid'], identity['starttime']

    async def _span(self, address, bits, minimum, count=0, cave=False):
        """Collect a bounded set of consecutive, complete rows agreed by both decoders."""
        if bits not in (32, 64) or (bits == 32 and address >= 1 << 32):
            raise PcDebugError('Check the selected x86 mode and address.')
        if not 1 <= minimum <= 32 or type(count) is not int or not 0 <= count <= 8:
            raise PcDebugError('Select up to 8 instructions and 32 bytes.')
        stamp = self._target_stamp()
        source = await self._call('disasm', {'address': hex_address(address), 'length': 46,
                                            'limit': 8, 'mode': bits}) or []
        if stamp != self._target_stamp():
            raise PcDebugError('Game changed. Disassemble again.')
        rows, original = [], b''
        for source_row in source:
            at = address + len(original)
            raw = bytes.fromhex(source_row.get('bytes') or '')
            decoded = decode_x86(raw, at, 1, bits)
            if (not decoded or decoded[0]['size'] != len(raw) or _int(source_row.get('address')) != at
                    or str(source_row.get('mnemonic')).lower().startswith('db ')):
                raise PcDebugError(f'Uncertain instruction boundary at {hex_address(at)}. Choose a different range.')
            row = decoded[0]
            text = row['text'].lower()
            control = re.search(r'^(?:(?:rep\w*|bnd|notrack) )?(?:j\w*|loop\w*|call\w*|ret\w*|int\w*|sys\w*|ud2|hlt)\b', text)
            if cave and (control or re.search(r'\b(?:rip|eip)\b', text)):
                raise PcDebugError(f'Code Cave cannot move {row["text"]}. Pick a different instruction.')
            if control and (rows or minimum > len(raw) or count > 1):
                raise PcDebugError(f'Range reaches {row["text"]}. Choose a shorter replacement or another site.')
            rows.append(row)
            original += raw
            if (len(rows) == count if count else len(original) >= minimum):
                break
        if len(original) < minimum or len(original) > 32 or (count and len(rows) != count):
            raise PcDebugError(f'Need {minimum} bytes. Selected {len(original)} bytes. Use Auto fit or adjust the range (8 instructions / 32 bytes max).')
        if address + len(original) > 1 << bits:
            raise PcDebugError('Range exceeds the selected address space.')
        # A direct branch just beyond the replacement can land inside it.
        # This is only a local check, not a whole-program control-flow proof.
        for other in source[len(rows):]:
            if other.get('target') and address < _int(other['target']) < address+len(original):
                raise PcDebugError(f"A branch at {other['address']} enters this range. Choose a different site.")
        store, pid, start = self._store()
        occupied = {a:len(d) for a,d in store.edits(pid,start).items()}
        for a, entry in self.live.items():
            occupied[a] = max(occupied.get(a,0), len(entry['before'])//2)
        for a, size in occupied.items():
            if a < address + len(original) and address < a + size:
                raise PcDebugError(f'Overlaps a live edit at {hex_address(a)}. Undo it first.')
        return original, rows

    async def _do_plan(self, args):
        """Preview only. The UI references this snapshot, never resubmits a padded draft."""
        import secrets
        self.plan = None
        address = _int(args.get('address'))
        bits = args.get('bits', 64)
        if bits not in (32, 64) or address >= 1 << bits:
            raise PcDebugError('Check the selected x86 mode and address.')
        kind = args.get('kind')
        if kind == 'assembly':
            data = assemble_x86(args.get('text',''), address, bits)
        elif kind == 'hex':
            data = bytes.fromhex(str(args.get('hex','')))
        elif kind in ('nop', 'cave'):
            data = b''
        else:
            raise PcDebugError('Choose Assembly, Opcode hex, NOP or Code Cave.')
        if kind == 'cave' and bits != 64:
            raise PcDebugError('Object filters require x86-64.')
        if kind in ('assembly','hex') and not data:
            raise PcDebugError('Enter a replacement first.')
        count = args.get('count', 0)
        before, removed = await self._span(address, bits, 5 if kind == 'cave' else len(data) or 1,
                                           0 if kind == 'cave' else count, kind == 'cave')
        if removed[0]['bytes'] != str(args.get('expected','')).replace(' ','').upper():
            raise PcDebugError('Selected instruction changed. Disassemble again.')
        replacement = decode_x86(data, address, 32, bits) if data else []
        if sum(r['size'] for r in replacement) != len(data):
            raise PcDebugError('Replacement ends with incomplete or invalid x86 bytes.')
        new = fit_patch(data, len(before)) if kind != 'cave' else b''
        token = secrets.token_hex(16)
        self.plan = (token, self._target_stamp(), address, bits, before, new, len(removed), kind)
        return dict(planId=token, address=hex_address(address), before=before.hex().upper(),
                    removed=removed, size=len(before), used=len(data), padding=len(new)-len(data),
                    resume=hex_address(address+len(before)), hex=new.hex().upper(), rows=replacement)

    async def _checked_plan(self, args, cave=False):
        plan = self.plan
        if (not plan or plan[0] != args.get('planId') or plan[1] != self._target_stamp()
                or plan[2] != _int(args.get('address')) or (plan[7] == 'cave') != cave):
            raise PcDebugError('Preview expired. Preview this change again.')
        _, _, at, bits, original, new, count, _ = plan
        current, _ = await self._span(at, bits, len(original), count, cave)
        if current != original:
            self.plan = None
            raise PcDebugError('Code changed inside the range. Disassemble and preview again.')
        return original, new, bits

    async def _write_span(self, address, original, new, bits):
        store, pid, start = self._store()
        await asyncio.to_thread(store.apply, pid, start, address, new, expected=original)
        self.plan = None
        self.live[address] = dict(before=original.hex().upper(), after=new.hex().upper(),
                                  kind='edit', via='mem', bits=bits, target=(pid,start))
        return dict(note=f'{len(new)} bytes verified at {hex_address(address)}. Undo restores the full range.',
                    live=self._live_view())

    def _store(self):
        if getattr(self.main, '_code_store', None) is None:
            from malory_code_store import CodeStore
            self.main._code_store = CodeStore()
        identity = self._identity()
        return self.main._code_store, identity['pid'], identity['starttime']

    async def _original(self, address, expected=None):
        """The instruction at `address` as the game had it before ANY Malory edit (0.9.5-alpha.27: never the bytes
        of an earlier edit that overlaps it)."""
        live = self.live.get(address)
        if live and live['kind'] == 'edit':
            return bytes.fromhex(live['before'])
        if live and live['kind'] == 'cave':
            raise PcDebugError('A code cave is live here: Undo live edit first')
        store, pid, start = self._store()
        if store.edits(pid, start):
            pristine = await asyncio.to_thread(store.pristine, pid, start, address, 15)
            rows = decode_x86(pristine, address, 1)
            if not rows:
                raise PcDebugError('No decodable instruction at this address')
            if any(address < a < address + rows[0]['size'] or a <= address < a + len(d)
                   for a, d in store.edits(pid, start).items() if a != address):
                raise PcDebugError('An earlier live edit overlaps this instruction: Undo it first (or Undo all), '
                                   'then edit here')
            return bytes.fromhex(rows[0]['bytes'])
        rows = await self._call('disasm', {'address': hex_address(address), 'length': 15, 'limit': 1, 'mode': 64}) or []
        if not rows or str(rows[0].get('mnemonic', '')).startswith('db '):
            raise PcDebugError('No decodable instruction at this address')
        current = bytes.fromhex(str(rows[0].get('bytes')))
        if expected and current.hex().upper() != str(expected).replace(' ', '').upper():
            raise PcDebugError('The instruction changed since it was shown; disassemble again')
        return current

    async def _do_assemble(self, args):
        address = _int(args.get('address'))
        original = await self._original(address)
        new = fit_patch(assemble_x86(args.get('text', ''), address), len(original))
        return {'address': hex_address(address), 'hex': new.hex().upper(), 'size': len(original),
                'rows': decode_x86(new, address)}

    async def _do_decode(self, args):
        address = _int(args.get('address'))
        data = bytes.fromhex(str(args.get('hex') or '').replace(' ', ''))
        original = await self._original(address)
        new = fit_patch(data, len(original))
        return {'address': hex_address(address), 'hex': new.hex().upper(), 'size': len(original),
                'rows': decode_x86(new, address)}

    async def _do_live_apply(self, args):
        address = _int(args.get('address'))
        if 'planId' in args:
            return await self._write_span(address, *(await self._checked_plan(args)))
        original = await self._original(address, None if address in self.live else args.get('expected'))
        if args.get('nop'):
            new = b'\x90' * len(original)
        elif args.get('hex'):
            new = fit_patch(bytes.fromhex(str(args['hex']).replace(' ', '')), len(original))
        else:
            new = fit_patch(assemble_x86(args.get('text', ''), address), len(original))
        prior = self.live.get(address)
        if prior and prior.get('via') != 'mem':          # an edit RegLatch holds (older build): undo it there first
            await self._call('code_patch_restore', {'id': self._key(address)})
        # No debugger: the game keeps running at full speed (0.9.5-alpha.22).
        store, pid, start = self._store()
        via = await asyncio.to_thread(store.apply, pid, start, address, new)
        self.live[address] = {'before': original.hex().upper(), 'after': new.hex().upper(), 'kind': 'edit',
                              'via': 'mem'}
        return {'note': f'{hex_address(address)}: {original.hex().upper()} → {new.hex().upper()} written and '
                        f'read back in PID {self._identity()["pid"]} ({"brief one-thread ptrace write" if via == "ptrace" else "/proc/PID/mem"}). '
                        'Undo live edit restores it.', 'live': self._live_view()}

    async def _do_cave_apply(self, args):
        address = _int(args.get('address'))
        if 'planId' in args:
            await self._checked_plan(args, cave=True)
            self.plan = None
        if self.watch and self.watch.get('running'):
            await self._do_watch_stop({})
        await self._attached()
        result = await self._call('code_cave_apply', {
            'id': self._key(address), 'address': hex_address(address), 'register': args.get('register'),
            'match': args.get('match', 'address'), 'value': args.get('value'), 'when': args.get('when', 'match')})
        self.live[address] = {'before': str(result.get('before', '')).upper(), 'after': str(result.get('after', '')).upper(),
                              'kind': 'cave', 'cave': result.get('cave'), 'moved': result.get('moved') or [],
                              'value': result.get('value'), 'match': args.get('match'), 'when': args.get('when')}
        return {**result, 'live': self._live_view(),
                'note': f"Code cave at {result.get('cave')}: moved {'; '.join(result.get('moved') or [])}. "
                        'Undo live edit removes it.'}

    async def _do_live_undo(self, args):
        address = _int(args.get('address'))
        if address not in self.live:
            raise PcDebugError('No live edit at this address')
        await self._restore(address)
        self.live.pop(address, None)
        await self._detach_if_idle()
        return {'note': f'{hex_address(address)} restored and read back.', 'live': self._live_view()}

    async def _do_live_undo_all(self, _args):
        failed = []
        for address in list(self.live):
            try:
                await self._restore(address)
                self.live.pop(address, None)
            except (ValueError, OSError) as exc:
                failed.append(f'{hex_address(address)}: {exc}')
        await self._detach_if_idle()
        return {'note': 'All live edits undone.' if not failed else 'Some edits stayed: ' + '; '.join(failed),
                'live': self._live_view()}

    async def _restore(self, address):
        entry = self.live[address]
        if entry.get('via') == 'mem':
            store, pid, start = self._store()
            if entry.get('target') and (entry['target'] != (pid,start) or address not in store.edits(pid,start)):
                raise PcDebugError('This edit belongs to another game session. Rebind the original game.')
            if address in store.edits(pid, start):
                await asyncio.to_thread(store.restore, pid, start, address,
                                        expected=bytes.fromhex(entry['after']) if entry.get('target') else None)
            else:
                await asyncio.to_thread(self._mem_write, address, bytes.fromhex(entry['before']))
        else:
            await self._call('code_patch_restore', {'id': self._key(address)})

    async def _do_live_list(self, _args):
        await self._state()
        return {'live': self._live_view()}

    def _live_view(self):
        return {'edits': [{'address': hex_address(a), **e} for a, e in sorted(self.live.items())]}

    @staticmethod
    def _key(address):
        return 'asm_0x' + f'{address:X}'       # the same id engine.js used, so either screen can undo it

    async def _do_layout(self, _args):
        """How the bound game's memory is laid out (for emulators that run native code, like shadPS4): copyable text."""
        pid = self._identity()['pid']
        try:
            exe = os.readlink(f'/proc/{pid}/exe')
            lines = open(f'/proc/{pid}/maps').read().splitlines()
        except OSError as exc:
            raise PcDebugError(f'Cannot read the game\'s memory map: {exc}') from exc
        rows, by_path, total = [], {}, {'rw': 0, 'rx': 0}
        for line in lines:
            parts = line.split(None, 5)
            lo, hi = (int(x, 16) for x in parts[0].split('-'))
            path = parts[5] if len(parts) > 5 else ''
            size = hi - lo
            if parts[1].startswith('rw'):
                total['rw'] += size
            if 'x' in parts[1]:
                total['rx'] += size
            by_path[path or '[anon]'] = by_path.get(path or '[anon]', 0) + size
            rows.append((size, lo, hi, parts[1], parts[2], path))
        out = [f'exe {exe}', f'{len(rows)} mappings; rw {total["rw"] >> 20} MiB; executable {total["rx"] >> 20} MiB']
        out.append('largest:')
        for size, lo, hi, perm, off, path in sorted(rows, reverse=True)[:14]:
            out.append(f'  {lo:#x}-{hi:#x} {perm} {size >> 20} MiB off {off} {path}')
        out.append('executable, outside named libraries:')
        for size, lo, hi, perm, off, path in sorted(rows, key=lambda r: r[1]):
            if 'x' in perm and not path.startswith(('/usr', '/lib', '[v')) and len(out) < 60:
                out.append(f'  {lo:#x}-{hi:#x} {perm} {size >> 10} KiB off {off} {path}')
        out.append('by name:')
        for path, size in sorted(by_path.items(), key=lambda kv: -kv[1])[:10]:
            out.append(f'  {size >> 20} MiB {path}')
        for probe in (0x400000, 0x800000000):
            try:
                with open(f'/proc/{pid}/mem', 'rb') as mem:
                    mem.seek(probe)
                    out.append(f'{probe:#x}: {mem.read(16).hex(" ")}')
            except OSError:
                out.append(f'{probe:#x}: not readable')
        return {'text': '\n'.join(out)}

    async def _do_break_set(self, args):
        await self._attached()
        await self._call('break_set', {'address': hex_address(_int(args.get('address')))})
        return await self._do_status({})

    async def _do_break_clear(self, args):
        await self._call('break_remove', {'address': hex_address(_int(args.get('address')))})
        await self._detach_if_idle()                    # last breakpoint gone: stop slowing the game
        return await self._do_status({})

    # ------------------------------------------------------------------ saved patches (module-relative)
    async def _library(self, action, args):
        identity = self._identity()
        reply = await self.main.malory_request('pc_patch_' + action, {**args, 'appid': identity['appid'],
                                                                          'pid': identity['pid']})
        if not reply.get('ok'):
            raise PcDebugError(str(reply.get('error') or 'Patch library request failed'))
        return reply.get('result') or {}

    async def _do_patch_list(self, _args):
        data = await self._library('list', {})
        return self._patch_view(data.get('patches') or [])

    def _patch_view(self, entries):
        identity = self._identity()
        out = []
        for p in entries:
            at = self.applied.get(p.get('id'))
            live = self.live.get(at) if at is not None else None
            on = bool(live and live['kind'] == 'edit' and live['after'] == str(p.get('after', '')).upper())
            if not on:
                self.applied.pop(p.get('id'), None)
            out.append({**p, 'enabled': on, 'live_address': hex_address(at) if on else '', 'appid': identity['appid']})
        return {'patches': out}

    async def _do_patch_save(self, args):
        address = _int(args.get('address'))
        live = self.live.get(address)
        bits = 64
        if 'planId' in args:
            original, new, bits = await self._checked_plan(args)
            before, after = original.hex().upper(), new.hex().upper()
        elif args.get('live') or (live and not args.get('hex') and not args.get('text')):
            if not live or live['kind'] != 'edit':
                raise PcDebugError('Apply the edit live first, or type it to save it')
            if live.get('target') and live['target'] != self._target_stamp():
                raise PcDebugError('Cannot save a patch from a different game session.')
            before, after = live['before'], live['after']
            bits = live.get('bits',64)
        else:
            original = await self._original(address)
            new = (fit_patch(bytes.fromhex(str(args['hex']).replace(' ', '')), len(original)) if args.get('hex')
                   else fit_patch(assemble_x86(args.get('text', ''), address), len(original)))
            before, after = original.hex().upper(), new.hex().upper()
        await self._library('save', {'address': hex_address(address), 'before': before, 'after': after, 'bits': bits,
                                     'name': args.get('name') or ''})
        data = await self._library('list', {})
        return {**self._patch_view(data.get('patches') or []), 'note': 'Saved to this game\'s PC patches.'}

    async def _do_patch_toggle(self, args):
        """ON: resolve the saved patch for this run (module + offset) and apply it; OFF: undo it."""
        resolved = await self._library('resolve', {'id': args.get('id')})
        saved = resolved.get('patch') or {}
        address = _int(resolved.get('address'))
        await self._state()
        if self.applied.get(saved.get('id')) == address and address in self.live:
            await self._do_live_undo({'address': hex_address(address)})
            self.applied.pop(saved.get('id'), None)
            note = 'Patch off: original restored.'
        else:
            if address in self.live:
                raise PcDebugError('Another live edit is on this instruction: Undo live edit first')
            bits = saved.get('bits',64)
            expected = bytes.fromhex(saved['before'])
            new = bytes.fromhex(saved['after'])
            original, _ = await self._span(address, bits, len(expected))
            if original != expected or len(new) != len(expected):
                raise PcDebugError(f'The game has different code at {hex_address(address)}. Check the build and range.')
            await self._write_span(address, original, new, bits)
            self.applied[saved.get('id')] = address
            note = 'Patch on: written and read back.'
        data = await self._library('list', {})
        return {**self._patch_view(data.get('patches') or []), 'note': note}

    async def _do_patch_rename(self, args):
        await self._library('rename', {'id': args.get('id'), 'name': args.get('name')})
        return await self._do_patch_list({})

    async def _do_patch_delete(self, args):
        await self._library('delete', {'id': args.get('id')})
        return await self._do_patch_list({})
