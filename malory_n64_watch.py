"""N64 RAM watchpoints in RMG, using RegLatch's x86 hardware watchpoints.

An interpreter hit can expose its guest PC and registers. A Dynamic Recompiler trap exposes
a host PC. Stock code-cache records can establish the exact guest store for simple blocks.
"""
from __future__ import annotations

import asyncio
import struct
import time

import malory_n64_cpu as cpu
import malory_n64_jit as jit
import malory_rmg as rmg
from malory_mips import decode_mips, effective_address, mem_access

MAX_HITS = 200
SECONDS = 30
SITES_SHOWN = 32
REGS_BYTES = 34 * 8


def host_window(offset, width, order):
    """(host offset, host length) covering an N64 value of 1/2/4/8 bytes at an aligned N64 offset."""
    if width not in (1, 2, 4, 8) or offset % width:
        raise ValueError('Watch 1, 2, 4 or 8 bytes at an address aligned to the size')
    if width == 8:
        return offset, 8                     # two words, in place in either order
    return rmg.host_offset(offset, width, order), width


def windows(offset, width, order):
    """Cover exactly the watched bytes with aligned x86 hardware slots."""
    if width not in (1, 2, 4, 8):
        raise ValueError('Watch 1, 2, 4 or 8 bytes')
    if offset % width == 0:
        start, length = host_window(offset, width, order)
        return [(start, length)], (start, start + length), False
    offsets = sorted(i ^ 3 if order == 'words' else i for i in range(offset, offset + width))
    remaining = set(offsets)
    found = []
    for start in offsets:
        if start not in remaining:
            continue
        for length in (8, 4, 2, 1):
            covered = set(range(start, start + length))
            if start % length == 0 and covered <= remaining:
                found.append((start, length))
                remaining -= covered
                break
    return found, (offsets[0], offsets[-1] + 1), len(found) > 1


def extract(span, span_lo, offset, width, order):
    """The N64 value (big-endian, unsigned) from captured host bytes of the whole span, or None."""
    out = 0
    for i in range(width):
        at = ((offset + i) ^ 3 if order == 'words' else offset + i) - span_lo
        if not 0 <= at < len(span):
            return None
        out = (out << 8) | span[at]
    return out


def value_of(raw, width, order):
    """Captured host bytes of the watched value -> the N64 value (unsigned)."""
    if len(raw) != width:
        return None
    if order == 'big':
        return int.from_bytes(raw, 'big')
    if width == 8:                           # host-native words: high word first in N64 order
        hi, lo = struct.unpack('<II', raw)
        return (hi << 32) | lo
    return int.from_bytes(raw, 'little')


def _hex(value, width):
    return f'0x{value:0{width * 2}X}' if value is not None else '?'


def check_access(word, regs, lo, hi, mode):
    """'verified' when this instruction loads/stores bytes in [lo, hi) with these registers ({'r0'..'r31'}: N64
    32-bit values), 'kind' when it touches them but is a load in a writes-only watch, else ''."""
    info = mem_access(word)
    ea = effective_address(word, regs)
    if info is None or ea is None:
        return ''
    ea &= 0x1FFFFFFF
    if not (ea < hi and lo < ea + info['width']):
        return ''
    return 'verified' if mode == 'access' or info['kind'] == 'store' else 'kind'


class N64Watch:
    """Async: start / hits / stop. The RMG service runs in a thread (offload); RegLatch is shared through ``lock``."""

    def __init__(self, service, bridge, lock=None, offload=None):
        self.service, self.bridge = service, bridge
        self.lock = lock or asyncio.Lock()
        self.offload = offload or asyncio.to_thread
        self.state = None
        self._watch_lock = asyncio.Lock()

    async def _checked(self, action, args=None):
        reply = await self.bridge.request(action, args or {})
        if not reply.get('ok'):
            raise rmg.RmgError(str(reply.get('error') or action + ' failed'))
        return reply.get('result')

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            async with self._watch_lock:
                if action == 'start':
                    return {'ok': True, 'result': await self._start(args)}
                if action == 'hits':
                    return {'ok': True, 'result': await self._hits()}
                if action == 'stop':
                    return {'ok': True, 'result': await self._stop()}
        except (rmg.RmgError, rmg.DirectUnavailable, ValueError, OSError, RuntimeError) as exc:
            return {'ok': False, 'error': str(exc)}
        return {'ok': False, 'error': 'Unsupported N64 watch request'}

    # ------------------------------------------------------------------ start
    def _prepare(self, address, width, mode):
        inst = self.service.instance()
        if width not in (1, 2, 4, 8):
            raise ValueError('Watch 1, 2, 4 or 8 bytes')
        offset = rmg.n64_offset(address, inst.size, 1)
        if offset + width > inst.size:
            raise ValueError('Past the end of N64 RAM')
        wins, (span_lo, span_hi), split = windows(offset, width, inst.order)
        if len(wins) > 4:
            raise ValueError('This value spans too many aligned windows to watch')
        read = self.service.read_fn
        captures = [(inst.base + span_lo, span_hi - span_lo)]
        kind, how, field = 'none', '', None
        try:
            state = cpu.locate_cpu(inst.pid, inst, read_fn=read)
            how = state.how
            if state.cp0 is not None:
                kind = 'recompiler'
            else:                                             # interpreter: the live registers + PC pointer
                found = cpu._interp_pc(inst.pid, state.regs, inst, rmg.maps(inst.pid), read, 0.05)
                moving = [x for x in found if x['changed']]
                if moving:
                    kind = 'exact'
                    pointer, field = state.regs + moving[0]['from_regs'], moving[0]['field']
                    captures += [(state.regs, REGS_BYTES), (pointer, 8)]
        except rmg.RmgError:
            pass
        before = extract(read(inst.pid, inst.base + span_lo, span_hi - span_lo), span_lo, offset, width, inst.order)
        return {'pid': inst.pid, 'started': inst.started, 'offset': offset, 'width': width, 'mode': mode,
                'order': inst.order, 'windows': [(inst.base + h, n) for h, n in wins], 'span_lo': span_lo,
                'split': split, 'kind': kind, 'cpu': how, 'session': inst.session,
                'field': field, 'captures': captures, 'before': before, 'address': rmg.n64_address(offset),
                'base': inst.base, 'size': inst.size, 'inst': inst}

    async def _start(self, args):
        width = args.get('length', 4)
        mode = 'access' if args.get('mode') == 'access' else 'write'
        if type(width) is not int:
            raise ValueError('Watch 1, 2, 4 or 8 bytes')
        target = await self.offload(self._prepare, args.get('address'), width, mode)
        block_capture = ({'n64_ram': f'0x{target["base"]:X}', 'n64_ram_size': target['size']}
                         if target['kind'] != 'exact' and target['order'] == 'words' else {})
        async with self.lock:
            current = await self._checked('debug_state')
            attached = (current or {}).get('pid') or 0
            if attached and attached != target['pid']:
                raise rmg.RmgError('RegLatch is tracing another process (a PC watch?). Stop it first.')
            if self.state and self.state.get('running'):
                await self._release(self.state)
                self.state['running'] = False
                attached = 0
            if not attached:
                await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                await self._checked('debug_attach')
            try:
                # the baseline BEFORE arming: a hit can arrive between watch_set and the next read (it counts
                # toward RegLatch's budget, so it must count here too)
                history = await self._checked('debug_events', {'brief': True}) or []
                for slot, (host, length) in enumerate(target['windows']):
                    await self._checked('watch_set', {
                        'slot': slot, 'address': f'0x{host:X}', 'length': length, 'mode': mode,
                        'max_hits': MAX_HITS, 'seconds': SECONDS, **block_capture,
                        'captures': [{'address': f'0x{a:X}', 'length': n} for a, n in target['captures']]})
            except rmg.RmgError:
                await self.bridge.request('debug_detach', {})
                raise
        baseline = max((int(e.get('sequence') or 0) for e in history), default=0)
        self.state = {**target, 'running': True, 'armed_at': time.monotonic(), 'sites': {}, 'order_seen': [],
                      'hits': 0, 'last': target['before'], 'ended': '', 'seen': baseline, 'pcs': {}}
        return self._view()

    # ------------------------------------------------------------------ hits
    async def _hits(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen'],
                                                               'brief': state['kind'] == 'exact'}) or []
                dbg = await self._checked('debug_state')
                if (dbg or {}).get('pid') != state['pid']:     # let go meanwhile: its last hits came after the read
                    since = max([state['seen']] + [int(e.get('sequence') or 0) for e in events if isinstance(e, dict)])
                    events += await self._checked('debug_events', {'since': since,
                                                                    'brief': state['kind'] == 'exact'}) or []
            await self.offload(self._take, events)
            await self._x86_narrow()
            if (dbg or {}).get('pid') != state['pid']:
                state['running'] = False
                state['ended'] = state['ended'] or 'The watch has ended.'
        return self._view()

    def _word(self, pc):
        """The N64 instruction word at a KSEG0 address (as the game has it in RAM now)."""
        state = self.state
        offset = pc & 0x1FFFFFFF
        if offset + 4 > state['size']:
            return None
        raw = self.service.read_fn(state['pid'], state['base'] + offset, 4)
        return int.from_bytes(raw, 'little' if state['order'] == 'words' else 'big')

    def _exact(self, captures):
        """(pc, word, verdict, regs) for one interpreter hit, or None."""
        state = self.state
        try:
            regs_raw = bytes.fromhex(captures[1])
            pointer = struct.unpack('<Q', bytes.fromhex(captures[2]))[0]
        except (IndexError, ValueError, struct.error):
            return None
        if len(regs_raw) != REGS_BYTES:
            return None
        if pointer not in state['pcs']:            # a compiled instruction keeps its place: read each one once
            try:
                state['pcs'][pointer] = struct.unpack('<I', self.service.read_fn(
                    state['pid'], pointer + state['field'], 4))[0]
            except (OSError, rmg.DirectUnavailable, struct.error):
                state['pcs'][pointer] = None
        pc = state['pcs'][pointer]
        if pc is None or not 0x80000000 <= pc < 0x80000000 + state['size']:
            return None
        values = struct.unpack('<34Q', regs_raw)
        regs = {f'r{i}': values[i] & 0xFFFFFFFF for i in range(32)}
        lo, hi = state['offset'], state['offset'] + state['width']
        for at in (pc, pc - 4):                    # the interpreter may already be past the store
            try:
                word = self._word(at)
            except (OSError, rmg.DirectUnavailable):
                word = None
            if word is not None:
                verdict = check_access(word, regs, lo, hi, state['mode'])
                if verdict == 'verified':
                    return at, word, verdict, values
        word = self._word(pc)
        return pc, word, '', values

    def _compiled_hit(self, event, host, window):
        """An anchored host instruction and its stock RMG source snapshot."""
        from malory_host_watch import written_range

        block = event.get('n64_block')
        if not block or not event.get('registers'):
            return None
        writer = block['writer']
        regs = {str(k).lower(): v for k, v in event['registers'].items()}
        try:
            rip = int(event['rip'], 16)
            if int(writer['address'], 16) + writer['size'] != rip:
                return None
            span = written_range(writer, regs, rip)
            if not isinstance(span, tuple):
                return None
            at, width = span
            if at >= host + window or at + width <= host:
                return None
            store = jit.n64_store(at, width, self.state['inst'])
            if not store:
                return None
            source = bytes.fromhex(block['words'])
            start = block['start']
            if len(source) % 4 or not source:
                return None
            site_store = {'address': rmg.n64_address(store[0]), 'width': width, 'x86': writer['mnemonic']}
            pc = block.get('guest_pc', 0)
            if start <= pc < start + len(source) and not pc & 3:
                word = int.from_bytes(source[pc - start:pc - start + 4], 'little')
                if word >> 26 in (0x28, 0x29, 0x2b) and mem_access(word)['width'] == width:
                    return site_store, (pc, word, 'verified', None), [], start
            words = [(start + i, word) for i, (word,) in
                     zip(range(0, len(source), 4), struct.iter_unpack('<I', source))]
            candidates = jit.candidates(words, start, store[0], store[0] + width, 'write', regs, stop_at_exit=False)
            sized = [c for c in candidates if mem_access(c['word'])['width'] == width]
            # Constant-folded or transformed addresses need not survive in a host register.
            # Keep the stores in the identified block when the register check has no match.
            matches = [c for c in sized if c['matched']]
            return site_store, None, matches or sized, start
        except (KeyError, ValueError, TypeError, struct.error):
            return None

    def _take(self, events):
        state = self.state
        hosts = {f'0x{h:X}'.lower(): (h, n) for h, n in state['windows']}
        for e in events:
            if not isinstance(e, dict):
                continue
            seq = int(e.get('sequence') or 0)
            if seq <= state['seen']:
                continue
            state['seen'] = seq
            kind = e.get('kind')
            if kind == 'trace_auto_stop':
                state['running'] = False
                details = str(e.get('details') or '')
                state['ended'] = (f'Stopped after {MAX_HITS} hits (to keep the game smooth). Start again for more.'
                                  if f'Captured {MAX_HITS}' in details else
                                  f'Stopped after {SECONDS} s.' if 'expired' in details else details)
                continue
            if kind in ('exited', 'detached'):
                state['running'] = False
                state['ended'] = state['ended'] or 'RMG exited or the debugger let go.'
                continue
            window = hosts.get(str(e.get('address') or '').lower())
            if kind != 'watchpoint' or window is None:
                continue
            captures = e.get('captures') or []
            try:
                after = (extract(bytes.fromhex(captures[0]), state['span_lo'], state['offset'], state['width'],
                                 state['order']) if captures else None)
            except ValueError:
                after = None
            exact = self._exact(captures) if state['kind'] == 'exact' else None
            compiled = self._compiled_hit(e, *window) if state['kind'] != 'exact' and e.get('n64_block') else None
            if compiled and compiled[1]:
                exact = compiled[1]
            rip = str(e.get('rip') or '?')
            # Verified hits are grouped by their N64 instruction; anything else by RMG's host code (a PC that could
            # not be checked against the access is not trusted to tell writers apart)
            if exact and exact[2] == 'verified':
                key = f'pc:{exact[0]:08X}'
            elif compiled:
                key = f'{rip}:{compiled[3]:08X}'
            else:
                key = rip
            site = state['sites'].get(key)
            if site is None:
                site = state['sites'][key] = {'id': key, 'host_rip': rip, 'count': 0, 'before': state['last'],
                                              'after': None, 'changes': 0, 'pc': None,
                                              'word': None, 'verdict': '', 'regs': None,
                                              'candidates': [], 'host_regs': None,
                                              'x86': None, 'fits': 0}
                state['order_seen'].append(key)
            site['count'] += 1
            if exact and (exact[2] or not site['verdict']):
                site['pc'], site['word'], site['regs'] = exact[0], exact[1], exact[3]
                site['verdict'] = exact[2]
            if compiled:
                site['store'], _exact, matches, site['block'] = compiled
                if matches:
                    site['fits'] = len(matches)
                    site['candidates'] = [{'pc': f'0x{c["pc"]:08X}', 'text': c['text'], 'matched': c['matched']}
                                          for c in matches[:8]]
            site['module'] = e.get('module') or ''
            # Compare adjacent observations, even when another site was interleaved.
            site['before'], site['after'] = state['last'], after
            if after is not None and state['last'] is not None and after != state['last']:
                site['changes'] += 1
            state['last'] = after
            if (not site['verdict'] and not site['candidates'] and not site['host_regs'] and
                    state['kind'] != 'exact' and state['mode'] == 'write' and e.get('registers') and
                    e.get('module') in ('', None, '[anonymous mapping]')):
                site['host_regs'], site['sample_after'] = e['registers'], after
                site['slot_address'] = int(str(e['address']), 16)
            state['hits'] += 1

    async def _x86_narrow(self):
        """For generated-code sites, narrow suggestions using the decoded host store."""
        from malory_host_watch import find_writer
        state = self.state
        if state['kind'] == 'exact' or state['mode'] != 'write':
            return
        pending = [state['sites'][key] for key in state['order_seen'][:SITES_SHOWN]
                   if state['sites'][key]['x86'] is None and state['sites'][key]['host_regs']
                   and not state['sites'][key]['candidates']]
        if not pending:
            return
        windows = dict(state['windows'])
        decoded = []
        async with self.lock:
            selected = await self._checked('session_get') or {}
            if (selected.get('pid'), selected.get('starttime')) != (state['pid'], state['started']):
                return
            for site in pending:
                lo = site['slot_address']
                regs = {str(k).lower(): v for k, v in site['host_regs'].items()}
                try:
                    writer = await find_writer(self.bridge.request, int(site['host_rip'], 16),
                                               regs, lo, lo + windows[lo])
                except (ValueError, OSError, RuntimeError):
                    continue
                site['x86'] = writer or {}
                if writer and writer.get('verified'):
                    decoded.append((site, writer))
        for site, writer in decoded:
            await self.offload(self._narrow_site, site, writer)

    def _narrow_site(self, site, writer):
        state = self.state
        try:
            inst = self.service.instance()
            if inst.session != state['session']:
                return
            store = jit.n64_store(int(writer['written'], 16), int(writer['written_size']), inst)
            if not store:
                return
            found = jit.narrow(self.service, inst, store[0], store[1], 'write', site['host_regs'],
                               site['sample_after'])
        except (ValueError, KeyError, rmg.RmgError, OSError, rmg.DirectUnavailable):
            return
        site['fits'] = len(found)
        site['candidates'] = [{'pc': f'0x{c["pc"]:08X}', 'text': c['text'], 'matched': True} for c in found[:8]]
        site['store'] = {'address': rmg.n64_address(store[0]), 'width': store[1], 'x86': writer.get('mnemonic', '')}

    def _instruction(self, site):
        if site['pc'] is None or site['word'] is None:
            return ''
        key = (site['pc'], site['word'])
        if site.get('_decoded_key') != key:
            site['_text'] = decode_mips(struct.pack('<I', site['word']), site['pc'], vr4300=True)[0]['text']
            site['_decoded_key'] = key
        return site['_text']

    def _view(self):
        state = self.state
        width = state['width']
        sites = []
        for key in state['order_seen'][:SITES_SHOWN]:
            s = state['sites'][key]
            registers = None
            if s['regs'] is not None:
                registers = [['pc', f'0x{s["pc"]:08X}']] + [[n, cpu._value(v)] for n, v in zip(cpu.GPR_NAMES, s['regs'])]
                registers += [['hi', cpu._value(s['regs'][32])], ['lo', cpu._value(s['regs'][33])]]
            info = mem_access(s['word']) if s['word'] is not None else None
            sites.append({'id': s['id'], 'host_rip': s['host_rip'], 'count': s['count'],
                          'before': _hex(s['before'], width), 'after': _hex(s['after'], width),
                          'changes': s['changes'], 'pc': f'0x{s["pc"]:08X}' if s['pc'] is not None else '',
                          'instruction': self._instruction(s), 'verified': s['verdict'] == 'verified',
                          'candidates': s.get('candidates', []), 'fits': s.get('fits', 0),
                          'store': s.get('store'), 'module': s.get('module', ''),
                          'block': f'0x{s["block"]:08X}' if s.get('block') is not None else '',
                          'access': info['kind'] if info and s['verdict'] else '',
                          'registers': registers})
        elapsed = int(time.monotonic() - state['armed_at'])
        exact = state['kind'] == 'exact'
        note = {
            'recompiler': 'Dynamic Recompiler: hardware hits show accesses to the watched RAM. '
                          'Validated compiled stores and possible N64 writers are shown when available.',
            'none': 'N64 CPU state unavailable. Hardware hits can still suggest possible guest writers.',
        }.get(state['kind'], '')
        if state['split']:
            note = ((note + ' ') if note else '') + f'Using {len(state["windows"])} hardware slots to cover these bytes.'
        return {'watch': {'address': state['address'], 'length': width, 'mode': state['mode'], 'hits': state['hits'],
                          'running': state['running'], 'elapsed': elapsed, 'ended': state['ended'], 'sites': sites,
                          'dropped': max(0, len(state['order_seen']) - SITES_SHOWN), 'value': _hex(state['last'], width),
                          'start_value': _hex(state['before'], width), 'exact': exact, 'kind': state['kind'],
                          'pc_known': exact or any(site['verified'] for site in sites), 'cpu': state['cpu'], 'note': note,
                          'max_hits': MAX_HITS, 'seconds': SECONDS}}

    # ------------------------------------------------------------------ stop
    async def _release(self, state):
        current = await self.bridge.request('debug_state', {})
        if ((current.get('result') or {}).get('pid') if current.get('ok') else None) == state['pid']:
            for slot in range(len(state.get('windows') or [1])):
                await self.bridge.request('watch_remove', {'slot': slot})
            await self.bridge.request('debug_detach', {})

    async def _stop(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen'],
                                                               'brief': state['kind'] == 'exact'}) or []
                await self.offload(self._take, events)
                await self._release(state)
            await self._x86_narrow()
        state['running'] = False
        state['ended'] = state['ended'] or 'Stopped.'
        return self._view()

    async def close(self):
        async with self._watch_lock:
            if self.state and self.state.get('running'):
                try:
                    async with self.lock:
                        await self._release(self.state)
                        self.state['running'] = False
                except (rmg.RmgError, OSError, RuntimeError):
                    pass
