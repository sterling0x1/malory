"""Opt-in, bounded GDB-free host memory trace of a selected Eden scan hit.

The observed RIP is x86-64 JIT code. Without instrumenting Dynarmic we cannot
honestly label it an ARM64 guest instruction or register state. Every acquired
ptrace session has a timeout and an unconditional detach in the monitor task.
"""
from __future__ import annotations

import asyncio
import time


class NativeHostTrace:
    def __init__(self, eden, bridge, offload=None):
        self.eden = eden
        self.bridge = bridge
        self._offload = offload or asyncio.to_thread
        self._lock = asyncio.Lock()
        self._task = None
        self._cancel = asyncio.Event()
        self._generation = 0
        self._state = {'state': 'idle', 'engine': 'Linux x86 hardware watchpoint',
                       'guest_pc_known': False, 'gdb_required': False}

    async def _checked(self, action, args=None):
        result = await self.bridge.request(action, args or {})
        if not result.get('ok'):
            raise RuntimeError(str(result.get('error') or action + ' failed'))
        return result.get('result')

    async def request(self, action, args):
        if action == 'status':
            return {'ok': True, 'result': dict(self._state)}
        if action == 'stop':
            self._cancel.set()
            if self._task:
                try:
                    await asyncio.wait_for(asyncio.shield(self._task), timeout=8)
                except (asyncio.TimeoutError, RuntimeError):
                    return {'ok': False, 'error': 'Trace cleanup is still running; check host debugger status'}
            return {'ok': True, 'result': dict(self._state)}
        if action != 'start':
            return {'ok': False, 'error': 'Unsupported native tracing action'}
        async with self._lock:
            if self._task and not self._task.done():
                return {'ok': False, 'error': 'A native trace is already active'}
            duration = args.get('timeout_seconds', 20)
            if type(duration) is not int or not 1 <= duration <= 30:
                return {'ok': False, 'error': 'Trace duration must be 1–30 seconds'}
            mode = args.get('mode', 'write')
            if mode not in ('write', 'access'):
                return {'ok': False, 'error': 'Trace mode must be write or access'}
            browser_selected = 'browser_expected_hex' in args
            request = ({'address': args.get('backing_offset', ''),
                        'expected_hex': args.get('browser_expected_hex'),
                        'starttime': args.get('browser_starttime')}
                       if browser_selected else
                       {'address': args.get('backing_offset', ''), 'allow_changed': True})
            try:
                inspected = await self._offload(self.eden.request,
                                                'browser-watch-target' if browser_selected else 'numeric-target',
                                                request)
            except (RuntimeError, OSError, ValueError) as exc:
                return {'ok': False, 'error': 'Cannot verify Eden scan result: ' + str(exc)}
            if not inspected.get('ok'):
                return {'ok': False, 'error': inspected.get('error')}
            target = inspected['result']['target']
            aliases = target['watch_addresses']
            if not aliases:
                return {'ok': False, 'error': 'No verified writable host alias for this scan result'}
            try:
                current = await self._checked('debug_state')
            except (RuntimeError, OSError, ValueError) as exc:
                return {'ok': False, 'error': 'Cannot read host debugger state: ' + str(exc)}
            if current.get('pid'):
                return {'ok': False, 'error': 'Detach the existing host debugger before Auto Trace'}
            self._generation += 1
            self._cancel = asyncio.Event()
            self._state = {'state': 'starting', 'generation': self._generation,
                           'pid': target['pid'], 'guest_pc_known': False,
                           'gdb_required': False, 'engine': 'Linux x86 hardware watchpoint',
                           'backing_offset': target['backing_offset'],
                           'guest_addresses': target['guest_watch_addresses'],
                           'host_alias': aliases[0], 'error': '', 'capture': None}
            try:
                await self._checked('select', {'pid': target['pid'], 'starttime': target['starttime']})
                await self._checked('debug_attach')
                await self._checked('watch_set', {
                    'slot': 0, 'address': aliases[0], 'length': target['width'], 'mode': mode})
                history = await self._checked('debug_events') or []
                baseline = max((e.get('sequence', 0) for e in history), default=0)
            except (RuntimeError, OSError, ValueError) as exc:
                try:
                    await self.bridge.request('debug_detach', {})
                except (RuntimeError, OSError, ValueError):
                    pass
                self._state.update(state='error', error='Could not start watchpoint: ' + str(exc))
                return {'ok': False, 'error': self._state['error']}
            self._state.update(state='armed', timeout_seconds=duration)
            self._task = asyncio.create_task(self._monitor(self._generation, target['pid'],
                                                            baseline, duration))
            return {'ok': True, 'result': dict(self._state)}

    async def _monitor(self, generation, pid, baseline, duration):
        deadline = time.monotonic() + duration
        try:
            while not self._cancel.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(.25)
                state = await self._checked('debug_state')
                if state.get('pid') != pid:
                    self._state.update(state='interrupted', error='Target debugger detached during trace')
                    return
                history = await self._checked('debug_events') or []
                hits = [event for event in history if event.get('kind') == 'watchpoint'
                        and event.get('sequence', 0) > baseline and
                        event.get('address', '').lower() == self._state['host_alias'].lower()]
                if hits:
                    first = hits[0]
                    self._state.update(state='hit', capture={
                        'rip': first.get('rip'), 'host_address': first.get('address'),
                        'registers': first.get('registers'),
                        'tid': first.get('tid'), 'sequence': first.get('sequence'),
                        'guest_pc': None,
                        'warning': 'RIP is translated x86 code, NOT a Switch ARM64 instruction.'})
                    return
            self._state.update(state='canceled' if self._cancel.is_set() else 'timed_out')
        except (RuntimeError, OSError, ValueError, asyncio.CancelledError) as exc:
            self._state.update(state='error', error=str(exc))
        finally:
            # Detach always, even if the Decky UI panel is closed. Only release
            # the debugger if it is still attached to our exact target PID.
            try:
                attached = await self._checked('debug_state')
                if attached.get('pid') == pid:
                    released = await self.bridge.request('debug_detach', {})
                    if not released.get('ok'):
                        self._state.update(state='error', error='Could not detach host debugger: ' +
                                           str(released.get('error')))
            except (RuntimeError, OSError, ValueError) as exc:
                self._state.update(state='error', error='Debugger cleanup failed: ' + str(exc))

    async def close(self):
        self._cancel.set()
        if self._task:
            try:
                await asyncio.wait_for(asyncio.shield(self._task), timeout=8)
            except (asyncio.TimeoutError, RuntimeError):
                pass
