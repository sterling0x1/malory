"""Shared, backend-neutral target contract for Malory.

The existing scanners and debuggers remain authoritative. This module only
normalises their entry points and protects *new* unified calls with a
process-start identity. Old RPC routes remain available during migration.

The registry is deliberately independent of Decky, emulator modules and UI.
It can be imported by test fixtures or a future desktop frontend.
"""
from __future__ import annotations

import asyncio
import os
import logging
import re
import secrets
from dataclasses import dataclass
from typing import Awaitable, Callable

from malory_session import process_start


BackendCall = Callable[[str, dict], Awaitable[dict]]
# Guest systems sharing the GBA/DS/PS1 scan engine, ROM identity capture and bound-debugger fields.
GUEST_KEYS = ('mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'xemu')
FLOAT_GUESTS = ('pcsx2', 'xemu')       # alpha.72: guests whose scanner has 32-bit floats
AUTO_KEYS = GUEST_KEYS + ('eden', 'azahar', 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin', 'native')   # value type 'auto' (8/16/32-bit together, Exact or Unknown)


@dataclass(frozen=True)
class TargetSpec:
    key: str
    name: str
    system: str
    architecture: str
    address_spaces: tuple[str, ...]
    scan_modes: tuple[str, ...]
    debugger: bool = False
    pointers: bool = False

    def describe(self, channels: set[str]) -> dict:
        return {
            'id': self.key,
            'name': self.name,
            'system': self.system,
            'architecture': self.architecture,
            'address_spaces': list(self.address_spaces),
            'scan_modes': list(self.scan_modes),
            'debugger': self.debugger,
            'pointers': self.pointers,
            # A capability can exist in a legacy engine before its generic
            # entry point is migrated. Keep the distinction explicit.
            'unified_channels': sorted(channels),
        }


SPECS = (
    TargetSpec('native', 'Native / Proton', 'PC', 'x86-64', ('host',),
               ('exact', 'unknown', 'xor'), debugger=True, pointers=True),
    TargetSpec('mgba', 'mGBA', 'GBA', 'ARM7TDMI', ('gba',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('vbam', 'VBA-M', 'GBA', 'ARM7TDMI', ('gba',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('melonds', 'melonDS', 'DS', 'ARM946E-S ARMv5TE / ARM7TDMI', ('ds',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('duckstation', 'DuckStation', 'PS1', 'MIPS R3000A', ('ps1',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('pcsx2', 'PCSX2', 'PS2', 'MIPS R5900 (Emotion Engine)', ('ps2',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('mesen-nes', 'Mesen / NES preview', 'NES', 'Ricoh 2A03', ('guest',),
               ('exact', 'unknown'), debugger=True),
    TargetSpec('retroarch', 'RetroArch', 'Multi', 'per core (6502, 65C816, SM83, ARM7TDMI, Z80, 68000)',
               ('guest',), ('exact', 'unknown'), debugger=True),
    TargetSpec('xemu', 'xemu', 'Xbox', 'Pentium III (x86, little-endian)', ('xbox',),
               ('exact', 'unknown', 'xor')),
    TargetSpec('eden', 'Eden', 'Switch', 'ARM64', ('guest', 'backing', 'host'),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('azahar', 'Azahar', '3DS', 'ARM11/Thumb', ('guest', 'fcram'),
               ('exact', 'unknown', 'xor'), debugger=True, pointers=True),
    TargetSpec('rpcs3', 'RPCS3', 'PS3', 'PowerPC 64 (Cell PPU, big-endian)', ('guest',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('ppsspp', 'PPSSPP', 'PSP', 'MIPS Allegrex (little-endian)', ('guest',),
               ('exact', 'unknown', 'xor'), debugger=True),
    TargetSpec('rmg', 'RMG', 'N64', 'MIPS VR4300 (big-endian)', ('guest',),
               ('exact', 'unknown', 'xor')),
    TargetSpec('cemu', 'Cemu', 'Wii U', 'PowerPC Espresso (big-endian)', ('guest',),
               ('exact', 'unknown', 'xor')),
    TargetSpec('dolphin', 'Dolphin', 'GameCube / Wii', 'PowerPC Gekko / Broadway (big-endian)', ('guest',),
               ('exact', 'unknown', 'xor')),
)


class TargetRegistry:
    """Register adapters, expose capabilities and guard unified requests.

    ``call(..., token=None)`` is the backwards-compatible migration path.
    ``call(..., token=...)`` is the new guarded path, for a client that has
    explicitly bound to a process via ``bind``. A token is never accepted for
    a different backend or a process whose /proc start tick has changed.

    This guard prevents PID reuse; emulator-side ROM changes and memory-map
    invalidation remain the responsibility of each existing backend.
    """

    def __init__(self, start_probe=process_start):
        self._start_probe = start_probe
        self._adapters: dict[str, dict[str, BackendCall]] = {}
        self._specs = {spec.key: spec for spec in SPECS}
        self._sessions: dict[str, dict] = {}
        self._lock = asyncio.Lock()
        self._discovery_tasks = {}
        # A bound command must not race a second Bind/Release for the same
        # emulator. Legacy commands remain on their original service locks.
        self._target_locks = {spec.key: asyncio.Lock() for spec in SPECS}

    @staticmethod
    def _gba_identity(reply: dict | None) -> tuple[str, str] | None:
        """ROM identity captured at Bind, independent of the emulator PID.

        mGBA/VBA-M can load a different ROM without restarting their process.
        A guest debugger must not keep using the previous game's binding.
        """
        payload = reply.get('result') if isinstance(reply, dict) and reply.get('ok') else None
        if not isinstance(payload, dict):
            return None
        game, code = payload.get('game'), payload.get('code')
        if not isinstance(game, str) or not game.strip():
            return None
        return (game.strip(), code.strip() if isinstance(code, str) else '')

    @staticmethod
    def _type_id(value) -> tuple[int, int, bool]:
        """Resolve a UI-independent type name into (Azahar type, bits, float)."""
        types = {'u8': (1, 8, False), 'i8': (1, 8, False),
                 'u16': (2, 16, False), 'i16': (2, 16, False),
                 'u32': (3, 32, False), 'i32': (3, 32, False),
                 'u64': (4, 64, False), 'i64': (4, 64, False),
                 'f32': (5, 32, True), 'f64': (6, 64, True)}
        if value == 'auto':
            return (7, 0, False)          # Auto: search 8, 16 and 32-bit together (Exact or Unknown)
        if isinstance(value, int) and value in range(1, 7):
            return ((value, (1 << (value - 1)) * 8, False)
                    if value <= 4 else (value, 32 if value == 5 else 64, True))
        if value not in types:
            raise ValueError('Unknown value type (use u8/u16/u32/u64 or f32/f64)')
        return types[value]

    def _translate_scan(self, key: str, action: str, args: dict) -> tuple[str, dict]:
        """Convert common scan commands to existing tuned emulator RPCs.

        This does not replace a single byte of the original scanning engines.
        The legacy frontend bypasses the translation completely.
        """
        if action in ('status', 'processes', 'select-process'):
            return action, dict(args)
        names = {'native': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                            'reset': 'reset', 'edit': 'edit'},
                 'eden': {'first': 'numeric-first', 'next': 'numeric-next',
                          'auto_status': 'numeric-auto-status', 'auto_stop': 'numeric-auto-stop',
                          'page': 'numeric-page', 'reset': 'numeric-reset', 'undo': 'numeric-undo',
                          'edit': 'numeric-edit', 'more': 'numeric-more',
                          'live': 'numeric-live', 'resolve': 'numeric-target'},
                 'azahar': {'first': 'first', 'next': 'next', 'page': 'page', 'undo': 'undo',
                            'reset': 'reset', 'edit': 'edit'},
                 'mgba': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                          'reset': 'reset', 'edit': 'edit'},
                 'vbam': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                          'reset': 'reset', 'edit': 'edit'},
                 'melonds': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                             'reset': 'reset', 'edit': 'edit'},
                 'duckstation': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                                 'reset': 'reset', 'edit': 'edit'},
                 'pcsx2': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                           'reset': 'reset', 'edit': 'edit'},
                 'mesen-nes': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                               'reset': 'reset', 'edit': 'edit'},
                 'retroarch': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                               'reset': 'reset', 'edit': 'edit'},
                 'xemu': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                          'reset': 'reset', 'edit': 'edit'},
                 'rpcs3': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                           'reset': 'reset', 'edit': 'edit'},
                 'ppsspp': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                            'reset': 'reset', 'edit': 'edit'},
                 'rmg': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                         'reset': 'reset', 'edit': 'edit'},
                 'cemu': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                          'reset': 'reset', 'edit': 'edit'},
                 'dolphin': {'first': 'first', 'next': 'next', 'undo': 'undo', 'page': 'page',
                             'reset': 'reset', 'edit': 'edit'}}
        if key in FLOAT_GUESTS and action in ('checkpoint', 'restore', 'history', 'new_scan', 'pair_scan'):
            return action, dict(args)
        if action == 'live' and key in names:
            # Never advance the round or consume undo history. Classic memscan
            # exposes RefreshValues through status. Switch has a dedicated preview.
            if key == 'native':
                return 'status', dict(args)
            if key == 'eden':
                return 'numeric-live', {}
            return 'page', {'page': args.get('page', 1), 'live': True}
        command = names.get(key, {}).get(action)
        if command is None:
            raise ValueError(f'{key} does not support unified scan action {action}')
        out = dict(args)
        value_type = out.pop('value_type', None)
        if value_type == 'auto' and key not in AUTO_KEYS:
            raise ValueError('Auto type is not available for this system')
        if action == 'first':
            type_id, bits, floating = self._type_id(value_type or 'u32')
            mode = str(out.pop('mode', 'exact'))
            if mode not in self._specs[key].scan_modes:
                raise ValueError(f'{key} does not support {mode} first scans')
            if key == 'native':
                out.update({'type': type_id, 'mode': mode})
            elif key == 'eden' and type_id == 7:
                if mode not in ('exact', 'unknown'):
                    raise ValueError('Choose a single width for XOR')
                out.update({'kind': mode, 'type': 'auto'})
                out.pop('auto', None)
                if mode == 'exact':
                    out.pop('budget_mib', None)
                    command = 'numeric-auto-start'
            elif key == 'eden':
                out.update({'kind': mode, 'width': bits // 8,
                            'type': ('f' if floating else 'u') + str(bits)})
                if out.pop('auto', False) and mode == 'exact':
                    # Full-coverage Exact scan on Eden's isolated mmap/AVX2 worker (the fast engine).
                    command = 'numeric-auto-start'
                    out.pop('budget_mib', None)
                    out.pop('start_mib', None)
                out.pop('auto', None)
            elif key in ('azahar', 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin'):
                out.update({'type': type_id, 'mode': mode})
            else:
                if bits > 32 or (floating and key not in FLOAT_GUESTS):
                    raise ValueError('GBA/DS/PS1 scanning supports unsigned 8/16/32-bit values' if key not in FLOAT_GUESTS
                                     else 'PS2 / Xbox scanning supports 8/16/32-bit and 32-bit float values')
                out.update({'bits': bits, 'mode': mode, **({'float': True} if floating else {})})
        elif action == 'next':
            mode = str(out.pop('mode', 'exact'))
            if key in ('azahar', 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin'):
                out['op'] = mode
            else:
                out['mode'] = mode
            if key in GUEST_KEYS or key in ('mesen-nes', 'retroarch'):
                _, bits, floating = self._type_id(value_type or 'u32')
                if bits > 32 or (floating and key not in FLOAT_GUESTS):
                    raise ValueError('GBA/DS/PS1 scanning supports unsigned 8/16/32-bit values' if key not in FLOAT_GUESTS
                                     else 'PS2 / Xbox scanning supports 8/16/32-bit and 32-bit float values')
                out['bits'] = bits
                if floating:
                    out['float'] = True
        elif action == 'edit':
            if key in ('azahar', 'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin') and value_type is not None:
                out['type'] = self._type_id(value_type)[0]
            if (key in GUEST_KEYS or key in ('mesen-nes', 'retroarch')) and value_type is not None:
                out['bits'] = self._type_id(value_type)[1]
                if key in FLOAT_GUESTS and self._type_id(value_type)[2]:
                    out['float'] = True
            if key == 'native' and value_type not in (None, 'auto'):
                out['type'] = self._type_id(value_type)[0]      # PC engine (Auto/XOR) edits need the width
            if key == 'eden' and value_type not in (None, 'auto'):
                out['width'] = self._type_id(value_type)[1] // 8    # which width an Auto hit is
        return command, out

    def _unified_reply(self, key: str, channel: str, action: str, reply: dict) -> dict:
        if not reply.get('ok'):
            return reply
        raw = reply.get('result')
        if not isinstance(raw, dict):
            return reply
        spec = self._specs[key]
        space = ('backing' if key == 'eden' else
                 'host' if key == 'native' else 'guest')
        rows = raw.get('scan_matches') if key == 'eden' else raw.get('rows')
        if key == 'eden' and action == 'live':
            rows = raw.get('scan_live_values')
        count = raw.get('scan_count') if key == 'eden' else raw.get('count')
        page = raw.get('scan_page') if key == 'eden' else raw.get('page')
        pages = raw.get('scan_pages') if key == 'eden' else raw.get('pages')
        normal = {'target': key, 'system': spec.system, 'architecture': spec.architecture,
                  'address_space': space, 'channel': channel, 'operation': action,
                  'backend_result': raw}
        if channel == 'scan' and action == 'status':
            # Never treat a process executable name as the game title. Only
            # surface guest/ROM metadata explicitly identified by the backend.
            found = raw.get('game')
            rom_title = raw.get('rom_title')
            if isinstance(found, dict) and (found.get('name') or found.get('title_id')):
                normal['game'] = {**found, 'source': found.get('source') or key}
            elif isinstance(rom_title, str) and rom_title.strip():
                normal['game'] = {'name': rom_title.strip(), 'product_code': raw.get('rom_code'),
                                  'source': key}
            elif (isinstance(found, str) and found.strip() and 'rom_title' not in raw and
                  not re.search(r'\bPID\s*\d+', found)):
                # Compatibility: test/older bridges may send a genuine title
                # directly, but never present a PID/process label as a ROM.
                normal['game'] = {'name': found.strip(),
                                  'product_code': raw.get('code'), 'source': key}
            else:
                normal['game'] = None
        if channel == 'scan' and isinstance(rows, list):
            normal.update({'rows': [{**row, 'address_space': space} for row in rows
                                    if isinstance(row, dict)],
                           'count': count, 'page': page, 'pages': pages})
        elif channel == 'pointers':
            normal.update({'chains': raw.get('chains', []),
                           'coverage_percent': raw.get('coverage_percent'),
                           'bounded': raw.get('bounded', True)})
        return {'ok': True, 'result': normal}

    def register(self, key: str, *, scan: BackendCall | None = None,
                 debug: BackendCall | None = None, memory: BackendCall | None = None,
                 pointers: BackendCall | None = None):
        if key not in self._specs or key in self._adapters:
            raise ValueError('Unknown or duplicate target adapter: ' + str(key))
        handlers = {channel: handler for channel, handler in (
            ('scan', scan), ('debug', debug), ('memory', memory),
            ('pointers', pointers)) if handler is not None}
        if not all(callable(h) for h in handlers.values()):
            raise ValueError('Target handlers must be callable')
        self._adapters[key] = handlers

    def catalog(self) -> dict:
        return {'version': 1, 'targets': [
            spec.describe(set(self._adapters.get(spec.key, {}))) for spec in SPECS
        ]}

    @staticmethod
    def _error(message: str) -> dict:
        return {'ok': False, 'error': message}

    async def bind(self, key: str, pid: int, context: dict | None = None, *, before_bind=None, after_bind=None) -> dict:
        """Explicitly select the process in an emulator's existing scanner.

        Binding resets that backend's scan state by design. Never called
        automatically by the legacy UI or while opening a result action.
        """
        if key not in self._target_locks:
            return self._error('Unknown target adapter')
        async with self._target_locks[key]:
            if before_bind is not None:
                # Revoke the old authority before resetting its debugger. No
                # bound request may run between cleanup and process selection.
                async with self._lock:
                    self._sessions.pop(key, None)
                await before_bind()
            result = await self._bind_core(key, pid, context)
            if after_bind is not None:
                await after_bind(result)
            return result

    async def _bind_core(self, key: str, pid: int, context: dict | None) -> dict:
        handlers = self._adapters.get(key, {})
        if 'scan' not in handlers:
            return self._error('This target does not support unified process binding yet')
        if type(pid) is not int or pid <= 1:
            return self._error('Choose a valid running process')
        before = self._start_probe(pid)
        if not before:
            return self._error('Process has exited')
        if context is not None and not isinstance(context, dict):
            return self._error('Invalid target binding context')
        extra = dict(context or {})
        expected = extra.pop('expected_code', None)
        if expected is not None and (key not in GUEST_KEYS or not isinstance(expected, str)
                                     or not expected.strip() or len(expected) > 120):
            return self._error('Invalid game identifier for reconnection')
        if 'pid' in extra:
            return self._error('Binding context must not override the selected PID')
        if key == 'native':
            try:
                if type(extra.get('appid')) is not int or extra['appid'] <= 0:
                    return self._error('Native PC binding requires the Steam AppID')
            except (KeyError, TypeError, ValueError):
                return self._error('Native PC binding requires the Steam AppID')
        # Selecting a second game may reset the existing engine before it
        # fails. Never leave an old token live after starting a rebind.
        async with self._lock:
            self._sessions.pop(key, None)
        reply = await handlers['scan']('select-process', {**extra, 'pid': pid})
        if not isinstance(reply, dict) or not reply.get('ok'):
            return reply if isinstance(reply, dict) else self._error('Target selection failed')
        selected = (reply.get('result') or {}).get('selected')
        if selected != pid:
            return self._error('Backend did not select the requested process')
        after = self._start_probe(pid)
        if not after or str(before) != str(after):
            return self._error('Process changed while selecting it; try again')
        gba_identity = None
        if key in GUEST_KEYS:
            # VBA-M's RAM mapping can become readable shortly after its PID
            # appears; retry once. An unresolved identity may be adopted on
            # the first debugger action, but never overwritten after capture.
            for attempt in range(2):
                try:
                    gba_identity = self._gba_identity(await handlers['scan']('status', {}))
                except (OSError, ValueError):
                    pass
                if gba_identity:
                    break
                if attempt == 0:
                    await asyncio.sleep(0.4)
        if expected is not None:
            if not gba_identity or gba_identity[1] != expected or str(self._start_probe(pid)) != str(after):
                return self._error('Game or process changed during reconnection. Select it manually.')
        session = {'target': key, 'pid': pid, 'starttime': str(after),
                   'token': secrets.token_urlsafe(24),
                   'context': {'appid': extra['appid']} if key == 'native' else {}}
        if key in GUEST_KEYS:
            session['game_identity'] = gba_identity
        async with self._lock:
            self._sessions[key] = session
        return {'ok': True, 'result': dict(session)}

    async def adopt_gba_identity(self, key: str, pid: int, identity) -> bool:
        """Fill an unknown ROM identity for the existing, same-PID binding.

        Never replace a previously identified ROM. A different PID, invalid
        identity or lost session cannot acquire this GDB authority.
        """
        async with self._lock:
            session = self._sessions.get(key)
            if (session and session.get('pid') == pid and identity
                    and not session.get('game_identity')):
                session['game_identity'] = tuple(identity)
                return True
        return False

    async def release(self, key: str, token: str) -> dict:
        """Invalidate a unified client token, without detaching a debugger.

        Detach and freezer shutdown still use explicit platform operations.
        """
        if key not in self._target_locks:
            return self._error('Unknown target adapter')
        async with self._target_locks[key]:
            return await self._release_core(key, token)

    async def invalidate(self, key: str) -> None:
        """Revoke bound callers when a legacy UI changes the same scan state."""
        if key not in self._target_locks:
            return
        async with self._target_locks[key]:
            await self._invalidate_core(key)

    async def _invalidate_core(self, key: str) -> None:
        # Caller already owns the per-target operation lock.
        async with self._lock:
            self._sessions.pop(key, None)

    async def _release_core(self, key: str, token: str) -> dict:
        async with self._lock:
            session = self._sessions.get(key)
            if not session or not token or session['token'] != token:
                return self._error('Target session is no longer current')
            del self._sessions[key]
        return {'ok': True, 'result': {'released': True}}

    async def discover(self, key: str, appid=None, timeout=5.0) -> dict:
        """Bound read-only discovery; never queue repeated workers behind a stuck backend."""
        if key not in self._adapters:
            return self._error('Unknown target adapter')
        # One worker per backend, including native across AppID changes.
        context = appid if key == 'native' else None
        previous = self._discovery_tasks.get(key)
        if previous is None or previous[1].done():
            task = asyncio.create_task(self.call(key, 'scan', 'processes', {'appid': appid}))
            self._discovery_tasks[key] = (context, task)
            def finished(done):
                # Retrieve exceptions even when the original caller timed out.
                if not done.cancelled():
                    done.exception()
            task.add_done_callback(finished)
        else:
            old_context, task = previous
            if old_context != context:
                return self._error('Previous native discovery is still running. Refresh shortly.')
        try:
            return await asyncio.wait_for(asyncio.shield(task), timeout)
        except asyncio.TimeoutError:
            logging.getLogger(__name__).warning('Discovery timed out: %s appid=%s', key, appid)
            return self._error(f'{key} process discovery timed out. Refresh to retry.')
        except Exception as exc:
            logging.getLogger(__name__).exception('Discovery failed: %s', key)
            return self._error(f'{key} process discovery failed: {exc}')

    async def call(self, key: str, channel: str, action: str, args: dict | None,
                   *, token: str | None = None, require_session: bool = False,
                   unified: bool = False) -> dict:
        if require_session or token is not None:
            if key not in self._target_locks:
                return self._error('Unknown target adapter')
            async with self._target_locks[key]:
                return await self._call_core(key, channel, action, args,
                                             token=token, require_session=require_session,
                                             unified=unified)
        return await self._call_core(key, channel, action, args,
                                     token=token, require_session=False, unified=unified)

    async def _call_core(self, key: str, channel: str, action: str, args: dict | None,
                         *, token: str | None, require_session: bool, unified: bool) -> dict:
        handlers = self._adapters.get(key, {})
        handler = handlers.get(channel)
        if handler is None:
            return self._error('Unsupported target or capability')
        if not isinstance(action, str) or not action or len(action) > 80 or not isinstance(args, (dict, type(None))):
            return self._error('Invalid target request')
        payload = args if isinstance(args, dict) else {}
        if require_session or token is not None:
            async with self._lock:
                session = self._sessions.get(key)
                if not isinstance(token, str) or not token or not session or session['token'] != token:
                    return self._error('Target session is no longer current. Select the process again.')
                pid, starttime = session['pid'], session['starttime']
            try:
                requested = payload.get('pid')
                if requested is not None and int(requested) != pid:
                    return self._error('Requested PID does not match the selected target')
            except (TypeError, ValueError):
                return self._error('Invalid process ID')
            if str(self._start_probe(pid)) != starttime:
                async with self._lock:
                    if self._sessions.get(key) is session:
                        del self._sessions[key]
                return self._error('Process exited or restarted. Select the target again.')
            if key in GUEST_KEYS and channel == 'debug':
                # Reserved fields are populated by the validated registry,
                # never trusted from a frontend request.
                payload = {**payload, '__bound_pid': pid, '__bound_starttime': starttime,
                           '__bound_game': session.get('game_identity')}
            if key == 'native':
                appid = session['context']['appid']
                if 'appid' in payload and payload['appid'] != appid:
                    return self._error('Steam AppID changed. Bind the game again.')
                if 'starttime' in payload and str(payload['starttime']) != starttime:
                    return self._error('Process start identity changed. Bind again.')
                # The original guarded PC memory browser needs all three
                # fields. Supply them from the validated token, not the UI.
                if channel in ('scan', 'memory'):
                    payload = {**payload, 'appid': appid, 'pid': pid,
                               'starttime': starttime}
        requested_action = action
        if unified and channel == 'scan':
            try:
                action, payload = self._translate_scan(key, action, payload)
            except (ValueError, TypeError) as exc:
                return self._error(str(exc))
        elif unified and channel == 'memory':
            if action not in ('read', 'write'):
                return self._error('Unsupported unified memory operation')
        elif unified and channel == 'pointers':
            if action not in ('scan', 'status', 'cancel', 'verify'):
                return self._error('Unsupported unified pointer operation')
            action = 'pointer-' + action
        reply = await handler(action, payload)
        if not isinstance(reply, dict):
            return self._error('Invalid reply from target backend')
        out = self._unified_reply(key, channel, requested_action, reply) if unified else reply
        if (unified and channel == 'scan' and requested_action == 'status' and key != 'native' and
                (require_session or token is not None)):
            ok = out.get('ok') and isinstance(out.get('result'), dict)
            error = str(out.get('error') or '')
            if (ok and not out['result'].get('game')) or (not ok and not re.search(
                    r'session is no longer|process exited|restarted|select the target', error, re.I)):
                listed = await self._listed_game(handler, pid)
                if listed:
                    game = {**listed, 'source': listed.get('source') or 'process list'}
                    if ok:
                        out['result']['game'] = game
                    else:
                        # The backend could not read the game yet (memory not found, debugger off...). Status is
                        # only used for the title, so it still names the game; scans report the problem.
                        out = {'ok': True, 'result': {'target': key, 'game': game, 'status_error': error}}
        return out

    async def _listed_game(self, handler, pid):
        """The game the process list names for this PID (0.9.5-alpha.52). Some backends only identify the game
        after a deeper step (memory discovery, a debugger) and return none from status; the finder could still
        name it, so the bound card must not say "title not identified". Fresh each time, never cached, so a game
        switch inside the emulator is not hidden by an old title."""
        try:
            reply = await handler('processes', {})
        except Exception:                                   # noqa: BLE001 - a title is optional
            return None
        rows = ((reply or {}).get('result') or {}).get('processes') if isinstance(reply, dict) else None
        for row in rows or []:
            if not isinstance(row, dict) or row.get('pid') != pid:
                continue
            game = row.get('game')
            if isinstance(game, dict) and (game.get('name') or game.get('title_id')):
                return dict(game)
            if isinstance(game, str) and game.strip() and not re.search(r'\bPID\s*\d+', game):
                return {'name': game.strip()}
        return None


_POOLS: dict = {}
_LAST_DUMP = [0.0]
SLOW_CALL_SECONDS = 8.0


def _pool(service):
    """Each emulator service gets its own small worker pool (alpha.60). Before, every backend shared asyncio's
    default pool: a service whose calls hung (or ran for minutes) used up those workers, and every other
    emulator's discovery then timed out behind it. Now a stuck service can only block its own calls."""
    from concurrent.futures import ThreadPoolExecutor
    pool = _POOLS.get(id(service))
    if pool is None:
        pool = _POOLS[id(service)] = ThreadPoolExecutor(max_workers=3,
                                                         thread_name_prefix='malory-' + type(service).__name__)
    return pool


def _dump_slow(name, action):
    """Write every thread's stack to the plugin log folder once a minute while a call is stuck, so the next Deck
    report shows exactly where (Decky: ~/homebrew/logs/Malory/slow-calls.txt)."""
    import sys
    import threading
    import time as _time
    now = _time.monotonic()
    if now - _LAST_DUMP[0] < 60:
        return
    _LAST_DUMP[0] = now
    folder = os.environ.get('DECKY_PLUGIN_LOG_DIR') or '/tmp'
    try:
        with open(os.path.join(folder, 'slow-calls.txt'), 'a', encoding='utf-8') as out:
            out.write(f'\n==== {_time.strftime("%Y-%m-%d %H:%M:%S")} {name}.{action} still running after '
                      f'{SLOW_CALL_SECONDS:.0f} s\n')
            names = {t.ident: t.name for t in threading.enumerate()}
            for ident, frame in sys._current_frames().items():     # no faulthandler/traceback: Decky's Python
                out.write(f'-- thread {names.get(ident, ident)}\n')
                stack = []
                while frame is not None:
                    stack.append(f'  {frame.f_code.co_filename}:{frame.f_lineno} {frame.f_code.co_name}')
                    frame = frame.f_back
                out.write('\n'.join(reversed(stack)) + '\n')
    except OSError:
        pass
    logging.getLogger(__name__).warning('Slow call: %s.%s (stacks in slow-calls.txt)', name, action)


def start_loop_watchdog(loop, stall_seconds=5.0):
    """A plain thread that pings the Decky event loop every 2 s; if the loop does not answer within
    stall_seconds (something blocked it, or CPU-bound work starved it), every thread's stack goes to
    slow-calls.txt (at most once a minute). Diagnostics only: it never changes what runs."""
    import threading
    import time as _time

    def run():
        while not loop.is_closed():
            answered = threading.Event()
            try:
                loop.call_soon_threadsafe(answered.set)
            except RuntimeError:
                return
            if not answered.wait(stall_seconds):
                _dump_slow('event-loop', f'stalled over {stall_seconds:.0f} s')
                answered.wait()
            _time.sleep(2.0)
    threading.Thread(target=run, name='malory-loop-watchdog', daemon=True).start()


async def thread_handler(service, action: str, args: dict) -> dict:
    """Run blocking pre-existing service.request off the Decky event loop, on the service's own pool."""
    loop = asyncio.get_running_loop()
    name = type(service).__name__
    watchdog = loop.call_later(SLOW_CALL_SECONDS, _dump_slow, name, action)
    try:
        return await loop.run_in_executor(_pool(service), service.request, action, args)
    finally:
        watchdog.cancel()
