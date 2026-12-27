"""Opt-in shared-target adapter for original native/Proton memscan.

The original memscan library and RegLatch debugger are not replaced. Native
selection needs Steam AppID + verified PID, unlike emulator PID-only binding.
Legacy Decky UI calls still use their pre-existing functions directly.
"""
from __future__ import annotations

import asyncio
import time

import malory_scan_trace as scan_trace

from malory_process_finder import discover_native_processes
import os

ENGINE_LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'azahar-scan.so')


def runs_guest_code(pid):
    """True for emulators that run the game's x86-64 code directly (shadPS4): their memory is the game's."""
    try:
        exe = os.path.basename(os.readlink(f'/proc/{pid}/exe')).lower()
        with open(f'/proc/{pid}/comm', encoding='utf-8', errors='replace') as stream:
            comm = stream.read().strip().lower()
    except OSError:
        return False
    return 'shadps4' in exe or comm.startswith('shadps4')


class NativeAdapter:
    def __init__(self, memscan, select_request, selectable, process_start):
        self.memscan = memscan
        self.select_request = select_request
        self.selectable = selectable
        self.start = process_start
        self.identity = None
        self.scan_mode = None
        self.engine = None          # PcScan for Auto / XOR (memscan cannot do those)
        self._worker = None
        self.snapshot_dir = None
        self.engine_factory = None  # tests inject a fake-process engine

    def _drop_engine(self):
        engine, self.engine = self.engine, None
        if engine is None:
            return
        # Cancelling an RPC does not stop its C worker. Never unmap a scan
        # until the worker that owns it has actually returned.
        worker = self._worker
        if worker and not worker.done():
            worker.add_done_callback(lambda _: engine.close())
        else:
            engine.close()

    def _new_engine(self, pid):
        if self.engine_factory:
            return self.engine_factory(pid)
        from malory_pc_scan import PcScan
        if runs_guest_code(pid):
            # shadPS4: scan the PS4's own memory only (malory_ps4_guest), like every other emulator target.
            # Guest address == host address on x86-64 Linux, so rows already show PS4 addresses.
            from malory_ps4_guest import Ps4LayoutError, guest_regions
            with open(f'/proc/{pid}/maps') as stream:
                maps_text = stream.read()
            try:
                regions, summary = guest_regions(maps_text)
            except Ps4LayoutError as exc:
                scan_trace.trace('ps4-layout-unknown', pid=pid)
                raise ValueError(str(exc)) from None
            scan_trace.trace('ps4-guest', pid=pid, **summary)
            return PcScan(ENGINE_LIB, pid, regions=regions, modes=('exact', 'unknown', 'xor'), resident_only=True)
        return PcScan(ENGINE_LIB, pid, snapshot_dir=self.snapshot_dir, compact_exact=True)

    async def _engine_call(self, fn, *args):
        from malory_pc_scan import PcScanError
        try:
            if self._worker and not self._worker.done():
                raise PcScanError('Previous scan is still stopping. Try again shortly.')
            self._worker = asyncio.create_task(asyncio.to_thread(fn, *args))
            return {'ok': True, 'result': await asyncio.shield(self._worker)}
        except asyncio.CancelledError:
            self._drop_engine()
            self.scan_mode = None
            raise
        except (PcScanError, ValueError) as exc:
            return {'ok': False, 'error': str(exc)}

    def _bound(self, appid):
        if not self.identity or self.identity['appid'] != appid:
            raise ValueError('Bind the native game and Steam AppID first')
        pid = self.identity['pid']
        if str(self.start(pid)) != self.identity['starttime']:
            self._drop_engine()
            self.identity = None
            self.scan_mode = None
            raise ValueError('Native game process exited or restarted')

    async def bridge_bound(self):
        """Reject helper retargets even when Linux reused no PID.

        Original frontend actions may change the native ptrace/helper owner
        without going through this adapter. A token alone cannot notice it.
        """
        if not self.identity:
            raise ValueError('Bind the native game before using its tools')
        state = await self.select_request('session_get', {})
        selected = (state.get('result') or {}) if isinstance(state, dict) else {}
        if isinstance(state, dict) and state.get('ok') and selected.get('pid') == self.identity['pid'] and str(
                selected.get('starttime')) == self.identity['starttime']:
            return
        pid, start = self.identity['pid'], self.identity['starttime']
        other = selected.get('pid') if isinstance(selected.get('pid'), int) and selected.get('pid') > 0 else None
        alive = str(self.start(pid)) == start
        # 0.9.5-alpha.26: the helper losing its selection (restart, reset, no answer) is not a retarget. While the
        # bound game is alive, select it again instead of dropping Find's binding ("Bind the native game..." on Deck).
        if alive and (other is None or other == pid):
            synced = await self.select_request('select', {'pid': pid, 'starttime': start})
            if isinstance(synced, dict) and synced.get('ok'):
                scan_trace.trace('helper-reselected', pid=pid, helper_had=other)
                return
        scan_trace.trace('session-dropped', by='bridge_bound', pid=pid, helper_pid=other, alive=alive)
        self.identity = None
        self.scan_mode = None
        if not alive:
            raise ValueError('The game process exited. Bind it again in Find.')
        raise ValueError(f'The process picker chose a different process (PID {other}) but Find is bound to PID {pid}. Bind the game again '
                         'in Find (or pick PID {pid} in the process picker).'.replace('{pid}', str(pid)))

    @staticmethod
    def _rows(data):
        if not isinstance(data, dict):
            return {'count': 0, 'rows': [], 'page': 1, 'pages': 1,
                    'backend': data}
        raw_rows = data.get('List') or []
        rows = []
        for row in raw_rows[:100]:
            # Native edits are positional. Never shift an index past a bad row.
            if not isinstance(row, (list, tuple)) or len(row) < 2:
                raise ValueError('Incomplete result row. Refresh the scan before editing.')
            address = str(row[0])
            rows.append({'address': address if address.lower().startswith('0x')
                         else '0x' + address, 'value': str(row[1])})
        return {'count': data.get('Count', len(rows)), 'rows': rows,
                'page': 1, 'pages': 1, 'backend': data}

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            if action == 'select-process':
                self.identity = None
                self.scan_mode = None
                self._drop_engine()
                pid, appid = int(args.get('pid', 0)), int(args.get('appid', 0))
                if appid <= 0 or pid <= 1 or not self.selectable(pid):
                    raise ValueError('Select a valid Steam game executable and AppID')
                tick = self.start(pid)
                if not tick:
                    raise ValueError('Native game process has exited')
                if not runs_guest_code(pid):
                    # Unified Find displays all 1–99 hits. A legacy setting of
                    # 40 otherwise produces a Count with an empty List.
                    threshold = getattr(self.memscan, 'set_render_results_threshold', None)
                    if callable(threshold):
                        await asyncio.to_thread(threshold, 100)
                    chosen = await asyncio.to_thread(self.memscan.select_game_process, appid, pid)
                    if not isinstance(chosen, dict) or int(chosen.get('PID', 0)) != pid:
                        raise ValueError('Original memscan could not select this game process')
                # The existing plugin route detaches any RegLatch ptrace owner
                # before changing the native target.
                synced = await self.select_request('select', {'pid': pid, 'starttime': str(tick)})
                if not synced.get('ok'):
                    raise ValueError('Could not synchronise native debugger: ' + str(synced.get('error')))
                if str(self.start(pid)) != str(tick):
                    raise ValueError('Native game changed while binding')
                self.identity = {'appid': appid, 'pid': pid, 'starttime': str(tick)}
                return {'ok': True, 'result': {'selected': pid}}

            appid = int(args.get('appid', 0))
            if action == 'processes':
                if appid <= 0:
                    raise ValueError('Provide the Steam AppID for native processes')
                result = await asyncio.to_thread(discover_native_processes, appid, self.memscan.get_game_processes)
                return {'ok': True, 'result': {'processes': result or []}}

            self._bound(appid)
            t0 = time.monotonic()
            await self.bridge_bound()
            if action == 'first':
                scan_trace.trace('adapter-first', pid=self.identity['pid'], session_get_s=round(time.monotonic() - t0, 2))
                mode = args.get('mode', 'exact')
                kind = int(args.get('type', 3))
                if kind == 7 or mode == 'xor' or runs_guest_code(self.identity['pid']):
                    # Auto (8/16/32-bit together), XOR, and every scan of an emulator that runs the game's own code
                    # (shadPS4, 0.9.5-alpha.6) run on Malory's own engine: it never pauses the game and reads only
                    # its writable memory. Kayon's memscan stops the whole process for the length of the scan.
                    t_cleanup = time.monotonic()
                    self._drop_engine()
                    t_reset = time.monotonic()
                    if not runs_guest_code(self.identity['pid']):
                        await asyncio.to_thread(self.memscan.reset_scan)
                    t1 = time.monotonic()
                    scan_trace.trace('before-first', cleanup_s=round(t_reset - t_cleanup, 3),
                                     memscan_reset_s=round(t1 - t_reset, 3))
                    self.engine = await asyncio.to_thread(self._new_engine, self.identity['pid'])
                    scan_trace.trace('engine-built', secs=round(time.monotonic() - t1, 2),
                                     pieces=len(getattr(self.engine, 'pieces', []) or []))
                    self.scan_mode = 'engine'
                    reply = await self._engine_call(self.engine.first, kind, mode, str(args.get('value', '')))
                    if not reply['ok']:
                        self._drop_engine()
                        self.scan_mode = None
                    return reply
                if kind not in range(1, 7):
                    raise ValueError('Choose a native value type')
                self._drop_engine()
                if mode == 'unknown':
                    result = await asyncio.to_thread(self.memscan.fuzzy_first_scan, appid, kind)
                elif mode == 'exact':
                    result = await asyncio.to_thread(self.memscan.first_scan, appid,
                                                     str(args.get('value', '')),
                                                     kind, int(args.get('option', 0)))
                else:
                    raise ValueError('Native first scan must be Exact or Unknown')
                if result is None:
                    raise ValueError('Native memscan could not start the scan')
                self.scan_mode = mode
                return {'ok': True, 'result': self._rows(result)}
            if self.scan_mode == 'engine' and self.engine is not None and action in (
                    'next', 'undo', 'page', 'status', 'edit'):
                if action == 'next':
                    return await self._engine_call(self.engine.next, str(args.get('mode', 'exact')),
                                                   str(args.get('value', '')))
                if action == 'undo':
                    return await self._engine_call(self.engine.undo)
                if action in ('page', 'status'):
                    return await self._engine_call(self.engine.page, int(args.get('page', 1) or 1))
                return await self._engine_call(self.engine.edit, args.get('address'), str(args.get('value', '')),
                                               int(args.get('type', 3)))
            if action == 'next':
                if self.scan_mode == 'unknown':
                    result = await asyncio.to_thread(self.memscan.fuzzy_next_scan,
                                                     str(args.get('mode', 'changed')))
                elif self.scan_mode == 'exact':
                    if args.get('mode', 'exact') != 'exact':
                        raise ValueError('PC Exact scans support Exact refinement only. Start Unknown to compare changes.')
                    result = await asyncio.to_thread(self.memscan.next_scan,
                                                     str(args.get('value', '')))
                else:
                    raise ValueError('Start a native scan before refining')
                if result is None:
                    raise ValueError('Native memscan could not refine the scan')
                return {'ok': True, 'result': self._rows(result)}
            if action == 'undo':
                result = await asyncio.to_thread(self.memscan.undo_scan)
                if result is None:
                    raise ValueError('Nothing to undo')
                return {'ok': True, 'result': self._rows(result)}
            if action == 'status':
                result = await asyncio.to_thread(self.memscan.refresh_values)
                return {'ok': True, 'result': {**self._rows(result),
                        'pid': self.identity['pid'], 'appid': appid,
                        'starttime': self.identity['starttime'], 'scan_mode': self.scan_mode}}
            if action == 'edit':
                indexes = args.get('indexes')
                if not isinstance(indexes, list) or not indexes or len(indexes) > 100 or not all(
                        type(i) is int and i >= 0 for i in indexes):
                    raise ValueError('Select one or more current memscan result indices')
                result = await asyncio.to_thread(self.memscan.change_values,
                                                 str(args.get('value', '')), indexes)
                if result is None:
                    raise ValueError('Native memscan rejected the value edit')
                return {'ok': True, 'result': self._rows(result)}
            if action == 'reset':
                t_cleanup = time.monotonic()
                self._drop_engine()
                t_reset = time.monotonic()
                if not runs_guest_code(self.identity['pid']):
                    await asyncio.to_thread(self.memscan.reset_scan)
                scan_trace.trace('new-scan-reset', cleanup_s=round(t_reset - t_cleanup, 3),
                                 memscan_reset_s=round(time.monotonic() - t_reset, 3))
                self.scan_mode = None
                return {'ok': True, 'result': self._rows(None)}
            raise ValueError('Unsupported native shared scan command')
        except (ValueError, TypeError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
