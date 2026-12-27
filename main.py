import sys
import json
import os
import re
import asyncio
import decky
from settings import SettingsManager

sys.path.append(os.path.dirname(__file__))
from memscan import Memscan
from malory_bridge import MaloryBridge
from malory_session import MalorySession, process_start
from malory_pointer_library import PointerLibrary
from malory_process_finder import (get_running_executables, is_selectable_executable, merge_game_processes,
                                       best_game_process)
from malory_mgba import MGBA
from malory_eden import EdenService, running_eden
from malory_eden_guest import EdenGuestDebugger, EdenGDBBootBridge
import malory_library_all as library_all
from malory_azahar_cheats import CheatLibrary
from malory_patch_library import PatchLibrary, PatchLibraryError
from malory_arm64_patch_library import Arm64PatchLibrary, Arm64PatchLibraryError
from malory_eden_native_arm64 import NativeArm64Engine
from malory_eden_native_trace import NativeHostTrace
from malory_memory_browser import GameMemoryBrowser
from malory_memory_bookmarks import MemoryBookmarks
from malory_host_disasm import preceding_x86
from malory_azahar import AzaharService
from malory_azahar_gdb import AzaharDebugger
from malory_gba_debug import GbaDebugger, gba_stub_owned_by
from malory_vbam_native_debug import VbamDebugRouter
from malory_melonds import MelonDS
from malory_melonds_debug import MelonDebugRouter
from malory_duckstation import DuckStation, RamPeeker
from malory_ps1_debug import Ps1Debugger
from malory_pcsx2 import Pcsx2
from malory_xemu import Xemu
from malory_mesen import MesenNes
from malory_mesen_debug import MesenDebug
from malory_retroarch import RetroArch
from malory_retroarch_debug import RetroDebug
from malory_pcsx2_debug import Ps2Debugger
from malory_rpcs3 import Rpcs3Service
from malory_rpcs3_debug import Rpcs3Debugger
from malory_ppsspp import PpssppService
from malory_ppsspp_debug import PspDebugger
from malory_rmg import RmgService
from malory_cemu import CemuService
from malory_cemu_debug import CemuDebug
from malory_dolphin import DolphinService
from malory_dolphin_debug import DolphinDebug
from malory_ps2_debug import Ps2Debug
from malory_n64_watch import N64Watch
from malory_n64_live import N64Live, HANDLED as N64_LIVE_ACTIONS
from malory_game_identity import same_ps1_game
from malory_target_core import TargetRegistry, thread_handler
from malory_native_adapter import NativeAdapter
from malory_host_watch import WatchKeeper




RESET_STEP_SECONDS = 5

class Plugin:
    async def _main(self):
        # alpha.60: stuck-call diagnostics (stacks to <plugin log dir>/slow-calls.txt) and a loop watchdog
        os.environ.setdefault('DECKY_PLUGIN_LOG_DIR', str(getattr(decky, 'DECKY_PLUGIN_LOG_DIR', '/tmp')))
        from malory_target_core import start_loop_watchdog
        start_loop_watchdog(asyncio.get_running_loop())
        self.settings = SettingsManager(name="setting", settings_directory=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._plus = MaloryBridge(
            os.path.join(os.path.dirname(__file__), "bin", "malory"),
            decky.DECKY_PLUGIN_SETTINGS_DIR)
        # RegLatch is an independent, source-backed ptrace owner. Keep the
        # known-good Malory helper for scans, pointers, cheats and profiles.
        # Missing RegLatch binaries fall back to the existing host debugger.
        debug_binary = os.path.join(os.path.dirname(__file__), "bin", "reglatch")
        self._host_debug = (MaloryBridge(debug_binary, decky.DECKY_PLUGIN_SETTINGS_DIR)
                            if os.path.isfile(debug_binary) and os.access(debug_binary, os.X_OK)
                            else self._plus)
        self._host_debug_selected = None
        self._host_debug_lock = asyncio.Lock()
        # alpha.24: keeps PC watches on threads the game starts later, widens unaligned values, checks the writer.
        self._host_watch = WatchKeeper(self._host_debug.request)
        # A SECOND RegLatch process owns only pointer-map work. Its background
        # search cannot block the x86 debugger's 10ms ptrace event heartbeat.
        self._pointer_engine = (MaloryBridge(debug_binary, decky.DECKY_PLUGIN_SETTINGS_DIR)
                                if os.path.isfile(debug_binary) and os.access(debug_binary, os.X_OK)
                                else None)
        self._pointer_engine_lock = asyncio.Lock()
        self._ui_session = MalorySession(decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._pointer_library = PointerLibrary(decky.DECKY_PLUGIN_SETTINGS_DIR)
        # 0.9.4-alpha.73: Freeze + saved values for targets without a keeper of their own (one loop, all of them)
        from malory_values import ValueKeeper
        self._values = ValueKeeper(decky.DECKY_PLUGIN_SETTINGS_DIR, self._value_write, self._value_pid)
        self._mgba = MGBA()
        self._vbam = MGBA(emulator="vbam")
        self._melonds = MelonDS()
        self._duckstation = DuckStation()
        self._pcsx2 = Pcsx2()
        self._mesen_nes = MesenNes()
        self._retroarch = RetroArch()
        self._xemu = Xemu()            # 0.9.5-alpha.4: original Xbox (Find / Values; debugger next)
        gba_patch_dir = os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'gba-patches')
        # VBA-M defaults to Native mode (no GDB): its stub aborts the emulator on most packaged builds.
        self._gba_debug = {'mgba': GbaDebugger('mgba', patch_dir=gba_patch_dir),
                           'vbam': VbamDebugRouter(patch_dir=gba_patch_dir),
                           'melonds': MelonDebugRouter(scanner=self._melonds, patch_dir=gba_patch_dir),
                           'duckstation': Ps1Debugger(service=self._duckstation, patch_dir=gba_patch_dir,
                                                      peek=RamPeeker(self._duckstation)),
                           'pcsx2': Ps2Debugger(service=self._pcsx2, patch_dir=gba_patch_dir)}
        self._eden = EdenService(xor_scratch_dir=os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'eden-xor-temp'))
        self._eden_guest = EdenGuestDebugger()
        self._arm64_patches = Arm64PatchLibrary(decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._arm64_patch_lock = asyncio.Lock()
        # One read-only view over every platform's saved items (see malory_library_all.py).
        self._code_patches = PatchLibrary(os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'gba-patches', 'library'))
        self._mesen_debug = MesenDebug(self._mesen_nes, self._code_patches)
        self._cheat_titles = CheatLibrary(os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'azahar-cheats'))
        # Eden waits for its initial guest-debugger Continue. Reuse one local
        # GDB RSP connection for startup and later ARM64 debugger operations.
        self._eden_gdb_bridge = EdenGDBBootBridge(self._eden_guest, running_eden)
        self._eden_gdb_bridge.start()
        self._eden_native_arm64 = NativeArm64Engine(self._eden)
        self._eden_native_trace = NativeHostTrace(self._eden, self._host_debug)
        self._memory_browser = GameMemoryBrowser()
        self._memory_bookmarks = MemoryBookmarks(decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._eden_action_lock = asyncio.Lock()
        # Azahar (3DS): page-table aware FCRAM search engine + ARM11 GDB debugger.
        self._azahar = AzaharService(os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'azahar-scan'),
                                     cheats_dir=os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'azahar-cheats'),
                                     user_home=getattr(decky, 'DECKY_USER_HOME', None))
        self._azahar_debug = AzaharDebugger(self._azahar)
        # Code-region cheat writes go through the GDB stub when connected (JIT flush).
        self._azahar.set_code_writer(self._azahar_debug.write_code)
        # Enabled 3DS cheats apply whenever their game runs, with the panel closed too.
        self._azahar.start_background()
        # RPCS3 (PS3): big-endian Find on the shared engine, saved values, PowerPC code view and RPCS3 patches.
        self._rpcs3 = Rpcs3Service(settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._rpcs3_debug = Rpcs3Debugger(self._rpcs3, settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._rpcs3.start_background()
        self._ppsspp = PpssppService(settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._ppsspp_debug = PspDebugger(self._ppsspp, settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._ppsspp.start_background()
        # RMG (N64, mupen64plus): Find / Keep / Memory / saved values on N64 RAM (alpha.29; no debugger yet).
        self._rmg = RmgService(settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._rmg.start_background()
        # Cemu (Wii U, alpha.58): big-endian Find / Keep / Memory / saved values on any Cemu build, no setting.
        self._cemu = CemuService(settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._cemu.start_background()
        # Dolphin (GameCube / Wii, alpha.67): big-endian Find / Keep / Memory / saved values, no Dolphin setting.
        self._dolphin = DolphinService(settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._dolphin.start_background()
        # N64 watchpoints (alpha.38): RegLatch hardware watches on RMG's memory, sharing the host debugger's lock
        self._n64_watch = N64Watch(self._rmg, self._host_debug, self._host_debug_lock)
        # Wii U Debug (alpha.62): RegLatch watch on Cemu's memory + the recompiler's own jump table
        # PS2 Debug like Wii U / GameCube / PS3 (alpha.71): keep-playing watch with exact writers, Code, Patches
        self._ps2_debug = Ps2Debug(self._pcsx2, self._host_debug, self._host_debug_lock,
                                   settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._dolphin_debug = DolphinDebug(self._dolphin, self._host_debug, self._host_debug_lock,
                                           settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._cemu_debug = CemuDebug(self._cemu, self._host_debug, self._host_debug_lock,
                                     settings_dir=decky.DECKY_PLUGIN_SETTINGS_DIR)
        # N64 live edits / patches in RMG's Dynamic Recompiler (alpha.43): through mupen64plus's cheat engine
        self._n64_live = N64Live(self._rmg, self._host_debug, self._host_debug_lock)
        if self._host_debug is not self._plus:
            self._n64_live.start()

        # Shared adapter contracts layered over the existing working engines.
        # Legacy RPC routes remain unchanged for the Decky frontend.
        self._targets = TargetRegistry()
        self._native_target = NativeAdapter(Memscan, self.malory_request,
                                            is_selectable_executable, process_start)
        self._native_target.snapshot_dir = decky.DECKY_PLUGIN_SETTINGS_DIR
        self._targets.register('native', scan=self._native_target.request,
                               debug=self._native_debug_backend, memory=self._native_memory_backend,
                               pointers=self._native_pointer_backend)
        self._targets.register('mgba', scan=self._mgba_backend, debug=self._mgba_debug_backend)
        self._targets.register('vbam', scan=self._vbam_backend, debug=self._vbam_debug_backend)
        self._targets.register('melonds', scan=self._melonds_backend, debug=self._melonds_debug_backend)
        self._targets.register('duckstation', scan=self._duckstation_backend,
                               debug=self._duckstation_debug_backend)
        self._targets.register('pcsx2', scan=self._pcsx2_backend, debug=self._pcsx2_debug_backend)
        self._targets.register('xemu', scan=self._xemu_backend)
        self._targets.register('mesen-nes', scan=self._mesen_nes_backend, debug=self._mesen_debug_backend)
        # RetroArch Debug (alpha.42): RegLatch watches + per-core profiles, sharing the host debugger's lock
        self._retroarch_debug = RetroDebug(self._retroarch, self._host_debug, self._host_debug_lock,
                                           decky.DECKY_PLUGIN_SETTINGS_DIR)
        self._targets.register('retroarch', scan=self._retroarch_backend, debug=self._retroarch_debug.request)
        self._targets.register('eden', scan=self._eden_backend,
                               debug=self._eden_guest_backend, memory=self._eden_memory_backend)
        self._targets.register('azahar', scan=self._azahar_backend,
                               debug=self._azahar_debug_backend, memory=self._azahar_memory_backend,
                               pointers=self._azahar_backend)
        self._targets.register('rpcs3', scan=self._rpcs3_backend, debug=self._rpcs3_debug_backend,
                               memory=self._rpcs3_memory_backend)
        self._targets.register('ppsspp', scan=self._ppsspp_backend, debug=self._ppsspp_debug_backend,
                               memory=self._ppsspp_memory_backend)
        self._targets.register('rmg', scan=self._rmg_backend, memory=self._rmg_memory_backend)
        self._targets.register('cemu', scan=self._cemu_backend, memory=self._cemu_memory_backend)
        self._targets.register('dolphin', scan=self._dolphin_backend, memory=self._dolphin_memory_backend)

    async def _cemu_backend(self, action: str, args: dict):
        return await thread_handler(self._cemu, action, args)

    async def _cemu_memory_backend(self, action: str, args: dict):
        return await self._cemu_backend('browser-' + action, args)

    async def _dolphin_backend(self, action: str, args: dict):
        return await thread_handler(self._dolphin, action, args)

    async def _dolphin_memory_backend(self, action: str, args: dict):
        return await self._dolphin_backend('browser-' + action, args)

    async def malory_dolphin(self, action: str, args: dict):
        if isinstance(action, str) and (action.startswith(('watch_', 'code_')) or action == 'disassemble'):
            if self._host_debug is self._plus and action.startswith('watch_'):
                return {'ok': False, 'error': 'RegLatch (bin/reglatch) is missing; reinstall Malory for GameCube / Wii Debug.'}
            name = action.split('_', 1)[1] if action.startswith(('watch_', 'code_')) else action
            return await self._dolphin_debug.request(name, args if isinstance(args, dict) else {})
        return await self._targets.call('dolphin', 'scan', action, args)

    async def malory_cemu(self, action: str, args: dict):
        if isinstance(action, str) and (action.startswith(('watch_', 'code_')) or action == 'disassemble'):
            if self._host_debug is self._plus and action.startswith('watch_'):
                return {'ok': False, 'error': 'RegLatch (bin/reglatch) is missing; reinstall Malory for Wii U Debug.'}
            name = action.split('_', 1)[1] if action.startswith(('watch_', 'code_')) else action
            return await self._cemu_debug.request(name, args if isinstance(args, dict) else {})
        return await self._targets.call('cemu', 'scan', action, args)

    async def _rmg_backend(self, action: str, args: dict):
        return await thread_handler(self._rmg, action, args)

    async def _rmg_memory_backend(self, action: str, args: dict):
        return await self._rmg_backend('browser-' + action, args)

    async def malory_rmg(self, action: str, args: dict):
        if isinstance(action, str) and action.startswith('watch_'):          # alpha.38: N64 watchpoints
            if self._host_debug is self._plus:
                return {'ok': False, 'error': 'RegLatch (bin/reglatch) is missing; reinstall Malory for N64 watches.'}
            return await self._n64_watch.request(action[len('watch_'):], args if isinstance(args, dict) else {})
        if action in N64_LIVE_ACTIONS and self._host_debug is not self._plus:
            return await self._n64_live.request(action, args if isinstance(args, dict) else {})
        return await self._targets.call('rmg', 'scan', action, args)

    async def _rpcs3_backend(self, action: str, args: dict):
        return await thread_handler(self._rpcs3, action, args)

    async def _rpcs3_debug_backend(self, action: str, args: dict):
        return await thread_handler(self._rpcs3_debug, action, args)

    async def _rpcs3_memory_backend(self, action: str, args: dict):
        return await self._rpcs3_backend('browser-' + action, args)

    async def _ppsspp_backend(self, action: str, args: dict):
        return await thread_handler(self._ppsspp, action, args)

    async def _ppsspp_debug_backend(self, action: str, args: dict):
        return await thread_handler(self._ppsspp_debug, action, args)

    async def _ppsspp_memory_backend(self, action: str, args: dict):
        return await self._ppsspp_backend('browser-' + action, args)

    async def malory_ppsspp(self, action: str, args: dict):
        return await self._targets.call('ppsspp', 'scan', action, args)

    async def malory_ppsspp_debug(self, action: str, args: dict):
        return await self._targets.call('ppsspp', 'debug', action, args)

    async def malory_rpcs3(self, action: str, args: dict):
        return await self._targets.call('rpcs3', 'scan', action, args)

    async def malory_rpcs3_debug(self, action: str, args: dict):
        return await self._targets.call('rpcs3', 'debug', action, args)

    VALUE_TARGETS = ('native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'eden', 'xemu', 'retroarch')

    async def malory_values(self, target: str, action: str, args: dict):
        """Freeze / saved values (0.9.4-alpha.73) for PC, GBA, DS, PS1, PS2 and Switch: the same calls the PS3 / PSP /
        N64 / 3DS backends answer, so every Find and Library menu works the same way."""
        if target not in self.VALUE_TARGETS:
            return {'ok': False, 'error': f'{target} keeps values in its own backend'}
        return await self._values.request(target, action, args)

    def _value_pid(self, target):
        if target == 'native':
            identity = getattr(self._native_target, 'identity', None)
            return int(identity['pid']) if identity else 0
        session = getattr(self._targets, '_sessions', {}).get(target) or {}
        return int(session.get('pid') or 0)

    async def _value_write(self, target, pid, address, type_code, value):
        from malory_values import encode
        data = encode(value, type_code)
        if target == 'native':
            from malory_mgba_direct import write_process
            await asyncio.to_thread(write_process, pid, int(address, 16), data)
            return
        if target == 'eden':
            got = await self._eden_backend('browser-read', {'address': address, 'length': len(data)})
            if not got.get('ok'):
                raise ValueError(got.get('error') or 'Eden read failed')
            current = bytes((got.get('result') or {}).get('bytes') or [])
            if current == data:
                return
            done = await self._eden_backend('browser-write', {'address': address, 'expected_hex': current.hex(),
                                                              'new_hex': data.hex(),
                                                              'starttime': got['result'].get('starttime'),
                                                              'game': got['result'].get('game')})
            if not done.get('ok'):
                raise ValueError(done.get('error') or 'Eden write failed')
            return
        backend = getattr(self, {'mgba': '_mgba', 'vbam': '_vbam', 'melonds': '_melonds',
                                 'duckstation': '_duckstation', 'pcsx2': '_pcsx2', 'xemu': '_xemu',
                                 'retroarch': '_retroarch'}[target])
        reply = await asyncio.to_thread(backend.request, 'poke', {'address': address, 'bits': len(data) * 8,
                                                                  'value': int.from_bytes(data, 'little')})
        if not reply.get('ok'):
            raise ValueError(reply.get('error') or 'write failed')

    async def malory_pc_pointers(self, action: str, args: dict):
        """Library > Pointers for the PC game bound in Find (0.9.4-alpha.72): pointer engine v3 with a candidates
        file per game, a restart filter, and saved chains."""
        args = args if isinstance(args, dict) else {}
        identity = getattr(self._native_target, 'identity', None)
        if not identity:
            return {'ok': False, 'error': 'Bind the PC game in Find first.'}
        appid = identity['appid']
        store = os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'pointer_candidates', f'{int(appid)}.json')
        try:
            if action == 'saved':
                return self._pointer_library.load(appid)
            if action == 'save':
                return self._pointer_library.save(appid, args.get('chains') or [])
            await self._native_target.bridge_bound()
        except (ValueError, TypeError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
        if action == 'scan':
            return await self.malory_request('pointer_chain_start', {
                'address': args.get('address'), 'max_depth': args.get('max_depth'), 'max_offset': args.get('max_offset'),
                'budget_mb': args.get('budget_mb'), 'pointer_size': args.get('pointer_size') or 0, 'save_to': store})
        if action in ('status', 'cancel'):
            return await self.malory_request('pointer_chain_' + action, {})
        if action == 'candidates':
            return await self.malory_request('pointer_chain_candidates', {'path': store, 'max_results': 200})
        if action == 'filter':
            return await self.malory_request('pointer_chain_filter', {'path': store, 'address': args.get('address'),
                                                                      'max_results': 200})
        if action == 'verify':
            return await self.malory_request('pointer_chain_verify', {'chains': args.get('chains') or [],
                                                                      'expect': args.get('expect') or ''})
        return {'ok': False, 'error': f'Unknown pointer action {action!r}'}

    async def malory_pc_debug(self, action: str, args: dict):
        """PC Debug on the shared Watch / Code / Patches layout (0.9.4-alpha.70), for the game bound in Find."""
        if getattr(self, '_pc_debug', None) is None:
            from malory_pc_debug import PcDebug
            self._pc_debug = PcDebug(self)
            self._pc_debug_lock = asyncio.Lock()
        async with self._pc_debug_lock:
            return await self._pc_debug.request(action, args if isinstance(args, dict) else {})

    async def malory_target(self, action: str, args: dict):
        """Shared adapter API for future frontends; no automatic process switch."""
        args = args if isinstance(args, dict) else {}
        if action == 'catalog':
            return {'ok': True, 'result': self._targets.catalog()}
        key = args.get('target')
        if not isinstance(key, str):
            return {'ok': False, 'error': 'Select a target adapter'}
        if action == 'discovery-report':
            from malory_process_finder import discovery_report
            return {'ok': True, 'result': await asyncio.to_thread(discovery_report, args.get('appid', 0))}
        if action == 'discover':
            # Listing processes is read-only and intentionally does not bind,
            # attach or invalidate an existing game's candidates.
            return await self._targets.discover(key, args.get('appid'))
        if action == 'bind':
            async def reset_debugger():
                if key in self._gba_debug:
                    debugger = self._gba_debug[key]
                    await asyncio.to_thread(debugger.close)
            async def finish_debugger(reply):
                if key in ('duckstation', 'pcsx2'):
                    bound = reply.get('result') if reply.get('ok') else None
                    debugger = self._gba_debug[key]
                    if bound and bound.get('game_identity'):
                        await asyncio.to_thread(debugger.set_owner, bound['pid'], bound['starttime'], bound['game_identity'])
                    else:
                        await asyncio.to_thread(debugger.forget_patches)
            return await self._targets.bind(key, args.get('pid'),
                                            {'appid': args.get('appid')} if key == 'native' else
                                            ({'expected_code': args['expected_code']} if 'expected_code' in args else None),
                                            before_bind=reset_debugger, after_bind=finish_debugger)
        if action == 'release':
            if key == 'native':
                import malory_scan_trace
                malory_scan_trace.trace('session-dropped', by='frontend release (Steam game changed or rebind)')
            released = await self._targets.release(key, args.get('token'))
            if released.get('ok') and key == 'native' and getattr(self._native_target, 'engine', None):
                self._native_target._drop_engine()
            if released.get('ok') and key in self._gba_debug:
                await asyncio.to_thread(self._gba_debug[key].close)
            return released
        if action == 'request':
            return await self._targets.call(key, args.get('channel'), args.get('command'),
                                            args.get('params'), token=args.get('token'),
                                            require_session=True, unified=True)
        return {'ok': False, 'error': 'Unsupported unified target action'}

    async def _eden_backend(self, action: str, args: dict):
        return await thread_handler(self._eden, action, args)

    async def _native_memory_backend(self, action: str, args: dict):
        return await self.malory_memory_browser(action, args)

    async def _native_debug_backend(self, action: str, args: dict):
        # Never allow a generic debugger request to change its own bound
        # target. Selection is exclusively a top-level token-rotating bind.
        supported = {
            'debug_attach', 'debug_detach', 'debug_pause', 'debug_continue',
            'debug_step', 'debug_step_over', 'debug_regs', 'debug_poll',
            'debug_events', 'debug_state', 'watch_set', 'watch_remove',
            'break_set', 'break_remove', 'disasm', 'disasm_bytes',
            'disasm_before', 'code_patch_apply', 'code_patch_restore',
            'code_instruction_preview', 'code_instruction_patch', 'code_cave_apply',
        }
        if action not in supported:
            return {'ok': False, 'error': 'Unsupported bound native debugger command'}
        try:
            await self._native_target.bridge_bound()
        except (ValueError, TypeError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
        return await self.malory_request(action, args)

    async def _native_pointer_backend(self, action: str, args: dict):
        suffix = action.removeprefix('pointer-')
        names = {'scan': 'pointer_chain_start', 'status': 'pointer_chain_status',
                 'cancel': 'pointer_chain_cancel', 'verify': 'pointer_chain_verify'}
        if suffix not in names:
            return {'ok': False, 'error': 'Unsupported native pointer operation'}
        try:
            await self._native_target.bridge_bound()
        except (ValueError, TypeError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
        return await self.malory_request(names[suffix], args)

    async def _eden_memory_backend(self, action: str, args: dict):
        return await self._eden_backend('browser-' + action, args)

    async def _mgba_backend(self, action: str, args: dict):
        return await thread_handler(self._mgba, action, args)

    async def _vbam_backend(self, action: str, args: dict):
        return await thread_handler(self._vbam, action, args)

    async def _melonds_backend(self, action: str, args: dict):
        return await thread_handler(self._melonds, action, args)

    async def _duckstation_backend(self, action: str, args: dict):
        return await thread_handler(self._duckstation, action, args)

    async def _pcsx2_backend(self, action: str, args: dict):
        return await thread_handler(self._pcsx2, action, args)

    async def _mesen_debug_backend(self, action: str, args: dict):
        return await thread_handler(self._mesen_debug, action, args)

    async def _mesen_nes_backend(self, action: str, args: dict):
        return await thread_handler(self._mesen_nes, action, args)

    async def _retroarch_backend(self, action: str, args: dict):
        return await thread_handler(self._retroarch, action, args)

    RETROARCH_DIRECT = ('browser-read', 'browser-write')

    async def malory_retroarch(self, action: str, args: dict):
        """Inspect for the RetroArch game bound in Find (0.9.5-alpha.41)."""
        if action not in self.RETROARCH_DIRECT:
            return {'ok': False, 'error': 'Unsupported RetroArch action'}
        return await self._retroarch_backend(action, args if isinstance(args, dict) else {})

    async def _xemu_backend(self, action: str, args: dict):
        return await thread_handler(self._xemu, action, args)

    async def _pcsx2_debug_backend(self, action: str, args: dict):
        """PS2 debugger only for the PCSX2 process and game chosen in Find (no emulator GDB port involved)."""
        debugger = self._gba_debug['pcsx2']
        pid, original = args.get('__bound_pid'), args.get('__bound_game')
        selected = self._pcsx2.selected
        if type(pid) is not int or not isinstance(selected, tuple) or selected[0] != pid:
            await asyncio.to_thread(debugger.close)
            await asyncio.to_thread(debugger.forget_patches)
            return {'ok': False, 'error': 'PCSX2 process selection changed. Bind the game again in Find.'}
        params = {k: v for k, v in args.items() if not k.startswith('__bound_')}
        if action in ('disconnect', 'status', 'probe'):
            if action == 'probe':
                params['pid'] = pid
            return await thread_handler(debugger, action, params)
        current = await thread_handler(self._pcsx2, 'status', {})
        identity = TargetRegistry._gba_identity(current)
        if not isinstance(original, (tuple, list)) or len(original) != 2:
            if identity is None:
                return {'ok': False, 'error': 'PS2 game not identified. Start the game (PINE on) and Bind again in Find.'}
            if not await self._targets.adopt_gba_identity('pcsx2', pid, identity):
                return {'ok': False, 'error': 'PCSX2 game changed while identifying it. Bind again in Find.'}
            original = identity
        if identity is None or not same_ps1_game(identity, original):
            await asyncio.to_thread(debugger.close)
            await asyncio.to_thread(debugger.forget_patches)
            return {'ok': False, 'error': 'PS2 game changed or could not be verified. Bind again in Find.'}
        if action == 'memory_read':
            from malory_pcsx2 import inspect_ee
            return await asyncio.to_thread(inspect_ee, pid, identity[1], params)
        await asyncio.to_thread(debugger.set_owner, pid, args.get('__bound_starttime'), original)
        if action == 'connect':
            params['pid'] = pid
        if action == 'patch_export' or action.startswith('library_'):
            params['game_code'], params['game'] = identity[1], identity[0]
            params['game_version'] = str(((current or {}).get('result') or {}).get('rom_version') or '') \
                if isinstance(current, dict) else ''
        return await thread_handler(debugger, action, params)

    async def _melonds_debug_backend(self, action: str, args: dict):
        # The melonDS router validates bound PID, ROM identity, and GDB-port ownership.
        if action.startswith('library_') and isinstance(args.get('__bound_game'), (list, tuple)) and len(args['__bound_game']) == 2:
            args = {**args, 'game': args['__bound_game'][0], 'game_code': args['__bound_game'][1]}
            if action == 'library_save':
                current = await thread_handler(self._melonds, 'status', {})
                args['game_version'] = (((current or {}).get('result') or {}).get('rom_version') or ''
                                        if isinstance(current, dict) else '')
        return await asyncio.to_thread(self._gba_debug['melonds'].request, action, args)

    async def _duckstation_debug_backend(self, action: str, args: dict):
        """Permit PS1 GDB only for the game/PID chosen in the common Find view."""
        debugger = self._gba_debug['duckstation']
        pid, original = args.get('__bound_pid'), args.get('__bound_game')
        selected = self._duckstation.selected
        if type(pid) is not int or not isinstance(selected, tuple) or selected[0] != pid:
            await asyncio.to_thread(debugger.close)
            await asyncio.to_thread(debugger.forget_patches)
            return {'ok': False, 'error': 'DuckStation process selection changed. Bind the game again in Find.'}
        if action == 'disconnect':
            return await thread_handler(debugger, action, {})
        current = await thread_handler(self._duckstation, 'status', {})
        identity = TargetRegistry._gba_identity(current)
        if not isinstance(original, (tuple, list)) or len(original) != 2:
            if identity is None:
                return {'ok': False, 'error': 'PS1 game not identified. Start the game and Bind again in Find.'}
            if not await self._targets.adopt_gba_identity('duckstation', pid, identity):
                return {'ok': False, 'error': 'DuckStation game changed while identifying it. Bind again in Find.'}
            original = identity
        if not same_ps1_game(identity, original):
            await asyncio.to_thread(debugger.close)
            await asyncio.to_thread(debugger.forget_patches)
            return {'ok': False, 'error': 'PS1 game changed or could not be verified. Bind again in Find.'}
        if identity is None:
            identity = tuple(original)
        if hasattr(debugger, 'set_owner'):
            await asyncio.to_thread(debugger.set_owner, pid, args.get('__bound_starttime'), original)
        params = {k: v for k, v in args.items() if not k.startswith('__bound_')}
        if action == 'connect':
            try:
                port = int(params.get('port') or debugger.port)
            except (TypeError, ValueError):
                return {'ok': False, 'error': 'Invalid DuckStation GDB port'}
            if not gba_stub_owned_by(pid, port):
                return {'ok': False, 'error': f'GDB port {port} is not owned by selected DuckStation PID {pid}. Enable its GDB server in Advanced settings.'}
        if action == 'patch_export' or action.startswith('library_'):
            params['game_code'], params['game'] = identity[1], identity[0]
            params['game_version'] = str(((current or {}).get('result') or {}).get('rom_version') or '') \
                if isinstance(current, dict) else ''
        return await thread_handler(debugger, action, params)

    async def _mgba_debug_backend(self, action: str, args: dict):
        return await self._gba_debug_backend('mgba', action, args)

    async def _vbam_debug_backend(self, action: str, args: dict):
        return await self._gba_debug_backend('vbam', action, args)

    async def _gba_debug_backend(self, key: str, action: str, args: dict):
        """Bind GDB to the *same* process and ROM as the shared scanner.

        The token/PID start time have already been validated by TargetRegistry.
        GDB itself uses a localhost port, so also confirm its listener belongs
        to that emulator PID before connecting, not another running emulator.
        """
        source = self._mgba if key == 'mgba' else self._vbam
        debugger = self._gba_debug[key]
        pid = args.get('__bound_pid')
        initial = args.get('__bound_game')
        selected = source.selected_mgba
        if type(pid) is not int or not isinstance(selected, tuple) or selected[0] != pid:
            return {'ok': False, 'error': 'GBA process selection changed. Bind the emulator again in Find.'}
        if action == 'disconnect':
            return await thread_handler(debugger, action, {})
        current = await thread_handler(source, 'status', {})
        identity = TargetRegistry._gba_identity(current)
        if not isinstance(initial, (tuple, list)) or len(initial) != 2:
            # ROM mapping may not have been ready when Find bound this PID.
            # Pin only a verified identity to that *same* existing session.
            if identity is None:
                reason = (current or {}).get('error') if isinstance(current, dict) else None
                return {'ok': False, 'error': 'The loaded GBA ROM could not be identified'
                        + (f' ({reason})' if reason else '') + '. Start the game and Bind again.'}
            if not await self._targets.adopt_gba_identity(key, pid, identity):
                return {'ok': False, 'error': 'The GBA binding changed while identifying its ROM. Bind again in Find.'}
            initial = identity
        if identity != tuple(initial):
            await asyncio.to_thread(debugger.close)
            return {'ok': False, 'error': 'The GBA game changed or could not be verified. Bind the game again in Find.'}
        params = {k: v for k, v in args.items() if not k.startswith('__bound_')}
        if action == 'connect':
            try:
                port = int(params.get('port') or debugger.port)
            except (TypeError, ValueError):
                return {'ok': False, 'error': 'Invalid GBA GDB port'}
            params['pid'] = pid        # lets the VBA-M backend check the executable BEFORE any packet is sent
            native = key == 'vbam' and params.get('mode', 'native') == 'native'
            if not native and not gba_stub_owned_by(pid, port):
                return {'ok': False, 'error': f'GDB port {port} is not owned by the selected {key} process (PID {pid}). Enable the GDB server in that emulator.'}
        if action == 'patch_export' or action.startswith('library_'):
            params['game_code'], params['game'] = identity[1], identity[0]
            params['game_version'] = str(((current or {}).get('result') or {}).get('rom_version') or '') \
                if isinstance(current, dict) else ''
        return await thread_handler(debugger, action, params)

    async def _azahar_backend(self, action: str, args: dict):
        return await thread_handler(self._azahar, action, args)

    async def _azahar_memory_backend(self, action: str, args: dict):
        return await self._azahar_backend('browser-' + action, args)

    async def _azahar_debug_backend(self, action: str, args: dict):
        return await thread_handler(self._azahar_debug, action, args)

    async def malory_eden(self, action: str, args: dict):
        # Eden's independent physical-backing scan session never touches PC or GBA scans.
        return await self._targets.call('eden', 'scan', action, args)

    async def malory_memory_browser(self, action: str, args: dict):
        # Independent read/write browser: no scanner reset, ptrace attach or
        # implicit write. The browser validates the selected process, mapping,
        # expected original bytes and readback before reporting a patch.
        return await asyncio.to_thread(self._memory_browser.request, action, args)

    async def malory_memory_bookmarks(self, action: str, appid: int, bookmarks=None):
        return await asyncio.to_thread(self._memory_bookmarks.request, action, appid, bookmarks)

    async def malory_eden_guest(self, action: str, args: dict):
        return await self._targets.call('eden', 'debug', action, args)

    async def _eden_guest_backend(self, action: str, args: dict):
        # Guest AArch64 GDB protocol never changes the host scanner or ptrace helper.
        if action in ('connect', 'trace_start', 'patch_preview', 'patch_apply', 'patch_restore'):
            host = await self._host_debug.request('debug_state', {})
            if host.get('ok') and (host.get('result') or {}).get('pid'):
                return {'ok': False, 'error': 'Detach the host x86 debugger before connecting Eden guest ARM64.'}
        reply = await asyncio.to_thread(self._eden_guest.request, action, args)
        if action == 'status' and reply.get('ok') and isinstance(reply.get('result'), dict):
            reply['result']['bridge_notice'] = self._eden_gdb_bridge.notice
        return reply

    async def malory_library(self, action: str, args: dict):
        """Unified Library: overview of everything saved on every platform, delete, one export bundle."""
        args = args if isinstance(args, dict) else {}

        def view():
            return library_all.overview(self._code_patches, self._arm64_patches, self._cheat_titles,
                                        os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'malory-pointer-library.json'),
                                        ps3_dir=decky.DECKY_PLUGIN_SETTINGS_DIR,
                                        pc_dir=os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'pc-patches'))

        def pc_store():
            if getattr(self, '_pc_patches', None) is None:
                from malory_pc_patch_library import PcPatchLibrary
                self._pc_patches = PcPatchLibrary(decky.DECKY_PLUGIN_SETTINGS_DIR,
                                                  user_home=getattr(decky, 'DECKY_USER_HOME', None))
            return self._pc_patches

        def pcsx2_item(platform, key, ident):
            """True for a PS2 patch saved by PS2 Debug (pcsx2-patches/<SERIAL>_<CRC>.json), not an older code patch."""
            if platform != 'ps2' or not re.fullmatch(r'[A-Z0-9_-]{1,40}', key):
                return False
            try:
                with open(os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'pcsx2-patches', key + '.json'), encoding='utf-8') as f:
                    return any(isinstance(r, dict) and r.get('id') == ident for r in json.load(f))
            except (OSError, ValueError):
                return False

        async def other(platform, kind, action, key, ident, name=None):
            """PC / PS3 / PSP items. Values: Malory's own store (no game needed). PS3 / PSP patches: through their
            debugger, so RPCS3's patch files / PPSSPP's cheat file change too (needs that game running)."""
            if platform == 'pc':
                reply = await asyncio.to_thread(pc_store().request, action, {'appid': key, 'id': ident, 'name': name})
            elif kind == 'values':
                service = getattr(self, {'ps3': '_rpcs3', 'psp': '_ppsspp', 'wiiu': '_cemu',
                                         'gc': '_dolphin'}.get(platform, '_rmg'))
                reply = await asyncio.to_thread(service.request, 'cheat_' + action,
                                                {'serial': key, 'id': ident, 'name': name})
            elif platform == 'n64':           # N64 patches (alpha.41): Malory's own store, no game needed; alpha.43:
                reply = await self._n64_live.request('patch_' + action,     # its RMG cheat follows if running
                                                     {'serial': key, 'id': ident, 'name': name})
            elif platform == 'ps2':           # alpha.71: PCSX2 patches go through PS2 Debug (PCSX2's .pnach too)
                status = await self._ps2_debug.request('patch_list', {})
                if not (status.get('ok') and status['result'].get('exe_hash') == key):
                    return {'ok': False, 'error': f'Start this game in PCSX2 to {action} its patch here: PCSX2\'s own '
                                                  'patch file changes too. (Or use Debug › Patches.)'}
                reply = await self._ps2_debug.request('patch_' + action, {'id': ident, 'name': name})
            elif platform == 'gc' and kind == 'patches':   # alpha.67: Dolphin game patches (GameSettings INI too)
                status = await self._dolphin_debug.request('patch_list', {})
                if not (status.get('ok') and status['result'].get('serial') == key):
                    return {'ok': False, 'error': f'Start this game in Dolphin to {action} its patch here: Dolphin\'s own '
                                                  'game settings change too. (Or use Debug › Patches.)'}
                reply = await self._dolphin_debug.request('patch_' + action, {'id': ident, 'name': name})
            elif platform == 'wiiu':          # alpha.64: Wii U patches go through Wii U Debug (Cemu's graphic pack too)
                status = await self._cemu_debug.request('patch_list', {})
                if not (status.get('ok') and status['result'].get('serial') == key):
                    return {'ok': False, 'error': f'Start this game in Cemu to {action} its patch here: Cemu\'s own '
                                                  'patch pack is changed too. (Or use Debug › Patches.)'}
                reply = await self._cemu_debug.request('patch_' + action, {'id': ident, 'name': name})
            else:
                debugger = self._rpcs3_debug if platform == 'ps3' else self._ppsspp_debug
                status = await asyncio.to_thread(debugger.request, 'patch_list', {})
                running = status.get('ok') and status['result'].get('serial') == key
                if not running:
                    emulator = 'RPCS3' if platform == 'ps3' else 'PPSSPP'
                    return {'ok': False, 'error': f'Start this game in {emulator} to {action} its patch here: '
                                                  f'{emulator}\'s own patch file is changed too. (Or use Debug › Patches.)'}
                reply = await asyncio.to_thread(debugger.request, 'patch_' + action, {'id': ident, 'name': name})
            if not reply.get('ok'):
                return reply
            out = await asyncio.to_thread(view)
            out['note'] = (reply.get('result') or {}).get('note', '')
            return {'ok': True, 'result': out}
        try:
            if action == 'overview':
                return {'ok': True, 'result': await asyncio.to_thread(view)}
            if action == 'delete':
                platform, key, ident = args.get('platform'), str(args.get('key') or ''), str(args.get('id') or '')
                if pcsx2_item(platform, key, ident):
                    return await other(platform, args.get('kind'), 'delete', key, ident)
                if platform in ('gba', 'ds', 'ps1', 'ps2', 'nes'):
                    await asyncio.to_thread(self._code_patches.delete, platform, key, ident)
                elif platform == 'switch':
                    async with self._arm64_patch_lock:
                        await asyncio.to_thread(self._arm64_patches.delete, ident)
                elif platform == '3ds':
                    await asyncio.to_thread(self._cheat_titles.remove, key, ident)
                elif platform in ('pc', 'ps3', 'psp', 'n64', 'wiiu', 'gc'):
                    return await other(platform, args.get('kind'), 'delete', key, ident)
                else:
                    return {'ok': False, 'error': 'Delete these in their own Library page'}
                return {'ok': True, 'result': await asyncio.to_thread(view)}
            if action == 'rename':
                platform, key, ident = args.get('platform'), str(args.get('key') or ''), str(args.get('id') or '')
                name = args.get('name')
                if pcsx2_item(platform, key, ident):
                    return await other(platform, args.get('kind'), 'rename', key, ident, name)
                if platform in ('gba', 'ds', 'ps1', 'ps2', 'nes'):
                    await asyncio.to_thread(self._code_patches.rename, platform, key, ident, name)
                elif platform == 'switch':
                    async with self._arm64_patch_lock:
                        await asyncio.to_thread(self._arm64_patches.rename, ident, name)
                elif platform == '3ds':
                    await asyncio.to_thread(self._cheat_titles.rename, key, ident, name)
                elif platform in ('pc', 'ps3', 'psp', 'n64', 'wiiu', 'gc'):
                    return await other(platform, args.get('kind'), 'rename', key, ident, name)
                else:
                    return {'ok': False, 'error': 'These items have no names to change'}
                return {'ok': True, 'result': await asyncio.to_thread(view)}
            if action == 'export':
                data = await asyncio.to_thread(library_all.backup_snapshot,
                    self._code_patches, self._arm64_patches, self._cheat_titles,
                    os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'malory-pointer-library.json'),
                    decky.DECKY_PLUGIN_SETTINGS_DIR)
                if not data['groups']:
                    return {'ok': False, 'error': 'Nothing saved yet'}
                folder = os.path.join(decky.DECKY_PLUGIN_SETTINGS_DIR, 'exports')
                return {'ok': True, 'result': await asyncio.to_thread(library_all.export_bundle, folder, data)}
        except (PatchLibraryError, Arm64PatchLibraryError, ValueError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
        return {'ok': False, 'error': 'Unknown Library action'}

    async def malory_arm64_patches(self, action: str, args: dict):
        """Persist guest-code patch files, never a host RIP or scan alias.

        Saved patch application is always opt-in. V2 resolves a guest module
        offset before the strict 36-byte code fingerprint check. Legacy v1
        needs an explicitly chosen current guest address.
        """
        args = args if isinstance(args, dict) else {}
        if action not in ('list', 'load', 'profile', 'save', 'apply', 'restore', 'delete'):
            return {'ok': False, 'error': 'Unknown ARM64 patch-library action'}
        try:
            if action == 'list':
                return {'ok': True, 'result': {'patches': await asyncio.to_thread(self._arm64_patches.list),
                                               'directory': str(self._arm64_patches.directory)}}
            if action == 'load':
                return {'ok': True, 'result': await asyncio.to_thread(self._arm64_patches.load, args.get('id'))}
            if action == 'delete':
                # File management works offline and must not pause or attach to
                # Eden. Serialize against saves/applies to avoid racing files.
                async with self._arm64_patch_lock:
                    removed = await asyncio.to_thread(self._arm64_patches.delete, args.get('id'))
                    return {'ok': True, 'result': removed}
            async with self._arm64_patch_lock:
                host = await self._host_debug.request('debug_state', {})
                if host.get('ok') and (host.get('result') or {}).get('pid'):
                    if action == 'profile':
                        return {'ok': True, 'result': {'connected': False, 'program_id': None,
                                'patches': await asyncio.to_thread(self._arm64_patches.list),
                                'notice': 'Detach the host x86 debugger to inspect Switch cheats'}}
                    return {'ok': False, 'error': 'Detach host x86 debugger before changing Eden ARM64 code'}
                status = await asyncio.to_thread(self._eden_guest.request, 'status', {})
                if not status.get('ok') or not (status.get('result') or {}).get('connected'):
                    if action == 'profile':
                        return {'ok': True, 'result': {'connected': False, 'program_id': None,
                                'patches': await asyncio.to_thread(self._arm64_patches.list),
                                'notice': 'Connect Eden guest GDB to see your active game cheats'}}
                    return {'ok': False, 'error': 'Connect Eden guest GDB before accessing active ARM64 code'}
                state = status['result']['state']
                resume = state == 'running'
                if state not in ('running', 'stopped'):
                    return {'ok': False, 'error': 'Guest GDB is not ready: ' + str(state)}
                output = None
                if resume:
                    paused = await asyncio.to_thread(self._eden_guest.request, 'pause', {})
                    if not paused.get('ok'):
                        return {'ok': False, 'error': 'Could not safely pause Eden: ' + str(paused.get('error'))}
                try:
                    if action == 'profile':
                        identity = await asyncio.to_thread(self._eden_guest.request, 'program_identity', {})
                        if not identity.get('ok'):
                            output = {'ok': False, 'error': 'Cannot identify the Switch game: ' + str(identity.get('error'))}
                        else:
                            program_id = identity['result']['program_id']
                            patches = await asyncio.to_thread(self._arm64_patches.list)
                            for patch in patches:
                                if patch['version'] != 2 or patch['program_id'] != program_id:
                                    patch['state'] = 'legacy' if patch['version'] == 1 else 'other_game'
                                    continue
                                address = await asyncio.to_thread(self._eden_guest.request, 'resolve_patch_address', {
                                    'program_id': program_id, 'locator': patch['locator']})
                                if not address.get('ok'):
                                    patch['state'] = 'unavailable'
                                    patch['status_error'] = str(address.get('error'))
                                    continue
                                checked = await asyncio.to_thread(self._eden_guest.request, 'patch_saved_inspect', {
                                    'address': address['result']['address'],
                                    'original_bytes': patch['original_bytes'],
                                    'replacement_bytes': patch['replacement_bytes'],
                                    'context_bytes': patch['context_bytes']})
                                if checked.get('ok'):
                                    patch['state'] = checked['result']['state']
                                    patch['live_address'] = checked['result']['address']
                                    if patch['state'] == 'mismatch':
                                        patch['status_error'] = 'Live code no longer matches this saved patch'
                                else:
                                    patch['state'] = 'unavailable'
                                    patch['status_error'] = str(checked.get('error'))
                            output = {'ok': True, 'result': {
                                'connected': True, 'program_id': program_id, 'patches': patches,
                                'notice': ''}}
                    elif action == 'save':
                        snapshot = await asyncio.to_thread(self._eden_guest.request, 'patch_snapshot',
                                                            {'address': args.get('address')})
                        if not snapshot.get('ok'):
                            output = snapshot
                        else:
                            resolved = await asyncio.to_thread(self._eden_guest.request, 'module_at',
                                                               {'address': snapshot['result']['address']})
                            if not resolved.get('ok'):
                                output = {'ok': False, 'error': 'Portable patch not saved: ' + str(resolved.get('error'))}
                            else:
                                snapshot['result'].update(resolved['result'])
                                from malory_game_identity import eden_game_label
                                game, version = await eden_game_label(getattr(self, '_eden_backend', None),
                                                                      args.get('game'),
                                                                      snapshot['result'].get('program_id'))
                                saved = await asyncio.to_thread(self._arm64_patches.save,
                                                                args.get('name'), game, snapshot['result'],
                                                                version)
                                output = {'ok': True, 'result': saved}
                    else:
                        patch = await asyncio.to_thread(self._arm64_patches.load, args.get('id'))
                        override = args.get('address')
                        if override is not None and (not isinstance(override, str) or
                                                     (override and not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', override))):
                            output = {'ok': False, 'error': 'Invalid manual guest instruction address'}
                        elif override:
                            # Manual target remains subject to the fingerprint check.
                            address = override
                        elif patch['version'] == 1:
                            output = {'ok': False, 'error': 'Legacy v1 patch: enter the current ARM64 code address manually. Resave to make it relocatable.'}
                        else:
                            checked = await asyncio.to_thread(self._eden_guest.request, 'resolve_patch_address', {
                                'program_id': patch['program_id'], 'locator': patch['locator']})
                            if not checked.get('ok'):
                                output = {'ok': False, 'error': 'Could not relocate patch: ' + str(checked.get('error'))}
                            else:
                                address = checked['result']['address']
                        if output is None:
                            command = 'patch_saved_apply' if action == 'apply' else 'patch_saved_restore'
                            result = await asyncio.to_thread(self._eden_guest.request, command, {
                                'address': address,
                                'original_bytes': patch['original_bytes'],
                                'replacement_bytes': patch['replacement_bytes'],
                                'context_bytes': patch['context_bytes']})
                            output = {'ok': result.get('ok', False), 'result': {'patch': patch, 'write': result.get('result')},
                                      'error': result.get('error')}
                except (Arm64PatchLibraryError, ValueError, OSError) as exc:
                    output = {'ok': False, 'error': str(exc)}
                finally:
                    if resume:
                        continued = await asyncio.to_thread(self._eden_guest.request, 'continue', {})
                        if not continued.get('ok'):
                            output = {'ok': False, 'error': 'WARNING: Eden may still be paused: ' +
                                      str(continued.get('error'))}
                return output
        except (Arm64PatchLibraryError, ValueError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}

    async def malory_eden_native_arm64(self, action: str, args: dict):
        # Independent of Eden's GDB stub. Rejects unverified guest aliases;
        # memory inspection and patch recipes do not attach/stop the guest.
        return await asyncio.to_thread(self._eden_native_arm64.request, action, args)

    async def malory_eden_native_trace(self, action: str, args: dict):
        # Bounded host hardware watchpoints. Captures x86 RIP only: guest ARM64
        # PC is unavailable without an independently verified JIT bridge.
        return await self._eden_native_trace.request(action, args if isinstance(args, dict) else {})

    async def malory_eden_hit_action(self, action: str, address: str):
        """Freeze a verified Eden scan hit using the existing native cheat engine.

        Re-resolve the mapping and process identity for every request. Importantly,
        decoded XOR values are stored as their encoded bytes in the freeze manager.
        We never replay a cheat for a previous process or auto-arm debugging.
        """
        if action not in ('status', 'freeze', 'unfreeze') or not isinstance(address, str) or not re.fullmatch(r'\+0x[0-9a-fA-F]{1,16}', address):
            return {'ok': False, 'error': 'Select a valid Eden result first'}
        async with self._eden_action_lock:
            checked = await asyncio.to_thread(self._eden.request, 'numeric-target', {
                'address': address, 'allow_changed': action != 'freeze'})
            if not checked.get('ok'):
                return checked
            hit = checked['result']['target']
            pid, starttime = hit['pid'], hit['starttime']
            ident = f"eden_{pid}_{starttime}_{int(address[1:],16):X}_{hit['width']}"
            selected = await self._plus.request('session_get', {})
            if not selected.get('ok'):
                return selected
            session = selected.get('result') or {}
            same = session.get('pid') == pid and str(session.get('starttime')) == starttime
            if action != 'freeze' and not same:
                return {'ok': True, 'frozen': False, 'message': 'No freeze active for this Eden process'}
            if action == 'freeze':
                dbg = await self._host_debug.request('debug_state', {})
                if not dbg.get('ok'):
                    return dbg
                if (dbg.get('result') or {}).get('pid'):
                    return {'ok': False, 'error': 'Detach the debugger before freezing Eden memory.'}
                if not same:
                    running = await self._plus.request('freeze_status', {})
                    if not running.get('ok'):
                        return running
                    if (running.get('result') or {}).get('running'):
                        return {'ok': False, 'error': 'Another game has frozen values. Stop those freezes before switching to Eden.'}
                    changed = await self._plus.request('select', {'pid': pid, 'starttime': starttime})
                    if not changed.get('ok'):
                        return {'ok': False, 'error': 'Cannot select Eden for freeze: ' + str(changed.get('error'))}
                    # The helper retains cheat definitions across process selection.
                    # Disarm all old addresses before starting its global ticker.
                    previous = await self._plus.request('cheats', {})
                    if not previous.get('ok'):
                        return previous
                    for entry in previous.get('result') or []:
                        if entry.get('freeze'):
                            disabled = await self._plus.request('cheat_set', {'cheat': {**entry, 'freeze': False}})
                            if not disabled.get('ok'):
                                return disabled
            listed = await self._plus.request('cheats', {})
            if not listed.get('ok'):
                return listed
            entries = listed.get('result') or []
            existing = next((entry for entry in entries if entry.get('id') == ident), None)
            running = await self._plus.request('freeze_status', {})
            if not running.get('ok'):
                return running
            is_frozen = bool(existing and existing.get('freeze') and
                             (running.get('result') or {}).get('running'))
            if action == 'status':
                return {'ok': True, 'frozen': is_frozen,
                        'message': 'Value is frozen' if is_frozen else 'Value is not frozen'}
            if action == 'unfreeze' and not existing:
                return {'ok': True, 'frozen': False, 'message': 'Value is not frozen'}
            kind = {1:'u8', 2:'u16', 4:'u32', 8:'u64'}[hit['width']]
            entry = {'id': ident, 'name': 'Eden ' + address,
                     'address': hit['address'], 'type': kind,
                     'value': hit['raw_value'] if action == 'freeze' else existing['value'],
                     'freeze': action == 'freeze'}
            updated = await self._plus.request('cheat_set', {'cheat': entry})
            if not updated.get('ok'):
                return updated
            if action == 'freeze':
                started = await self._plus.request('freeze_start', {})
                if not started.get('ok'):
                    await self._plus.request('cheat_set', {'cheat': {**entry, 'freeze': False}})
                    return {'ok': False, 'error': 'Cannot start Eden freeze: ' + str(started.get('error'))}
            elif not any(item.get('freeze') and item.get('id') != ident for item in entries):
                await self._plus.request('freeze_stop', {})
            return {'ok': True, 'frozen': action == 'freeze',
                    'message': ('Frozen at ' if action == 'freeze' else 'Unfrozen ') + str(hit['value']) + ' (250 ms refresh)'}

    async def malory_azahar(self, action: str, args: dict):
        # Native scans and discovery run off the Decky event loop.
        return await self._targets.call('azahar', 'scan', action, args)

    async def malory_azahar_debug(self, action: str, args: dict):
        return await self._targets.call('azahar', 'debug', action, args)

    async def malory_vbam(self, action: str, args: dict):
        # Separate emulator session: never mix mGBA and VBA-M scan snapshots.
        return await self._targets.call('vbam', 'scan', action, args)

    async def malory_melonds(self, action: str, args: dict):
        return await self._targets.call('melonds', 'scan', action, args)

    async def malory_duckstation(self, action: str, args: dict):
        return await self._targets.call('duckstation', 'scan', action, args)

    async def malory_pcsx2(self, action: str, args: dict):
        if isinstance(action, str) and (action.startswith(('watch_', 'code_')) or action == 'disassemble'):
            if self._host_debug is self._plus and action.startswith('watch_'):
                return {'ok': False, 'error': 'RegLatch (bin/reglatch) is missing; reinstall Malory for PS2 Debug.'}
            name = action.split('_', 1)[1] if action.startswith(('watch_', 'code_')) else action
            return await self._ps2_debug.request(name, args if isinstance(args, dict) else {})
        return await self._targets.call('pcsx2', 'scan', action, args)

    async def malory_xemu(self, action: str, args: dict):
        return await self._targets.call('xemu', 'scan', action, args)

    async def malory_mgba(self, action: str, args: dict):
        # mGBA RPC and snapshot decoding run off the Decky event loop.
        return await self._targets.call('mgba', 'scan', action, args)

    async def set_render_results_threshold(self, value):
        Memscan.set_render_results_threshold(value)

    async def get_setting(self, key, fallback):
        return self.settings.getSetting(key, fallback)

    async def set_setting(self, key, value):
        self.settings.setSetting(key, value)

    async def version(self):
        return await asyncio.to_thread(Memscan.version)

    async def native_scan_progress(self):
        """Lock-free progress of the PC / shadPS4 engine's first scan (see malory_scan_trace)."""
        import malory_scan_trace
        return malory_scan_trace.snapshot()

    async def native_probe(self, value=''):
        """Memory probe of the bound PC / shadPS4 game (malory_ps4_probe). Read-only; keeps the scan untouched."""
        identity = getattr(self._native_target, 'identity', None)
        if not identity:
            return {'ok': False, 'error': 'Bind a game first'}
        pid = identity['pid']
        if str(process_start(pid)) != identity['starttime']:
            return {'ok': False, 'error': 'The game process exited. Bind it again.'}
        import malory_ps4_probe
        from malory_native_adapter import ENGINE_LIB
        return await asyncio.to_thread(malory_ps4_probe.run_probe, pid, ENGINE_LIB, str(value or ''))

    async def native_scan_cancel(self):
        """Stop a PC engine first scan between regions (the region already inside C finishes first)."""
        import malory_scan_trace
        malory_scan_trace.request_cancel()
        return {'ok': True}

    async def _invalidate_native_unified(self):
        # Original UI's native scanner is still a singleton. Crossing back
        # from the unified API must revoke its process/candidate assumptions.
        if getattr(getattr(self, '_native_target', None), 'identity', None):
            import sys
            import malory_scan_trace
            malory_scan_trace.trace('session-dropped', by=sys._getframe(1).f_code.co_name,
                                    pid=self._native_target.identity['pid'])
        if hasattr(self, '_targets'):
            await self._targets.invalidate('native')
            if getattr(self._native_target, 'engine', None):
                self._native_target._drop_engine()
            self._native_target.identity = None
            self._native_target.scan_mode = None

    async def clear(self):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.clear)

    async def reset_scan(self):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.reset_scan)

    async def get_game_processes(self, appid: int):
        # memscan's own list, plus processes Steam tagged with this game that memscan's launcher match misses.
        reply = await self._targets.discover('native', appid)
        return (reply.get('result') or {}).get('processes', []) if reply.get('ok') else []

    async def process_alive(self, pid: int):
        """True while the selected game process still runs (not exited or a zombie)."""
        return isinstance(pid, int) and pid > 0 and is_selectable_executable(pid)

    async def get_running_executables(self, appid: int):
        return get_running_executables(appid)

    async def select_game_process(self, appid: int, pid: int):
        # This is the ORIGINAL Reroll selector. Only allow a manually chosen
        # deck-owned executable and keep its native scanner session in sync.
        if not is_selectable_executable(pid):
            return None
        identity = getattr(self._native_target, 'identity', None)
        if identity and identity['pid'] == pid and str(process_start(pid)) == identity['starttime']:
            # 0.9.5-alpha.28: the classic panel re-selects its remembered PID every time Malory is opened again.
            # The same live process Find is bound to is not a new selection: keep the binding and its scan.
            rows = await asyncio.to_thread(get_running_executables, identity['appid'])
            return next((row for row in rows if row['PID'] == pid),
                        {'PID': pid, 'AppID': identity['appid'], 'Comm': 'Selected executable'})
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.select_game_process, appid, pid)

    async def auto_select_game_process(self, appid: int):
        async with self._targets._target_locks['native']:
            identity = self._native_target.identity
            # A live Find binding is kept whatever AppID Steam reports now (non-Steam shortcuts and launchers change
            # or drop it); only an exited process lets the legacy auto-select choose again (0.9.5-alpha.20).
            if identity and str(process_start(identity['pid'])) == identity['starttime']:
                appid = identity['appid']
                rows = await asyncio.to_thread(get_running_executables, appid)
                return next((row for row in rows if row['PID'] == identity['pid']),
                            {'PID': identity['pid'], 'AppID': appid, 'Comm': 'Selected executable'})
            if identity:
                import malory_scan_trace
                malory_scan_trace.trace('session-dropped', by='auto_select (process exited)', pid=identity['pid'])
            await self._targets._invalidate_core('native')
            if getattr(self._native_target, 'engine', None):
                self._native_target._drop_engine()
            self._native_target.identity = None
            self._native_target.scan_mode = None
            chosen = await asyncio.to_thread(Memscan.auto_select_game_process, appid)
            return chosen

    async def first_scan(self, appid: int, value: str, value_type: int, option: int):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.first_scan, appid, value, value_type, option)

    async def next_scan(self, value: str):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.next_scan, value)

    async def fuzzy_set_budget(self, mebibytes: int):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.fuzzy_set_budget, mebibytes)

    async def fuzzy_coverage(self, address: str):
        return await asyncio.to_thread(Memscan.fuzzy_coverage, address)

    async def fuzzy_status(self):
        return await asyncio.to_thread(Memscan.fuzzy_status)

    async def fuzzy_first_scan(self, appid: int, value_type: int):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.fuzzy_first_scan, appid, value_type)

    async def fuzzy_apply_range(self, value_range: str):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.fuzzy_apply_range, value_range)

    async def fuzzy_next_scan(self, mode: str):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.fuzzy_next_scan, mode)

    async def undo_scan(self):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.undo_scan)

    async def change_values(self, value: str, indexes: list):
        await self._invalidate_native_unified()
        return await asyncio.to_thread(Memscan.change_values, value, indexes)

    async def refresh_values(self):
        return await asyncio.to_thread(Memscan.refresh_values)

    @staticmethod
    def _address_mapped(pid, address):
        """Prove a scan result address belongs to a candidate game process.

        Uses only /proc maps metadata. Does not attach, stop, or reselect the
        native memscan target (which would invalidate scan candidates).
        """
        try:
            address = int(str(address), 0)
            with open(f'/proc/{int(pid)}/maps', encoding='utf-8') as mappings:
                for line in mappings:
                    rng, perms, *_ = line.split(maxsplit=2)
                    if 'r' not in perms:
                        continue
                    a, b = rng.split('-', 1)
                    if int(a, 16) <= address < int(b, 16):
                        return True
        except (OSError, ValueError, IndexError):
            return False
        return False

    async def malory_resolve_address(self, context: dict):
        """Resolve PID from Kayon's game list and verified memory mappings.

        A native first scan can run without populating Reroll's frontend
        globalState.process. Never auto-select or restart that scan just to
        open the actions menu. If multiple processes map the address, let the
        user choose rather than guessing a PID.
        """
        if not isinstance(context, dict):
            return {'ok':False,'error':'Invalid scan result context'}
        try:
            appid = int(context['appid'])
            index = int(context['index'])
            address = str(context['address'])
            expected = int(address, 0)
            hinted_pid = int(context.get('pid') or 0)
        except (KeyError, TypeError, ValueError):
            return {'ok':False,'error':'Invalid scan address or game ID'}
        if appid <= 0 or index < 0 or expected < 0:
            return {'ok':False,'error':'Invalid scan address or game ID'}
        try:
            results = Memscan.refresh_values()
            rows = results.get('List',[]) if isinstance(results, dict) else []
            if index >= len(rows) or int('0x'+str(rows[index][0]).lower().removeprefix('0x'),16) != expected:
                return {'ok':False,'error':'Scan results changed. Select the address again.'}
            processes = merge_game_processes(appid, Memscan.get_game_processes(appid))
            # The scanner can intentionally target an executable launched
            # from within another launcher rather than a Steam child.
            saved = self._ui_session.load(appid).get('state') or {}
            chosen_pid = int(saved.get('pid', 0))
            if chosen_pid and is_selectable_executable(chosen_pid) and not any(int(p.get('PID', 0)) == chosen_pid for p in processes if isinstance(p, dict)):
                processes.extend(p for p in get_running_executables(appid) if p['PID'] == chosen_pid)
            matches = []
            for p in processes[:256]:
                if not isinstance(p,dict):continue
                pid = int(p.get('PID',0))
                if pid <= 0 or not process_start(pid) or not self._address_mapped(pid,address):continue
                matches.append({'pid':pid,'name':str(p.get('Comm') or p.get('Command') or 'Game process')[:90]})
            # Bound response size to keep controller-based selection useful.
            matches = matches[:24]
            if not matches:
                return {'ok':True,'pid':0,'candidates':[],
                        'message':'No Steam game process maps this address. Open the original Reroll process list and check the selected game.'}
            pid = hinted_pid if any(p['pid']==hinted_pid for p in matches) else (matches[0]['pid'] if len(matches)==1 else 0)
            return {'ok':True,'pid':pid,'candidates':matches,
                    'message':('Process resolved' if pid else 'Several game processes map this address. Choose the correct executable below.')}
        except (OSError, ValueError, TypeError, IndexError) as exc:
            return {'ok':False,'error':'Cannot resolve scan process: '+str(exc)}

    async def malory_address_action(self, request: dict):
        """Bridge one real original-memscan row to the auxiliary tools.

        Revalidate the row and original process on every action, never auto
        select through memscan (that would reset an active scan). The helper
        has its own process selection but NEVER runs a second scanner.
        """
        if not isinstance(request, dict):
            return {'ok': False, 'error': 'Invalid address request'}
        action = request.get('action')
        if action not in ('save', 'freeze', 'unfreeze', 'watch', 'status'):
            return {'ok': False, 'error': 'Unsupported address action'}
        ctx = request.get('context')
        if not isinstance(ctx, dict):
            return {'ok': False, 'error': 'Missing scan result context'}
        try:
            appid = int(ctx['appid'])
            pid = int(ctx['pid'])
            index = int(ctx['index'])
            scan_type = int(ctx['type'])
            address = str(ctx['address'])
            value = str(ctx['value'])
        except (KeyError, ValueError, TypeError):
            return {'ok': False, 'error': 'Invalid result identity'}
        if appid <= 0 or pid <= 0 or index < 0 or len(value) > 128:
            return {'ok': False, 'error': 'Invalid game or result'}
        types = {1: ('i8',1), 2: ('i16',2), 3: ('i32',4), 4: ('i64',8),
                 5: ('f32',4), 6: ('f64',8)}
        if scan_type not in types or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', address):
            return {'ok': False, 'error': 'Unsupported address or data type'}
        try:
            rows = Memscan.refresh_values()
            listed = rows.get('List', []) if isinstance(rows, dict) else []
            if (index >= len(listed) or not isinstance(listed[index], (list, tuple))
                or int(str(listed[index][0]).lower().removeprefix('0x'), 16) != int(address, 0)):
                return {'ok': False, 'error': 'Scan results changed. Reopen actions from the current result.'}
        except (IndexError, TypeError, ValueError, OSError) as exc:
            return {'ok': False, 'error': 'Could not verify original scan result: ' + str(exc)}
        resolution = await self.malory_resolve_address(ctx)
        if not resolution.get('ok'):
            return {'ok':False,'error':resolution.get('error','Cannot verify scan target')}
        if pid not in [p['pid'] for p in resolution.get('candidates',[])]:
            return {'ok':False,'error':'Selected PID does not map this scanned game address. Reopen address actions.'}
        starttime = process_start(pid)
        if not starttime:
            return {'ok': False, 'error': 'Game process has exited'}
        # The original scanner's selection is authoritative, but its UI PID
        # must match the current process-bound session if one was saved.
        saved = self._ui_session.load(appid).get('state')
        if saved and int(saved.get('pid', 0)) not in (0, pid):
            return {'ok': False, 'error': 'Selected game changed. Reopen the address menu.'}
        selected = await self._plus.request('session_get', {})
        active = selected.get('result') if selected.get('ok') else None
        if not isinstance(active, dict) or active.get('pid') != pid or str(active.get('starttime')) != starttime:
            selected = await self._plus.request('select', {'pid':pid, 'starttime':starttime})
            if not selected.get('ok'):
                return {'ok':False, 'error':'Cannot sync debugger target: '+str(selected.get('error'))}
            # Recover saved definitions for this exact OS process, but never
            # automatically enable the active freezer after backend restart.
            profile = f'address_{appid}_{pid}_{starttime}'
            await self._plus.request('profile_load', {'name':profile})
        kind, width = types[scan_type]
        ident = f'reroll_result_{int(address,0):X}_{kind}'
        profile = f'address_{appid}_{pid}_{starttime}'
        if action == 'status':
            existing = await self._plus.request('cheats', {})
            if not existing.get('ok'):
                return existing
            saved_entry = next((c for c in (existing.get('result') or []) if c.get('id') == ident), None)
            running = await self._plus.request('freeze_status', {})
            enabled = bool(saved_entry and saved_entry.get('freeze') and running.get('ok')
                           and (running.get('result') or {}).get('running'))
            return {'ok':True, 'frozen':enabled, 'saved':bool(saved_entry),
                    'message':'Address actions ready'}
        if action == 'watch':
            dbg = await self._host_debug.request('debug_state', {})
            if not dbg.get('ok'):
                return dbg
            data = dbg.get('result') or {}
            if data.get('pid') != pid:
                return {'ok':False,'error':'Attach and pause this game in Debugger first; watchpoints need an attached debugger.'}
            occupied = data.get('watchpoints') or {}
            slot = next((i for i in range(4) if str(i) not in occupied), None)
            if slot is None:
                return {'ok':False, 'error':'All four hardware watchpoint slots are occupied.'}
            async with self._host_watch.lock:
                result = await self._host_watch.set({'address':address, 'slot':slot, 'length':width, 'mode':'write'},
                                                    occupied)
            return {'ok':bool(result.get('ok')), 'error':result.get('error'),
                    'message':(f'Write watchpoint set in slot {slot} ({width} bytes)' +
                               (f'. {result["note"]}' if result.get('note') else '')) if result.get('ok') else None}
        dbg = await self._host_debug.request('debug_state', {})
        if action == 'freeze' and dbg.get('ok') and (dbg.get('result') or {}).get('pid'):
            return {'ok':False,'error':'Detach the debugger before enabling freeze. The freezer cannot safely run during ptrace debugging.'}
        old = await self._plus.request('cheats', {})
        if not old.get('ok'):
            return old
        entries = old.get('result') or []
        existing = next((c for c in entries if c.get('id') == ident), None)
        if action == 'unfreeze' and not existing:
            return {'ok':True,'frozen':False,'message':'Address is not frozen'}
        # Value for freeze is explicitly the value captured when pressing X;
        # a normal save uses the currently scanned (refreshed) value instead.
        live_value = str(listed[index][1])
        chosen = value if action == 'freeze' else (existing.get('value', live_value) if existing else live_value)
        cheat = {'id':ident, 'name':'Malory '+address,'address':address,
                 'type':kind,'value':chosen,
                 'freeze':(action == 'freeze' or (action == 'save' and bool(existing and existing.get('freeze'))))}
        updated = await self._plus.request('cheat_set', {'cheat':cheat})
        if not updated.get('ok'):
            return updated
        if action == 'freeze':
            started = await self._plus.request('freeze_start', {})
            if not started.get('ok'):
                # Don't leave a pending active freeze if the manager fails.
                cheat['freeze'] = False
                await self._plus.request('cheat_set', {'cheat':cheat})
                return {'ok':False,'error':'Cannot enable freeze: '+str(started.get('error'))}
        # Save the definitions to a process-identity-bound profile; no
        # absolute address is ever silently replayed into a restarted game.
        persisted = await self._plus.request('profile_save', {'name':profile})
        if not persisted.get('ok'):
            return {'ok':False,'error':'Action applied, but failed to save profile: '+str(persisted.get('error'))}
        result_label = {'save':'Saved address', 'freeze':'Freezing value', 'unfreeze':'Unfrozen address'}[action]
        return {'ok':True,'frozen':bool(cheat['freeze']), 'message':f'{result_label} ({kind})'}

    async def _sync_reglatch_target(self):
        """Select the exact existing Reroll process in the separate debugger.

        Never let a second ptrace owner silently attach to another PID, and
        never replace the original scanner/process-selection session.
        """
        async with self._host_debug_lock:
            selected = await self._plus.request('session_get', {})
            if not selected.get('ok'):
                return selected
            session = selected.get('result') or {}
            pid, starttime = session.get('pid'), str(session.get('starttime') or '')
            if type(pid) is not int or pid <= 0:
                return {'ok': False, 'error': 'Select a game process before debugging.'}
            state = await self._host_debug.request('debug_state', {})
            if not state.get('ok'):
                return state
            attached = (state.get('result') or {}).get('pid') or 0
            if attached and attached != pid:
                return {'ok': False, 'error': 'RegLatch is tracing another process. Detach first.'}
            if attached == pid:
                return {'ok': True}
            # An idle helper may have been restarted since the last request.
            # Re-selecting the SAME identity is cheap and preserves its patch
            # book, while an older Python-side cache could otherwise cause an
            # attach to fail with "No target selected" after a Go restart.
            reply = await self._host_debug.request('select', {'pid': pid, 'starttime': starttime})
            if not reply.get('ok'):
                return reply
            self._host_debug_selected = (pid, starttime)
            return {'ok': True}

    async def _sync_pointer_target(self):
        if self._pointer_engine is None:
            return {'ok': False, 'error': 'RegLatch pointer-map engine unavailable. Reinstall the complete Malory release.'}
        async with self._pointer_engine_lock:
            original = await self._plus.request('session_get', {})
            if not original.get('ok'):
                return original
            selected = original.get('result') or {}
            pid, starttime = selected.get('pid'), str(selected.get('starttime') or '')
            if type(pid) is not int or pid <= 0:
                return {'ok': False, 'error': 'Select the actual game process before scanning pointers.'}
            current = await self._pointer_engine.request('session_get', {})
            if not current.get('ok'):
                return current
            active = current.get('result') or {}
            if active.get('pid') == pid and str(active.get('starttime') or '') == starttime:
                return {'ok': True}
            # The native helper will cancel a scan when switching PID/starttime.
            return await self._pointer_engine.request('select', {'pid': pid, 'starttime': starttime})

    async def _classic_code_edit(self, action, args):
        """Classic Debug instruction edits: Keystone + /proc/PID/mem, no debugger (malory_code_edit). None means
        'let RegLatch answer' (an edit RegLatch already holds, or no selected process)."""
        from malory_code_edit import CodeEdits
        from malory_code_store import CodeStore
        if getattr(self, '_code_store', None) is None:
            self._code_store = CodeStore()
        if getattr(self, '_code_edits', None) is None:
            self._code_edits = CodeEdits(self._code_store, process_start)
        selected = await self._plus.request('session_get', {})
        pid = ((selected.get('result') or {}) if selected.get('ok') else {}).get('pid')
        if type(pid) is not int or pid <= 0:
            return None
        bound = getattr(getattr(self, '_native_target', None), 'identity', None)
        if bound and bound['pid'] != pid and action != 'code_patch_restore':
            return {'ok': False, 'error': f'This screen is on PID {pid} but Find is bound to PID {bound["pid"]}. '
                                          'Edits would go to the wrong process: pick the game process again.'}
        try:
            if action == 'code_patch_restore':
                if not self._code_edits.holds(pid, args.get('id')):
                    return None
                return {'ok': True, 'result': await asyncio.to_thread(self._code_edits.restore, pid, args.get('id'))}
            state = await self._host_debug.request('debug_state', {}) if self._host_debug is not self._plus else {}
            held = ((state.get('result') or {}).get('code_patches') or {}) if state.get('ok') else {}
            if args.get('id') and args.get('id') in held:
                return None                           # RegLatch holds an older edit here: it revises it
            if action == 'code_instruction_preview':
                return {'ok': True, 'result': await asyncio.to_thread(self._code_edits.preview, pid, args)}
            return {'ok': True, 'result': await asyncio.to_thread(self._code_edits.patch, pid, args)}
        except (ValueError, OSError) as exc:
            return {'ok': False, 'error': str(exc)}
        except Exception as exc:                      # PcDebugError and Keystone errors
            return {'ok': False, 'error': str(exc)}

    async def malory_request(self, action: str, args: dict):
        if action in ('pc_patch_list', 'pc_patch_save', 'pc_patch_resolve', 'pc_patch_rename', 'pc_patch_delete'):
            # Saved PC code patches: storage + module-relative address only; writes go through RegLatch.
            if getattr(self, '_pc_patches', None) is None:
                from malory_pc_patch_library import PcPatchLibrary
                self._pc_patches = PcPatchLibrary(decky.DECKY_PLUGIN_SETTINGS_DIR)
            return await asyncio.to_thread(self._pc_patches.request, action[len('pc_patch_'):], args or {})
        if action in ('code_instruction_preview', 'code_instruction_patch', 'code_patch_restore'):
            routed = await self._classic_code_edit(action, args or {})
            if routed is not None:
                return routed
        if action == 'disasm_before':
            if self._host_debug is not self._plus:
                ready = await self._sync_reglatch_target()
                if not ready.get('ok'):
                    return ready
            return await preceding_x86(self._host_debug.request, args)
        if action in ('pointer_chain_start', 'pointer_chain_status',
                      'pointer_chain_cancel', 'pointer_chain_verify', 'pointer_chain_filter',
                      'pointer_chain_candidates'):
            ready = await self._sync_pointer_target()
            if not ready.get('ok'):
                return ready
            return await self._pointer_engine.request(action, args)
        if self._eden_native_trace._state.get('state') in ('starting', 'armed') and action in (
                'debug_attach', 'debug_detach', 'debug_pause', 'debug_continue', 'debug_step',
                'watch_set', 'watch_remove', 'select', 'session_reset'):
            return {'ok': False, 'error': 'Native Eden Auto Trace owns the host debugger. Stop tracing first.'}
        if action == 'debug_attach':
            guest = await asyncio.to_thread(self._eden_guest.request, 'status', {})
            if guest.get('ok') and (guest.get('result') or {}).get('connected'):
                return {'ok': False, 'error': 'Disconnect Eden guest ARM64 GDB before attaching the host x86 debugger.'}
        if self._host_debug is not self._plus:
            host_actions = {
                'debug_attach', 'debug_detach', 'debug_pause', 'debug_continue',
                'debug_step', 'debug_step_over', 'debug_regs', 'debug_poll',
                'debug_events', 'debug_state', 'watch_set', 'watch_remove',
                'break_set', 'break_remove', 'disasm', 'disasm_bytes', 'code_patch_apply',
                'code_patch_restore', 'code_instruction_preview',
                'code_instruction_patch', 'code_cave_apply',
            }
            if action in ('select', 'session_reset', 'debug_detach'):
                self._host_watch.forget()
            if action in ('select', 'session_reset'):
                if self._pointer_engine is not None:
                    await self._pointer_engine.request('pointer_chain_cancel', {})
                detached = await self._host_debug.request('debug_detach', {})
                if not detached.get('ok'):
                    return detached
                self._host_debug_selected = None
            if action in host_actions:
                if action in ('debug_attach', 'disasm', 'disasm_bytes',
                              'code_instruction_preview', 'code_instruction_patch', 'code_cave_apply',
                              'code_patch_apply'):
                    ready = await self._sync_reglatch_target()
                    if not ready.get('ok'):
                        return ready
                if action == 'debug_attach':
                    # The old helper owns the freezer; the new tracer cannot
                    # stop that process without being asked explicitly.
                    stopped = await self._plus.request('freeze_stop', {})
                    if not stopped.get('ok'):
                        return stopped
                if action in ('watch_set', 'watch_remove', 'debug_events'):
                    return await self._host_watch_request(action, args if isinstance(args, dict) else {})
                return await self._host_debug.request(action, args)
            if action == 'freeze_start':
                host = await self._host_debug.request('debug_state', {})
                if not host.get('ok'):
                    return host
                if (host.get('result') or {}).get('pid'):
                    return {'ok': False, 'error': 'Detach RegLatch before enabling a memory freezer.'}
        return await self._plus.request(action, args)

    async def _host_watch_request(self, action, args):
        keeper = self._host_watch
        async with keeper.lock:
            if action == 'watch_remove':
                return await keeper.remove(args)
            if action == 'watch_set':
                state = await self._host_debug.request('debug_state', {})
                if not state.get('ok'):
                    return state
                return await keeper.set(args, ((state.get('result') or {}).get('watchpoints') or {}).keys())
            reply = await self._host_debug.request('debug_events', args)
            if reply.get('ok') and isinstance(reply.get('result'), list):
                await keeper.check(reply['result'])
                await keeper.annotate(reply['result'])
            return reply

    async def malory_save_pointer_chains(self, appid: int, chains: list):
        return self._pointer_library.save(appid, chains)

    async def malory_load_pointer_chains(self, appid: int):
        return self._pointer_library.load(appid)

    async def malory_save_ui(self, state: dict):
        # NEVER invoke auto-select while persisting: that can reset native
        # memscan candidates, silently destroying the user's running scan.
        return self._ui_session.save(state)

    async def malory_save_fuzzy_budget(self, appid: int, budget: int):
        return self._ui_session.update_fuzzy_budget(appid, budget)

    async def malory_load_ui(self, appid: int):
        saved = self._ui_session.load(appid)
        if saved.get("state") is not None:
            saved["live_results"] = Memscan.refresh_values()
        return saved

    async def malory_save_tools_ui(self, appid: int, pid: int, fields: dict):
        return self._ui_session.update_tools(appid, pid, fields)

    async def _reset_unified_targets(self):
        """Best effort: leave every guest-system adapter exactly as after a fresh plugin start.

        Debuggers are disconnected (which clears Malory's watchpoints and breakpoints), scanner sessions are
        reset, and every bound token is revoked. Code already written into a game stays there until restored.
        Returns the names of steps that failed so the UI can say so instead of claiming a clean reset."""
        failed = []

        async def step(name, func, *args):
            try:
                # A hung emulator or backend gets 5 s; the reset goes on without it (0.9.5-alpha.21).
                await asyncio.wait_for(asyncio.to_thread(func, *args), RESET_STEP_SECONDS)
            except Exception:  # one stuck backend must not block the rest of the reset
                failed.append(name)

        for key, debugger in self._gba_debug.items():
            await step(key + ' debugger', debugger.close)
        for key, scanner in (('mgba', self._mgba), ('vbam', self._vbam), ('melonds', self._melonds),
                             ('duckstation', self._duckstation), ('pcsx2', self._pcsx2), ('xemu', self._xemu),
                             ('mesen-nes', self._mesen_nes), ('retroarch', self._retroarch)):
            await step(key + ' scan', scanner.request, 'reset', {})
        await step('azahar debugger', self._azahar_debug.close)
        await step('rpcs3 debugger', self._rpcs3_debug.close)
        await step('rpcs3 scan', self._rpcs3.request, 'reset', {})
        await step('ppsspp debugger', self._ppsspp_debug.close)
        await step('ppsspp scan', self._ppsspp.request, 'reset', {})
        await step('rmg scan', self._rmg.request, 'reset', {})
        await step('cemu scan', self._cemu.request, 'reset', {})
        await step('dolphin scan', self._dolphin.request, 'reset', {})
        try:
            await asyncio.wait_for(self._ps2_debug.close(), RESET_STEP_SECONDS)
            self._ps2_debug.state = None
        except Exception:
            failed.append('ps2 debugger')
        try:
            await asyncio.wait_for(self._dolphin_debug.close(), RESET_STEP_SECONDS)
            self._dolphin_debug.state = None
        except Exception:
            failed.append('dolphin debugger')
        try:
            await asyncio.wait_for(self._cemu_debug.close(), RESET_STEP_SECONDS)
            self._cemu_debug.state = None
        except Exception:
            failed.append('cemu debugger')
        try:
            await asyncio.wait_for(self._n64_watch.close(), RESET_STEP_SECONDS)
            self._n64_watch.state = None
        except Exception:
            failed.append('n64 watch')
        try:
            await asyncio.wait_for(self._retroarch_debug.close(), RESET_STEP_SECONDS)
            self._retroarch_debug.watch = None
        except Exception:
            failed.append('retroarch debugger')
        await step('eden debugger', self._eden_guest.close)
        for key in ('mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'xemu', 'eden', 'azahar', 'rpcs3', 'ppsspp',
                    'rmg', 'cemu', 'dolphin', 'native', 'mesen-nes', 'retroarch'):
            try:
                await asyncio.wait_for(self._targets.invalidate(key), RESET_STEP_SECONDS)
            except Exception:
                self._targets._sessions.pop(key, None)       # busy target: revoke without its lock
                failed.append(key + ' (busy; binding dropped anyway)')
        return failed

    async def malory_reset_all(self):
        # Works with no process bound, a dead one, or one stuck mid-scan: stop the PC/PS4 scan between regions and
        # end a kernel watch before anything waits on a lock (0.9.5-alpha.21).
        import malory_scan_trace
        malory_scan_trace.request_cancel()
        malory_scan_trace.trace('reset-all')
        if getattr(self, '_values', None):
            self._values.stop()
        try:
            self._pc_debug._perf_close('Reset.')
        except Exception:
            pass
        failed = await self._reset_unified_targets()
        try:
            reply = await asyncio.wait_for(self._reset_all_core(), 3 * RESET_STEP_SECONDS)
        except asyncio.TimeoutError:
            # Something still holds the native lock: drop the binding without it so Find starts clean.
            if hasattr(self, '_targets'):
                self._targets._sessions.pop('native', None)
            if getattr(self._native_target, 'engine', None):
                self._native_target._drop_engine()
            self._native_target.identity = None
            self._native_target.scan_mode = None
            reply, failed = {'ok': True}, failed + ['PC scanner (busy; binding dropped anyway)']
        if isinstance(reply, dict) and failed:
            reply = {**reply, 'partial': failed}
        return reply

    async def _reset_all_core(self):
        await self._invalidate_native_unified()
        Memscan.reset_scan()
        self._ui_session.reset()
        if self._pointer_engine is not None:
            await self._pointer_engine.request('pointer_chain_cancel', {})
        if self._host_debug is not self._plus:
            detached = await self._host_debug.request('debug_detach', {})
            if not detached.get('ok'):
                return detached
            self._host_debug_selected = None
        if self._plus.proc is not None:
            return await self._plus.request("session_reset", {})
        return {"ok": True}

    async def malory_reset_ui(self):
        return self._ui_session.reset()

    async def _unload(self):
        if getattr(self, '_values', None):
            self._values.stop()
        await self._invalidate_native_unified()
        # Ensure disk-backed fuzzy snapshots are closed on normal Decky unload.
        Memscan.reset_scan()
        await self._eden_native_trace.close()
        await asyncio.to_thread(self._eden_gdb_bridge.stop)
        await asyncio.to_thread(self._eden_guest.close)
        await asyncio.to_thread(self._azahar_debug.close)
        for debugger in self._gba_debug.values():
            await asyncio.to_thread(debugger.close)
        await asyncio.to_thread(self._azahar.close)
        await asyncio.to_thread(self._rpcs3_debug.close)
        await asyncio.to_thread(self._rpcs3.close)
        await asyncio.to_thread(self._ppsspp_debug.close)
        await asyncio.to_thread(self._ppsspp.close)
        await self._n64_watch.close()
        await self._retroarch_debug.close()
        await self._n64_live.close()
        await asyncio.to_thread(self._rmg.close)
        await self._cemu_debug.close()
        await asyncio.to_thread(self._cemu.close)
        await self._dolphin_debug.close()
        await self._ps2_debug.close()
        await asyncio.to_thread(self._dolphin.close)
        if self._host_debug is not self._plus:
            await self._host_debug.close()
        if self._pointer_engine is not None:
            await self._pointer_engine.request('pointer_chain_cancel', {})
            await self._pointer_engine.close()
        await self._plus.close()

    async def _uninstall(self):
        pass

    async def _migration(self):
        pass
