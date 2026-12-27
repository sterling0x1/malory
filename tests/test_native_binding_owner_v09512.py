import ast,asyncio,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock,Mock
class Owner(unittest.IsolatedAsyncioTestCase):
    async def test_background_autoselection_is_read_only_for_shared_owner(self):
        tree=ast.parse((Path(__file__).resolve().parents[1]/'main.py').read_text())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef) and n.name=='auto_select_game_process')
        proc={'PID':5594,'Comm':'deadcells'}
        memscan=SimpleNamespace(auto_select_game_process=Mock(side_effect=AssertionError('must not retarget')))
        ns={'asyncio':asyncio,'process_start':lambda pid:'start','get_running_executables':lambda appid:[proc],'Memscan':memscan}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'auto-select-method','exec'),ns)
        obj=SimpleNamespace(_targets=SimpleNamespace(_target_locks={'native':asyncio.Lock()}),
          _native_target=SimpleNamespace(identity={'appid':70,'pid':5594,'starttime':'start'}),_invalidate_native_unified=AsyncMock())
        self.assertEqual(await ns['auto_select_game_process'](obj,70),proc)
        obj._invalidate_native_unified.assert_not_called()
        memscan.auto_select_game_process.assert_not_called()

    async def test_unbound_auto_selection_does_not_reenter_target_lock(self):
        tree=ast.parse((Path(__file__).resolve().parents[1]/'main.py').read_text())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef) and n.name=='auto_select_game_process')
        targets=SimpleNamespace(_target_locks={'native':asyncio.Lock()},_invalidate_core=AsyncMock())
        ns={'asyncio':asyncio,'Memscan':SimpleNamespace(auto_select_game_process=lambda appid:{'PID':5})}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'auto-select-method','exec'),ns)
        obj=SimpleNamespace(_targets=targets,_native_target=SimpleNamespace(identity=None,scan_mode=None))
        self.assertEqual(await asyncio.wait_for(ns['auto_select_game_process'](obj,70),1),{'PID':5})
        targets._invalidate_core.assert_awaited_once_with('native')


class KeepAliveBinding(unittest.IsolatedAsyncioTestCase):
    async def test_live_binding_survives_a_different_or_missing_appid(self):
        # 0.9.5-alpha.20: shadPS4 binding dropped "after a while or after leaving Malory".
        tree=ast.parse((Path(__file__).resolve().parents[1]/'main.py').read_text())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef) and n.name=='auto_select_game_process')
        memscan=SimpleNamespace(auto_select_game_process=Mock(side_effect=AssertionError('must not retarget')))
        ns={'asyncio':asyncio,'process_start':lambda pid:'start','get_running_executables':lambda appid:[],'Memscan':memscan}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'auto-select-method','exec'),ns)
        targets=SimpleNamespace(_target_locks={'native':asyncio.Lock()},_invalidate_core=AsyncMock())
        obj=SimpleNamespace(_targets=targets,
          _native_target=SimpleNamespace(identity={'appid':70,'pid':39206,'starttime':'start'},scan_mode='engine'))
        for asked in (0, 71):
            got=await ns['auto_select_game_process'](obj,asked)
            self.assertEqual(got['PID'],39206)
        targets._invalidate_core.assert_not_called()
        self.assertIsNotNone(obj._native_target.identity)
