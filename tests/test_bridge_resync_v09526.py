"""Find's binding survives the helper losing its selection (0.9.5-alpha.26)."""
import asyncio, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('DECKY_PLUGIN_LOG_DIR', tempfile.mkdtemp())
from malory_native_adapter import NativeAdapter


class Resync(unittest.IsolatedAsyncioTestCase):
    def adapter(self, helper):
        calls = []

        async def select_request(action, args):
            calls.append((action, args))
            if action == 'session_get':
                return {'ok': True, 'result': dict(helper)}
            helper.update(pid=args['pid'], starttime=args['starttime'])
            return {'ok': True}
        a = NativeAdapter(None, select_request, lambda pid: True, lambda pid: 'T' if pid == 10 else None)
        a.identity = {'pid': 10, 'starttime': 'T', 'appid': 1}
        return a, calls

    async def test_helper_lost_selection_is_reselected(self):
        a, calls = self.adapter({'pid': 0, 'starttime': ''})
        await a.bridge_bound()
        self.assertIsNotNone(a.identity)
        self.assertIn(('select', {'pid': 10, 'starttime': 'T'}), calls)

    async def test_helper_on_other_process_drops_with_reason(self):
        a, _ = self.adapter({'pid': 22, 'starttime': 'X'})
        with self.assertRaisesRegex(ValueError, 'PID 22'):
            await a.bridge_bound()
        self.assertIsNone(a.identity)

    async def test_exited_game_drops(self):
        a, _ = self.adapter({'pid': 0, 'starttime': ''})
        a.start = lambda pid: None
        with self.assertRaisesRegex(ValueError, 'exited'):
            await a.bridge_bound()


if __name__ == '__main__':
    unittest.main()


class PanelReopen(unittest.IsolatedAsyncioTestCase):
    async def test_reselecting_the_bound_pid_keeps_the_binding(self):
        # 0.9.5-alpha.28: the classic panel calls select_game_process(saved pid) on every open.
        import ast
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock
        tree = ast.parse((Path(__file__).resolve().parents[1] / 'main.py').read_text())
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == 'select_game_process')
        memscan = SimpleNamespace(select_game_process=Mock(return_value={'PID': 99}))
        ns = {'asyncio': asyncio, 'process_start': lambda pid: 'T', 'is_selectable_executable': lambda pid: True,
              'get_running_executables': lambda appid: [{'PID': 10, 'AppID': appid, 'Comm': 'shadps4'}],
              'Memscan': memscan}
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'select', 'exec'), ns)
        obj = SimpleNamespace(_native_target=SimpleNamespace(identity={'pid': 10, 'starttime': 'T', 'appid': 7}),
                              _invalidate_native_unified=AsyncMock())
        got = await ns['select_game_process'](obj, 7, 10)
        self.assertEqual(got['PID'], 10)
        obj._invalidate_native_unified.assert_not_called()
        memscan.select_game_process.assert_not_called()
        await ns['select_game_process'](obj, 7, 11)           # a different process still switches
        obj._invalidate_native_unified.assert_called_once()
