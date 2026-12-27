"""Reset works while the PC/PS4 scanner is stuck holding its lock (0.9.5-alpha.21)."""
import ast, asyncio, os, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault('DECKY_PLUGIN_LOG_DIR', tempfile.mkdtemp())
import malory_scan_trace


def method(name):
    tree = ast.parse((Path(__file__).resolve().parents[1] / 'main.py').read_text())
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == name)
    ns = {'asyncio': asyncio, 'RESET_STEP_SECONDS': 0.2}
    exec(compile(ast.Module(body=[node], type_ignores=[]), name, 'exec'), ns)
    return ns[name]


class Reset(unittest.IsolatedAsyncioTestCase):
    async def test_stuck_native_scan_does_not_block_reset(self):
        reset_all = method('malory_reset_all')
        closed = []

        async def hangs():
            await asyncio.sleep(60)

        async def no_failures():
            return []

        obj = SimpleNamespace(
            _pc_debug=SimpleNamespace(_perf_close=lambda why: closed.append(why)),
            _reset_unified_targets=no_failures, _reset_all_core=hangs,
            _targets=SimpleNamespace(_sessions={'native': {'token': 't'}}),
            _native_target=SimpleNamespace(identity={'pid': 1}, scan_mode='engine'))
        malory_scan_trace.begin()
        reply = await asyncio.wait_for(reset_all(obj), 5)
        self.assertTrue(reply['ok'])
        self.assertIn('busy', ' '.join(reply['partial']))
        self.assertNotIn('native', obj._targets._sessions)
        self.assertIsNone(obj._native_target.identity)
        self.assertTrue(malory_scan_trace.cancelled())          # a running first scan stops between regions
        self.assertEqual(closed, ['Reset.'])                     # kernel watch ended


if __name__ == '__main__':
    unittest.main()
