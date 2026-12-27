"""Discovery regression: a blocked legacy scanner or emulator cannot hide other games."""
import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import malory_process_finder as finder
from malory_native_adapter import NativeAdapter
from malory_target_core import TargetRegistry


class Discovery(unittest.IsolatedAsyncioTestCase):
    async def test_ps4_discovery_and_bind_do_not_enter_legacy_scanner(self):
        row = {'PID': 45, 'Comm': 'shadps4', 'Console': 'PS4', 'Name': 'PS4 · Bloodborne (CUSA03173)', 'GameId': 'CUSA03173'}
        legacy = Mock()
        legacy.get_game_processes.side_effect = AssertionError('legacy list must not run')
        legacy.select_game_process.side_effect = AssertionError('legacy select must not run')
        legacy.reset_scan.side_effect = AssertionError('legacy reset must not run')
        async def bridge(action, args):
            return {'ok': True, 'result': {'pid': 45, 'starttime': '500'}}
        adapter = NativeAdapter(legacy, bridge, lambda p: True, lambda p: '500')
        with patch.object(finder, 'find_steam_game_processes', return_value=[row]), patch('malory_native_adapter.runs_guest_code', return_value=True):
            found = await adapter.request('processes', {'appid': 123})
            self.assertEqual(found['result']['processes'], [row])
            bound = await adapter.request('select-process', {'appid': 123, 'pid': 45})
            self.assertTrue(bound['ok'], bound)
            self.assertTrue((await adapter.request('reset', {'appid': 123}))['ok'])
        legacy.get_game_processes.assert_not_called()
        legacy.select_game_process.assert_not_called()
        legacy.reset_scan.assert_not_called()

    async def test_timeout_does_not_cancel_or_duplicate_worker(self):
        registry = TargetRegistry()
        release = asyncio.Event()
        calls = []
        async def slow(action, args):
            calls.append(args)
            await release.wait()
            return {'ok': True, 'result': {'processes': []}}
        async def fast(action, args):
            return {'ok': True, 'result': {'processes': [{'PID': 45}]}}
        registry.register('native', scan=slow)
        registry.register('mgba', scan=fast)
        a, b = await asyncio.gather(registry.discover('native', 123, timeout=.02), registry.discover('mgba', 123, timeout=.02))
        self.assertFalse(a['ok'])
        self.assertIn('timed out', a['error'])
        self.assertTrue(b['ok'])
        self.assertFalse((await registry.discover('native', 123, timeout=.02))['ok'])
        self.assertFalse((await registry.discover('native', 456, timeout=.02))['ok'])
        self.assertEqual(len(calls), 1)
        release.set()
        self.assertTrue((await registry.discover('native', 123, timeout=.2))['ok'])

    def test_no_legacy_fallback_when_proc_has_no_match(self):
        legacy = Mock(side_effect=AssertionError('discovery must not call C scanner'))
        row = {'PID': 45, 'Comm': 'shadps4', 'Console': 'PS4', 'RSS': 100}
        with patch.object(finder, 'find_steam_game_processes', return_value=[]), patch.object(finder, 'get_running_executables', return_value=[row]):
            self.assertEqual(finder.discover_native_processes(123, legacy), [row])
        legacy.assert_not_called()

    def test_malformed_ps4_metadata_falls_back_to_serial(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'CUSA03173'
            (root / 'sce_sys').mkdir(parents=True)
            (root / 'sce_sys' / 'param.sfo').write_bytes(b'\0PSF' + b'\xff' * 16)
            self.assertEqual(finder.ps4_game(['shadps4', str(root / 'eboot.bin')]), {'id': 'CUSA03173', 'title': ''})
