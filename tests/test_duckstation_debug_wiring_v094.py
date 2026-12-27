"""Phase 2: the PS1 debugger can only act on a current, pinned DuckStation game.

This runs without Steam/Decky or an emulator, and never opens a real GDB port.
"""
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.modules.setdefault('decky', types.SimpleNamespace(DECKY_PLUGIN_SETTINGS_DIR='/tmp'))
sys.modules.setdefault('settings', types.SimpleNamespace(SettingsManager=object))

from main import Plugin  # noqa: E402
from malory_target_core import TargetRegistry  # noqa: E402


class FakeScan:
    def __init__(self):
        self.selected = (654, 'tick')
        self.name = 'Crash Bandicoot 2'
        self.code = 'SCUS_941.54'

    def request(self, action, args):
        if action == 'select-process':
            self.selected = (args['pid'], 'tick')
            return {'ok': True, 'result': {'selected': args['pid']}}
        if action == 'status':
            return {'ok': True, 'result': {'game': self.name, 'code': self.code}}
        return {'ok': True, 'result': {}}


class FakeDebug:
    port = 2345

    def __init__(self):
        self.actions = []
        self.closed = 0
        self.forgotten = 0

    def request(self, action, args):
        self.actions.append((action, args))
        return {'ok': True, 'result': {'connected': action == 'connect'}}

    def close(self):
        self.closed += 1

    def forget_patches(self):
        self.forgotten += 1


class DuckWiring(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.p = Plugin.__new__(Plugin)
        self.p._duckstation = FakeScan()
        self.debug = FakeDebug()
        self.p._gba_debug = {'duckstation': self.debug}
        self.p._targets = TargetRegistry(start_probe=lambda pid: 'tick' if pid == 654 else None)
        self.p._targets.register('duckstation', scan=self.p._duckstation_backend,
                                 debug=self.p._duckstation_debug_backend)
        binding = await self.p._targets.bind('duckstation', 654)
        self.assertTrue(binding['ok'], binding)
        self.token = binding['result']['token']

    async def call(self, command, params=None, token=None):
        return await self.p._targets.call('duckstation', 'debug', command, params or {},
                                          token=self.token if token is None else token,
                                          require_session=True, unified=True)

    async def test_shared_capability_and_session_identity(self):
        catalog = {r['id']: r for r in self.p._targets.catalog()['targets']}
        self.assertEqual(catalog['duckstation']['unified_channels'], ['debug', 'scan'])
        reply = await self.call('status')
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(self.debug.actions[-1], ('status', {}))
        self.assertEqual((await self.p._targets.bind('duckstation', 654))['ok'], True)
        self.assertFalse((await self.call('status'))['ok'], 'old token must rotate')

    async def test_gdb_port_cannot_belong_to_another_process(self):
        with patch('main.gba_stub_owned_by', return_value=False) as ownership:
            result = await self.call('connect', {'port': 2345})
            self.assertFalse(result['ok'])
            self.assertIn('not owned', result['error'])
            ownership.assert_called_once_with(654, 2345)
        self.assertEqual(self.debug.actions, [])
        with patch('main.gba_stub_owned_by', return_value=True):
            result = await self.call('connect', {'port': 2345})
        self.assertTrue(result['ok'], result)
        self.assertEqual(self.debug.actions[-1], ('connect', {'port': 2345}))

    async def test_rom_swap_closes_old_connection_before_command(self):
        self.p._duckstation.name = 'A different game'
        result = await self.call('trace_start', {'address': '0x80000100'})
        self.assertFalse(result['ok'])
        self.assertIn('game changed', result['error'])
        self.assertEqual(self.debug.closed, 1)
        self.assertFalse(self.debug.actions)

    async def test_title_or_serial_flicker_is_not_a_game_change(self):
        # Observed on a Deck: "PS1 game changed or could not be verified" while patching, though nothing changed.
        # The name falls back to the serial and the serial is read from RAM, so either can flicker.
        for name, code in (('SCUS_941.54', 'SCUS_941.54'), ('Crash Bandicoot 2', ''), ('SCUS_941.54', '')):
            self.p._duckstation.name, self.p._duckstation.code = name, code
            result = await self.call('trace_start', {'address': '0x80000100'})
            self.assertTrue(result['ok'], (name, code, result))
        self.assertEqual(self.debug.closed, 0)

    async def test_a_different_serial_is_still_a_game_change(self):
        self.p._duckstation.name, self.p._duckstation.code = 'SCUS_944.44', 'SCUS_944.44'
        result = await self.call('trace_start', {'address': '0x80000100'})
        self.assertFalse(result['ok'])
        self.assertEqual(self.debug.closed, 1)
        self.assertEqual(self.debug.forgotten, 1, 'a different game forgets the old game\'s patches')

    async def test_selected_process_swap_denied(self):
        self.p._duckstation.selected = (123, 'elsewhere')
        result = await self.call('status')
        self.assertFalse(result['ok'])
        self.assertIn('process selection changed', result['error'])
        self.assertEqual(self.debug.closed, 1)

    async def test_unbound_commands_and_client_pid_forgery_denied(self):
        self.assertFalse((await self.call('status', token='not-the-token'))['ok'])
        self.assertFalse((await self.call('status', {'pid': 2}))['ok'])
        self.assertFalse(self.debug.actions)


if __name__ == '__main__':
    unittest.main()
