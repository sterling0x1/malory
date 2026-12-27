"""Contract checks for the Decky Eden freeze action without a live Steam Deck.

Extract only the real method from main.py; loading Decky's main.py directly
requires the device-specific decky runtime and memscan native extension.
"""
import ast
import asyncio
import os
import re
import sys
import unittest
from unittest.mock import patch

SOURCE = os.path.dirname(os.path.dirname(__file__))
with open(os.path.join(SOURCE, 'main.py'), encoding='utf-8') as file:
    module = ast.parse(file.read())
plugin = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == 'Plugin')
method = next(node for node in plugin.body if isinstance(node, ast.AsyncFunctionDef)
              and node.name == 'malory_eden_hit_action')
scope = {'asyncio': asyncio, 're': re}
exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])),
             '<actual Eden freeze RPC>', 'exec'), scope)


class EdenStub:
    def __init__(self):
        self.alive = True
        self.current = '1250'
        self.raw = '2779096807'  # encoded XOR bytes, intentionally unlike display value

    def request(self, action, args):
        assert action == 'numeric-target'
        if not self.alive:
            return {'ok': False, 'error': 'Eden mapping changed; scan invalidated'}
        if self.current != '1250' and not args.get('allow_changed'):
            return {'ok': False, 'error': 'Value changed in-game; refine'}
        return {'ok': True, 'result': {'target': {
            'pid': 234, 'starttime': '7890', 'address': '0x700000002340',
            'value': '1250', 'raw_value': self.raw, 'width': 4,
            'backing_offset': args['address']}}}


class BridgeStub:
    def __init__(self):
        self.pid = 0
        self.starttime = ''
        self.debug = 0
        self.running = False
        self.entries = {}
        self.calls = []

    async def request(self, action, args):
        self.calls.append((action, args))
        if action == 'session_get':
            return {'ok': True, 'result': {'pid': self.pid, 'starttime': self.starttime}}
        if action == 'select':
            self.pid = args['pid']; self.starttime = args['starttime']
            self.running = False
            return {'ok': True}
        if action == 'debug_state':
            return {'ok': True, 'result': {'pid': self.debug}}
        if action == 'cheats':
            return {'ok': True, 'result': list(self.entries.values())}
        if action == 'cheat_set':
            cheat = args['cheat']; self.entries[cheat['id']] = dict(cheat)
            return {'ok': True}
        if action == 'freeze_status':
            return {'ok': True, 'result': {'running': self.running}}
        if action == 'freeze_start':
            if self.debug:
                return {'ok': False, 'error': 'debugger attached'}
            self.running = True
            return {'ok': True}
        if action == 'freeze_stop':
            self.running = False
            return {'ok': True}
        raise AssertionError('Unknown bridge operation ' + action)


class EdenActionTests(unittest.TestCase):
    def setUp(self):
        self.eden = EdenStub()
        self.plus = BridgeStub()
        self.harness = type('EdenActionHarness', (),
                            {'malory_eden_hit_action': scope['malory_eden_hit_action']})()
        self.harness._eden = self.eden
        self.harness._plus = self.plus
        self.harness._host_debug = self.plus
        self.harness._eden_action_lock = asyncio.Lock()

    def call(self, name):
        async def inline_thread(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        # Local restricted CI can disallow OS threads. Logic and RPC ordering
        # are what this isolated unit test verifies, so execute the stub inline.
        with patch.object(asyncio, 'to_thread', inline_thread):
            return asyncio.run(self.harness.malory_eden_hit_action(name, '+0x2340'))

    def test_freeze_status_and_unfreeze_use_verified_raw_bytes(self):
        self.assertFalse(self.call('status')['frozen'])
        frozen = self.call('freeze')
        self.assertTrue(frozen['ok'], frozen)
        self.assertTrue(frozen['frozen'])
        entry = next(iter(self.plus.entries.values()))
        self.assertEqual(entry['address'], '0x700000002340')
        self.assertEqual(entry['value'], self.eden.raw)
        self.assertEqual(entry['type'], 'u32')
        self.assertTrue(self.call('status')['frozen'])
        self.eden.current = '9999'  # unfreeze must still work after an in-game change
        result = self.call('unfreeze')
        self.assertTrue(result['ok'], result)
        self.assertFalse(self.plus.running)
        self.assertFalse(self.call('status')['frozen'])

    def test_stale_memory_and_debugger_prevent_freeze(self):
        self.eden.current = '9999'
        self.assertFalse(self.call('freeze')['ok'])
        self.eden.current = '1250'
        self.plus.debug = 234
        result = self.call('freeze')
        self.assertFalse(result['ok'])
        self.assertIn('Detach', result['error'])
        self.assertFalse(self.plus.running)

    def test_other_process_freeze_not_silently_replayed(self):
        self.plus.pid = 678
        self.plus.starttime = '1111'
        self.plus.entries['old'] = {'id': 'old', 'name': 'Other game', 'address': '0xABC',
                                    'value': '50', 'type': 'u32', 'freeze': True}
        self.plus.running = True
        refused = self.call('freeze')
        self.assertFalse(refused['ok'])
        self.assertEqual(self.plus.pid, 678)
        self.plus.running = False
        allowed = self.call('freeze')
        self.assertTrue(allowed['ok'], allowed)
        self.assertEqual(self.plus.pid, 234)
        self.assertFalse(self.plus.entries['old']['freeze'])

    def test_restart_and_invalid_result_never_mutate(self):
        self.eden.alive = False
        self.assertFalse(self.call('freeze')['ok'])
        self.assertEqual(self.plus.calls, [])
        self.assertFalse(asyncio.run(self.harness.malory_eden_hit_action('freeze', '0x2340'))['ok'])


if __name__ == '__main__':
    unittest.main()
