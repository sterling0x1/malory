"""Native/Proton opt-in adapter parity without Decky or an attached game."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malory_native_adapter import NativeAdapter  # noqa: E402
from malory_target_core import TargetRegistry  # noqa: E402


class FakeMemscan:
    def __init__(self):
        self.calls = []

    def select_game_process(self, appid, pid):
        self.calls.append(('select', appid, pid))
        return {'PID': pid}

    def first_scan(self, appid, value, type_, option):
        self.calls.append(('first', appid, value, type_, option))
        return {'Count': 1, 'List': [['1000', '77']]}

    def fuzzy_first_scan(self, appid, type_):
        self.calls.append(('unknown', appid, type_))
        return {'Count': 0, 'List': []}

    def next_scan(self, value):
        self.calls.append(('next', value))
        return {'Count': 1, 'List': [['1000', '78']]}

    def fuzzy_next_scan(self, mode):
        self.calls.append(('fuzzy-next', mode))
        return {'Count': 10, 'List': []}

    def undo_scan(self):
        self.calls.append(('undo',))
        return {'Count': 2, 'List': [['1000', '77'], ['1004', '77']]}

    def refresh_values(self):
        return {'Count': 1, 'List': [['1000', '77']]}

    def reset_scan(self):
        self.calls.append(('reset',))

    def change_values(self, value, indexes):
        self.calls.append(('edit', value, indexes))
        return {'Count': 1, 'List': [['1000', value]]}


class NativeTargetTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ticks = {45: '500'}
        self.memscan = FakeMemscan()
        self.bridge_calls = []
        self.bridge_selected = None

        async def select(action, args):
            self.bridge_calls.append((action, args))
            if action == 'select':
                self.bridge_selected = args.copy()
            if action == 'session_get':
                return {'ok': True, 'result': self.bridge_selected}
            return {'ok': True}

        self.native = NativeAdapter(self.memscan, select,
                                    lambda pid: pid == 45,
                                    lambda pid: self.ticks.get(pid))
        self.registry = TargetRegistry(start_probe=lambda pid: self.ticks.get(pid))
        self.registry.register('native', scan=self.native.request)

    async def bind(self):
        result = await self.registry.bind('native', 45, {'appid': 123})
        self.assertTrue(result['ok'], result)
        return result['result']['token']

    async def test_native_requires_appid_and_verified_executable(self):
        self.assertFalse((await self.registry.bind('native', 45))['ok'])
        self.assertFalse((await self.registry.bind('native', 45, {'appid': 0}))['ok'])
        self.assertFalse((await self.registry.bind('native', 45, {'appid': 123, 'pid': 99}))['ok'])
        self.assertTrue((await self.registry.bind('native', 45, {'appid': 123}))['ok'])
        self.assertEqual(self.bridge_calls[-1], ('select', {'pid': 45, 'starttime': '500'}))

    async def test_threshold_and_live_rows(self):
        self.memscan.limit = 40
        self.memscan.set_render_results_threshold = lambda n: setattr(self.memscan, 'limit', n)
        def read(value):
            hits = [[str(1000+i), value] for i in range(68)]
            return {'Count':len(hits),'List':hits if len(hits)<self.memscan.limit else []}
        self.memscan.first_scan = lambda *args: read('1121')
        self.memscan.refresh_values = lambda: read('988')
        self.assertFalse(read('1121')['List'])
        token = await self.bind()
        for command, expected in [('first','1121'),('live','988')]:
            response = await self.registry.call('native','scan',command,
                         {'mode':'exact','value_type':'u32','value':'1121'} if command == 'first' else {},
                         token=token,require_session=True,unified=True)
            self.assertTrue(response['ok'],response)
            self.assertEqual(len(response['result']['rows']),68)
            self.assertEqual(response['result']['rows'][61],dict(address='0x1061',value=expected,address_space='host'))

    def test_invalid_result_does_not_shift_edit_index(self):
        with self.assertRaises(ValueError):
            self.native._rows({'Count':3,'List':[['1000',2],None,['1008',3]]})

    async def test_common_native_exact_scan_preserves_memscan(self):
        token = await self.bind()
        first = await self.registry.call('native', 'scan', 'first',
                       {'mode': 'exact', 'value_type': 'u32', 'value': '77'},
                       token=token, require_session=True, unified=True)
        self.assertTrue(first['ok'], first)
        self.assertEqual(self.memscan.calls[-1], ('first', 123, '77', 3, 0))
        self.assertEqual(first['result']['rows'][0]['address_space'], 'host')
        self.assertEqual(first['result']['rows'][0]['address'], '0x1000')
        nxt = await self.registry.call('native', 'scan', 'next', {'value': '78'},
                      token=token, require_session=True, unified=True)
        self.assertTrue(nxt['ok'], nxt)
        self.assertEqual(self.memscan.calls[-1], ('next', '78'))

    async def test_common_native_undo_uses_the_original_memscan_undo(self):
        token = await self.bind()
        await self.registry.call('native', 'scan', 'first', {'mode': 'exact', 'value_type': 'u32', 'value': '77'},
                                 token=token, require_session=True, unified=True)
        back = await self.registry.call('native', 'scan', 'undo', {}, token=token, require_session=True, unified=True)
        self.assertTrue(back['ok'], back)
        self.assertEqual(self.memscan.calls[-1], ('undo',))
        self.assertEqual(back['result']['backend_result']['count'], 2)

    async def test_native_unknown_and_stale_pid_are_isolated(self):
        token = await self.bind()
        self.assertTrue((await self.registry.call('native', 'scan', 'first',
                        {'mode': 'unknown', 'value_type': 'u16'}, token=token,
                        require_session=True, unified=True))['ok'])
        self.assertEqual(self.memscan.calls[-1], ('unknown', 123, 2))
        self.assertTrue((await self.registry.call('native', 'scan', 'next',
                        {'mode': 'increased'}, token=token,
                        require_session=True, unified=True))['ok'])
        self.assertEqual(self.memscan.calls[-1], ('fuzzy-next', 'increased'))
        self.ticks[45] = 'new'
        result = await self.registry.call('native', 'scan', 'first', {'value': '100'},
                                         token=token, require_session=True, unified=True)
        self.assertFalse(result['ok'])
        self.assertIn('restarted', result['error'])

    async def test_native_rejects_appid_mismatch(self):
        token = await self.bind()
        reply = await self.registry.call('native', 'scan', 'first',
                                         {'appid': 999, 'value': '50'},
                                         token=token, require_session=True, unified=True)
        self.assertFalse(reply['ok'])

    async def test_helper_switch_invalidates_native_scan(self):
        token = await self.bind()
        self.bridge_selected = {'pid': 46, 'starttime': '600'}
        reply = await self.registry.call('native', 'scan', 'first', {'value': '5'},
                                         token=token, require_session=True, unified=True)
        self.assertFalse(reply['ok'])
        self.assertIn('different process', reply['error'])
        self.assertNotIn(('first', 123, '5', 3, 0), self.memscan.calls)

    async def test_native_memory_receives_bound_identity(self):
        captured = []

        async def memory(action, args):
            captured.append((action, args))
            return {'ok': True, 'result': {'address': args.get('address')}}

        self.registry._adapters['native']['memory'] = memory
        token = await self.bind()
        result = await self.registry.call('native', 'memory', 'read', {'address': '0x1000'},
                                          token=token, require_session=True, unified=True)
        self.assertTrue(result['ok'], result)
        self.assertEqual(captured[0][1]['pid'], 45)
        self.assertEqual(captured[0][1]['appid'], 123)
        self.assertEqual(captured[0][1]['starttime'], '500')
        denied = await self.registry.call('native', 'memory', 'read',
                                          {'address': '0x1000', 'starttime': 'bogus'},
                                          token=token, require_session=True, unified=True)
        self.assertFalse(denied['ok'])
        self.assertEqual(len(captured), 1)

    async def test_legacy_invalidate_revokes_token(self):
        token = await self.bind()
        await self.registry.invalidate('native')
        result = await self.registry.call('native', 'scan', 'first', {'value': '1'},
                                          token=token, require_session=True, unified=True)
        self.assertFalse(result['ok'])

    async def test_failed_rebind_revokes_old_token(self):
        token = await self.bind()
        self.ticks[46] = '600'
        result = await self.registry.bind('native', 46, {'appid': 123})
        self.assertFalse(result['ok'])
        old = await self.registry.call('native', 'scan', 'first', {'value': '1'},
                                       token=token, require_session=True, unified=True)
        self.assertFalse(old['ok'])


if __name__ == '__main__':
    unittest.main()
