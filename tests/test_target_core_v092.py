"""Backend-independent target registry and PID-reuse safety tests."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malory_target_core import TargetRegistry  # noqa: E402


class TargetRegistryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.starts = {71: '123', 72: '456'}
        self.calls = []
        self.registry = TargetRegistry(start_probe=lambda pid: self.starts.get(pid))

        async def scan(action, args):
            self.calls.append(('scan', action, args))
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            if action == 'numeric-first':
                return {'ok': True, 'result': {'scan_matches': [
                    {'address': '+0x20', 'value': '99'}], 'scan_count': 1,
                    'scan_page': 1, 'scan_pages': 1}}
            return {'ok': True, 'result': {'echo': action, 'args': args}}

        async def debug(action, args):
            self.calls.append(('debug', action, args))
            return {'ok': True, 'result': {'echo': action}}

        async def memory(action, args):
            self.calls.append(('memory', action, args))
            return {'ok': True, 'result': {'address': args['address'], 'bytes': [1, 2]}}

        self.registry.register('azahar', scan=scan, debug=debug, memory=memory,
                               pointers=scan)
        self.registry.register('eden', scan=scan, debug=debug, memory=memory)
        self.registry.register('mgba', scan=scan)
        self.registry.register('vbam', scan=scan)
        self.registry.register('duckstation', scan=scan)
        self.registry.register('native')

    async def test_catalog_declares_capabilities_and_migration(self):
        items = {row['id']: row for row in self.registry.catalog()['targets']}
        self.assertEqual(set(items), {'mesen-nes', 'native', 'mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2', 'xemu', 'eden', 'azahar',
                                      'rpcs3', 'ppsspp', 'rmg', 'cemu', 'dolphin', 'retroarch'})
        self.assertEqual((items['xemu']['system'], items['xemu']['debugger']), ('Xbox', False), 'Xbox: scan first')
        self.assertEqual(items['rpcs3']['system'], 'PS3')
        self.assertEqual((items['rmg']['system'], items['rmg']['debugger']), ('N64', False))
        self.assertEqual(items['ppsspp']['system'], 'PSP')
        self.assertEqual(items['azahar']['architecture'], 'ARM11/Thumb')
        self.assertEqual(items['azahar']['unified_channels'], ['debug', 'memory', 'pointers', 'scan'])
        self.assertEqual(items['native']['unified_channels'], [], 'host must not pretend to have a migrated RPC')
        self.assertFalse(items['eden']['pointers'], 'guest pointer scanning is not yet implemented')
        self.assertEqual(items['duckstation']['unified_channels'], ['scan'])
        self.assertTrue(items['duckstation']['debugger'], 'Phase 2 advertises MIPS debugger support')

    async def test_ps1_scan_is_bound_to_the_game_and_does_not_expose_debugger(self):
        async def ps1_scan(action, args):
            self.calls.append(('ps1', action, args))
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            if action == 'status':
                return {'ok': True, 'result': {'game': 'Crash Bandicoot 2', 'code': 'SCUS_941.54',
                                               'rom_title': 'Crash Bandicoot 2', 'rom_code': 'SCUS_941.54'}}
            if action == 'first':
                return {'ok': True, 'result': {'rows': [{'address': '0x80000100', 'value': 77}],
                                               'count': 1, 'page': 1, 'pages': 1}}
            return {'ok': True, 'result': {}}

        self.registry._adapters['duckstation']['scan'] = ps1_scan
        bound = await self.registry.bind('duckstation', 71)
        self.assertTrue(bound['ok'], bound)
        self.assertEqual(bound['result']['game_identity'], ('Crash Bandicoot 2', 'SCUS_941.54'))
        token = bound['result']['token']
        reply = await self.registry.call('duckstation', 'scan', 'first',
                                         {'value_type': 'u32', 'mode': 'exact', 'value': '77'},
                                         token=token, require_session=True, unified=True)
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(self.calls[-1], ('ps1', 'first', {'bits': 32, 'mode': 'exact', 'value': '77'}))
        self.assertEqual(reply['result']['rows'][0]['address_space'], 'guest')
        self.assertEqual(reply['result']['rows'][0]['address'], '0x80000100')
        self.assertFalse((await self.registry.call('duckstation', 'debug', 'connect', {},
                                                    token=token, require_session=True))['ok'])
        invalid = await self.registry.call('duckstation', 'scan', 'first',
                                           {'value_type': 'f32', 'mode': 'exact', 'value': '1.0'},
                                           token=token, require_session=True, unified=True)
        self.assertFalse(invalid['ok'])

    async def test_legacy_route_preserves_exact_arguments_and_reply(self):
        reply = await self.registry.call('azahar', 'scan', 'first', {'type': 3, 'value': '100'})
        self.assertEqual(reply, {'ok': True, 'result': {
            'echo': 'first', 'args': {'type': 3, 'value': '100'}}})
        self.assertEqual(self.calls[-1], ('scan', 'first', {'type': 3, 'value': '100'}))

    async def test_binding_requires_same_pid_and_starttime(self):
        bound = await self.registry.bind('azahar', 71)
        self.assertTrue(bound['ok'], bound)
        token = bound['result']['token']
        self.assertTrue((await self.registry.call('azahar', 'debug', 'status', {},
                                                   token=token, require_session=True))['ok'])
        self.assertFalse((await self.registry.call('azahar', 'debug', 'status', {'pid': 72},
                                                    token=token, require_session=True))['ok'])
        self.assertFalse((await self.registry.call('eden', 'scan', 'status', {},
                                                    token=token, require_session=True))['ok'])
        self.starts[71] = '999'  # same PID recycled by Linux
        result = await self.registry.call('azahar', 'scan', 'first', {}, token=token,
                                          require_session=True)
        self.assertFalse(result['ok'])
        self.assertIn('restarted', result['error'])
        self.assertNotEqual(self.calls[-1][1], 'first', 'must reject before reaching the backend')

    async def test_rebinding_revokes_old_token_and_release_invalidates(self):
        first = (await self.registry.bind('azahar', 71))['result']['token']
        second = (await self.registry.bind('azahar', 72))['result']['token']
        self.assertNotEqual(first, second)
        self.assertFalse((await self.registry.call('azahar', 'scan', 'first', {},
                                                   token=first, require_session=True))['ok'])
        self.assertTrue((await self.registry.release('azahar', second))['ok'])
        self.assertFalse((await self.registry.call('azahar', 'scan', 'first', {},
                                                   token=second, require_session=True))['ok'])

    async def test_invalid_targets_do_not_forward(self):
        self.assertFalse((await self.registry.bind('unknown', 71))['ok'])
        self.assertFalse((await self.registry.bind('native', 71))['ok'])
        self.assertFalse((await self.registry.call('native', 'debug', 'patch', {}))['ok'])
        self.assertFalse((await self.registry.call('azahar', 'scan', '', {}))['ok'])

    async def test_unified_scan_command_maps_types_and_normalises_rows(self):
        token = (await self.registry.bind('eden', 71))['result']['token']
        reply = await self.registry.call('eden', 'scan', 'first',
                                         {'value_type': 'f32', 'mode': 'exact',
                                          'value': '12.5', 'budget_mib': 256},
                                         token=token, require_session=True, unified=True)
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(self.calls[-1], ('scan', 'numeric-first',
                         {'value': '12.5', 'budget_mib': 256, 'kind': 'exact',
                          'width': 4, 'type': 'f32'}))
        normalized = reply['result']
        self.assertEqual((normalized['target'], normalized['operation'], normalized['address_space']),
                         ('eden', 'first', 'backing'))
        self.assertEqual(normalized['rows'], [{'address': '+0x20', 'value': '99', 'address_space': 'backing'}])
        self.assertEqual(normalized['count'], 1)

    async def test_game_identity_is_normalised_without_inventing_title(self):
        async def scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            if action == 'status':
                return {'ok': True, 'result': {
                    'game': {'name': '3DS Test', 'title_id': '0004000000000001',
                             'icon': 'data:image/png;base64,AA'}}}
            return {'ok': True, 'result': {}}

        self.registry._adapters['azahar']['scan'] = scan
        token = (await self.registry.bind('azahar', 71))['result']['token']
        r = await self.registry.call('azahar', 'scan', 'status', {}, token=token,
                                     require_session=True, unified=True)
        self.assertEqual(r['result']['game']['name'], '3DS Test')
        self.assertEqual(r['result']['game']['source'], 'azahar')
        self.assertEqual(r['result']['game']['title_id'], '0004000000000001')

        async def gba_scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            return {'ok': True, 'result': {'game': 'POKEMON EMERALD', 'code': 'BPEE'}}

        self.registry._adapters['mgba']['scan'] = gba_scan
        gba_token = (await self.registry.bind('mgba', 72))['result']['token']
        gba = await self.registry.call('mgba', 'scan', 'status', {}, token=gba_token,
                                       require_session=True, unified=True)
        self.assertEqual(gba['result']['game']['name'], 'POKEMON EMERALD')
        self.assertEqual(gba['result']['game']['product_code'], 'BPEE')

    async def test_unified_azahar_and_gba_translate_without_changing_legacy_calls(self):
        az = (await self.registry.bind('azahar', 71))['result']['token']
        self.assertTrue((await self.registry.call('azahar', 'scan', 'next',
                        {'mode': 'increased-by', 'value': '2'},
                        token=az, require_session=True, unified=True))['ok'])
        self.assertEqual(self.calls[-1], ('scan', 'next', {'op': 'increased-by', 'value': '2'}))
        gba = (await self.registry.bind('mgba', 71))['result']['token']
        self.assertTrue((await self.registry.call('mgba', 'scan', 'first',
                        {'value_type': 'u16', 'mode': 'xor', 'value': '25'},
                        token=gba, require_session=True, unified=True))['ok'])
        self.assertEqual(self.calls[-1], ('scan', 'first', {'bits': 16, 'mode': 'xor', 'value': '25'}))
        bad = await self.registry.call('mgba', 'scan', 'first',
                                       {'value_type': 'f32', 'value': '1'},
                                       token=gba, require_session=True, unified=True)
        self.assertFalse(bad['ok'])

    async def test_unified_memory_and_debug_share_target_identity(self):
        token = (await self.registry.bind('azahar', 72))['result']['token']
        reply = await self.registry.call('azahar', 'memory', 'read',
                                         {'address': '0x08000100', 'length': 2},
                                         token=token, require_session=True, unified=True)
        self.assertTrue(reply['ok'])
        self.assertEqual(reply['result']['address_space'], 'guest')
        self.assertEqual(self.calls[-1][0], 'memory')
        self.assertFalse((await self.registry.call('azahar', 'memory', 'disassemble', {},
                                                   token=token, require_session=True, unified=True))['ok'])

    async def test_gba_debug_receives_only_server_bound_process_and_rom(self):
        async def scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            if action == 'status':
                return {'ok': True, 'result': {'game': 'POKEMON EMERALD', 'code': 'BPEE'}}
            return {'ok': True, 'result': {}}

        async def debug(action, args):
            self.calls.append(('gba-debug', action, args))
            return {'ok': True, 'result': {'connected': action == 'connect'}}

        self.registry._adapters['mgba'] = {'scan': scan, 'debug': debug}
        binding = (await self.registry.bind('mgba', 71))['result']
        self.assertEqual(binding['game_identity'], ('POKEMON EMERALD', 'BPEE'))
        result = await self.registry.call('mgba', 'debug', 'connect',
                                          {'__bound_pid': 72, '__bound_game': ('wrong', 'XXXX')},
                                          token=binding['token'], require_session=True, unified=True)
        self.assertTrue(result['ok'])
        payload = self.calls[-1][2]
        self.assertEqual(payload['__bound_pid'], 71)
        self.assertEqual(payload['__bound_game'], ('POKEMON EMERALD', 'BPEE'))
        self.starts[71] = 'restarted'
        self.assertFalse((await self.registry.call('mgba', 'debug', 'patch_apply', {},
                         token=binding['token'], require_session=True))['ok'])

    async def test_guest_pointer_channel_uses_backend_and_session(self):
        token = (await self.registry.bind('azahar', 71))['result']['token']
        response = await self.registry.call('azahar', 'pointers', 'scan',
                                            {'address': '0x08000100', 'depth': 2},
                                            token=token, require_session=True, unified=True)
        self.assertTrue(response['ok'])
        self.assertEqual(self.calls[-1], ('scan', 'pointer-scan',
                                         {'address': '0x08000100', 'depth': 2}))


if __name__ == '__main__':
    unittest.main()
