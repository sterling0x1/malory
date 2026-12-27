"""Exercise the real Decky RPC control flow without importing Decky itself."""
import ast
import asyncio
import hashlib
import importlib.util
import pathlib
import re
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
tree = ast.parse((ROOT / 'main.py').read_text(encoding='utf-8'))
plugin = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Plugin')
method = next(node for node in plugin.body if isinstance(node, ast.AsyncFunctionDef)
              and node.name == 'malory_arm64_patches')
spec = importlib.util.spec_from_file_location('arm64_patch_library', ROOT / 'malory_arm64_patch_library.py')
library_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(library_module)
scope = {'asyncio': asyncio, 'Arm64PatchLibraryError': library_module.Arm64PatchLibraryError,
         'ValueError': ValueError, 'OSError': OSError, 're': re}
exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])),
             '<real Decky ARM64 patch API>', 'exec'), scope)


class FakeBridge:
    def __init__(self):
        self.debugger_pid = 0

    async def request(self, name, args):
        assert name == 'debug_state'
        return {'ok': True, 'result': {'pid': self.debugger_pid}}


class FakeGuest:
    def __init__(self):
        self.state = 'running'
        self.calls = []
        self.reject_write = False
        self.relocated_address = '0x7200000000'
        self.fail_relocation = False
        self.code_enabled = False
        self.current_program = '0x0100000000010000'
        context = bytes.fromhex('1F2003D5' * 9)
        self.snapshot = {'address': '0x7100000000', 'original_bytes': '1F2003D5',
                         'replacement_bytes': 'C0035FD6', 'context_bytes': context.hex().upper(),
                         'context_sha256': hashlib.sha256(context).hexdigest()}

    def request(self, action, args):
        self.calls.append((action, args))
        if action == 'status':
            return {'ok': True, 'result': {'connected': True, 'state': self.state}}
        if action == 'pause':
            self.state = 'stopped'
            return {'ok': True, 'result': {'state': 'stopped'}}
        if action == 'continue':
            self.state = 'running'
            return {'ok': True, 'result': {'state': 'running'}}
        if action == 'patch_snapshot':
            return {'ok': True, 'result': self.snapshot}
        if action == 'program_identity':
            return {'ok': True, 'result': {'program_id': self.current_program}}
        if action == 'module_at':
            return {'ok': True, 'result': {
                'program_id': '0x0100000000010000', 'locator': {
                    'kind': 'module', 'name': 'Bravely.nss', 'index': 1,
                    'size': 0x10000, 'offset': 0}}}
        if action == 'resolve_patch_address':
            if self.fail_relocation or args['program_id'] != self.current_program:
                return {'ok': False, 'error': 'Different or unknown Switch Program ID'}
            return {'ok': True, 'result': {'address': self.relocated_address}}
        if action == 'patch_saved_inspect':
            return {'ok': True, 'result': {'address': args['address'],
                'state': 'enabled' if self.code_enabled else 'disabled'}}
        if action in ('patch_saved_apply', 'patch_saved_restore'):
            if self.reject_write:
                return {'ok': False, 'error': 'Wrong game fingerprint'}
            assert args['context_bytes'] == self.snapshot['context_bytes']
            self.code_enabled = action == 'patch_saved_apply'
            return {'ok': True, 'result': {'after': 'C0035FD6'}}
        raise AssertionError('Unexpected guest action: '+action)


class PatchRpcTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.guest = FakeGuest()
        self.bridge = FakeBridge()
        self.harness = type('RPC', (), {'malory_arm64_patches':scope['malory_arm64_patches']})()
        self.harness._arm64_patches = library_module.Arm64PatchLibrary(self.folder.name)
        self.harness._arm64_patch_lock = asyncio.Lock()
        self.harness._eden_guest = self.guest
        self.harness._plus = self.bridge
        self.harness._host_debug = self.bridge

    def tearDown(self):
        self.folder.cleanup()

    def call(self, action, args=None):
        async def inline_thread(fn, *a, **kw):
            return fn(*a, **kw)
        with patch.object(asyncio, 'to_thread', inline_thread):
            return asyncio.run(self.harness.malory_arm64_patches(action, args or {}))

    def test_save_apply_restore_with_guest_resume(self):
        saved = self.call('save', {'address':'0x7100000000','name':'No spending','game':'BD2'})
        self.assertTrue(saved['ok'], saved)
        self.assertEqual(self.guest.state, 'running')
        self.assertEqual(self.call('list')['result']['patches'][0]['name'], 'No spending')
        id = saved['result']['id']
        self.assertEqual(self.call('load',{'id':id})['result']['id'],id)
        self.assertTrue(self.call('apply', {'id':id})['ok'])
        self.assertTrue(self.call('restore', {'id':id})['ok'])
        self.assertEqual(self.guest.state, 'running')
        names = [name for name,_ in self.guest.calls]
        self.assertEqual(names.count('pause'), 3)
        self.assertEqual(names.count('continue'), 3)

    def test_rejects_host_debugger_and_still_resumes_on_patch_error(self):
        saved = self.call('save', {'address':'0x7100000000','name':'No spending','game':'BD2'})['result']
        self.bridge.debugger_pid = 909
        blocked = self.call('apply',{'id':saved['id']})
        self.assertFalse(blocked['ok'])
        self.bridge.debugger_pid = 0
        self.guest.reject_write = True
        blocked = self.call('apply',{'id':saved['id']})
        self.assertFalse(blocked['ok'])
        self.assertIn('fingerprint',blocked['error'])
        self.assertEqual(self.guest.state,'running')

    def test_relocates_module_before_instruction_write(self):
        saved = self.call('save', {'address':'0x7100000000','name':'No spending','game':'BD2'})['result']
        self.assertEqual(saved['version'], 2)
        self.assertEqual(saved['locator']['name'], 'Bravely.nss')
        result = self.call('apply', {'id': saved['id']})
        self.assertTrue(result['ok'], result)
        writes = [a for name, a in self.guest.calls if name == 'patch_saved_apply']
        self.assertEqual(writes[-1]['address'], self.guest.relocated_address)
        self.guest.fail_relocation = True
        refused = self.call('apply', {'id': saved['id']})
        self.assertFalse(refused['ok'])
        self.assertIn('Program ID', refused['error'])

    def test_legacy_patch_needs_manually_chosen_current_address(self):
        saved = self.call('save', {'address':'0x7100000000','name':'Legacy','game':'BD2'})['result']
        old = {k:v for k,v in saved.items() if k not in ('program_id', 'locator')}
        old['version'] = 1
        self.harness._arm64_patches._path(old['id']).write_text(__import__('json').dumps(old))
        denied = self.call('apply', {'id':old['id']})
        self.assertFalse(denied['ok'])
        self.assertIn('Legacy', denied['error'])
        self.assertTrue(self.call('apply', {'id':old['id'], 'address':'0x7100000000'})['ok'])

    def test_profile_shows_current_game_and_live_toggle_status(self):
        saved = self.call('save', {'address':'0x7100000000','name':'No spending','game':'BD2'})['result']
        profile = self.call('profile')
        self.assertTrue(profile['ok'], profile)
        self.assertEqual(profile['result']['program_id'], '0x0100000000010000')
        self.assertEqual(profile['result']['patches'][0]['state'], 'disabled')
        self.assertEqual(profile['result']['patches'][0]['live_address'], self.guest.relocated_address)
        self.assertTrue(self.call('apply', {'id':saved['id']})['ok'])
        self.assertEqual(self.call('profile')['result']['patches'][0]['state'], 'enabled')
        self.assertTrue(self.call('restore', {'id':saved['id']})['ok'])
        self.assertEqual(self.call('profile')['result']['patches'][0]['state'], 'disabled')

    def test_profile_filters_other_games_without_touching_their_code(self):
        saved = self.call('save', {'address':'0x7100000000','name':'BD2 only','game':'BD2'})['result']
        self.guest.current_program = '0x0100000000019999'
        checked = self.call('profile')
        self.assertTrue(checked['ok'], checked)
        self.assertEqual(checked['result']['patches'][0]['state'], 'other_game')
        self.assertFalse(any(action == 'patch_saved_inspect' for action, _ in self.guest.calls))
        self.assertFalse(self.call('apply', {'id':saved['id']})['ok'])

    def test_profile_offline_preserves_saved_patch_library(self):
        saved = self.call('save', {'address':'0x7100000000','name':'Offline','game':'BD2'})['result']
        original = self.guest.request
        self.guest.request = lambda action,args: {'ok': True, 'result':
            {'connected':False,'state':'disconnected'}} if action=='status' else original(action,args)
        profile = self.call('profile')
        self.assertTrue(profile['ok'], profile)
        self.assertFalse(profile['result']['connected'])
        self.assertEqual(profile['result']['patches'][0]['id'], saved['id'])

    def test_delete_works_offline_and_never_touches_guest_or_host_debugger(self):
        saved = self.call('save', {'address':'0x7100000000','name':'Offline','game':'BD2'})['result']
        other = self.call('save', {'address':'0x7100000000','name':'Keep','game':'BD2'})['result']
        self.guest.calls.clear()
        self.bridge.debugger_pid = 12345
        deleted = self.call('delete', {'id':saved['id']})
        self.assertTrue(deleted['ok'], deleted)
        self.assertFalse(self.harness._arm64_patches._path(saved['id']).exists())
        self.assertTrue(self.harness._arm64_patches._path(other['id']).exists())
        self.assertEqual(self.guest.calls, [], 'file delete must never attach to the guest')
        self.assertFalse(self.call('delete', {'id':saved['id']})['ok'], 'already removed file must report an error')
        self.assertFalse(self.call('delete', {'id':'../other'})['ok'], 'paths must not be accepted')


if __name__ == '__main__':
    unittest.main()
