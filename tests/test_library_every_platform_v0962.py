"""Every patch Malory saves reaches the Library: one save per platform through its real store, then the real
malory_library RPC (main.py) lists it, exports it, and deletes / renames it through the right store.
(0.9.4-alpha.23: PC code patches were missing from Library › All and from the export; PS3 / PSP items were listed
but could not be deleted or renamed there, and were missing from the export too.)"""
import ast
import hashlib
import asyncio
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_library_all as library_all  # noqa: E402
from malory_arm64_patch_library import Arm64PatchLibrary, Arm64PatchLibraryError  # noqa: E402
from malory_azahar_cheats import CheatLibrary  # noqa: E402
from malory_patch_library import PatchLibrary, PatchLibraryError  # noqa: E402
from malory_pc_patch_library import PcPatchLibrary  # noqa: E402

LOCATOR = {'kind': 'module', 'index': 0, 'size': 0x10000, 'offset': 0x1000, 'name': 'main'}

with open(os.path.join(ROOT, 'main.py'), encoding='utf-8') as source:
    MODULE = ast.parse(source.read())
PLUGIN = next(n for n in MODULE.body if isinstance(n, ast.ClassDef) and n.name == 'Plugin')
METHOD = next(n for n in PLUGIN.body if isinstance(n, ast.AsyncFunctionDef) and n.name == 'malory_library')


class Debugger:
    """Stands in for the PS3 / PSP debugger: a running game with this serial (or none)."""

    def __init__(self, serial, log):
        self.serial, self.log = serial, log

    def request(self, action, args):
        self.log.append((action, dict(args)))
        if action == 'patch_list':
            return ({'ok': True, 'result': {'serial': self.serial, 'patches': []}} if self.serial
                    else {'ok': False, 'error': 'No game'})
        return {'ok': True, 'result': {'note': 'Removed from the running game now.'}}


class Service:
    def __init__(self, log):
        self.log = log

    def request(self, action, args):
        self.log.append((action, dict(args)))
        return {'ok': True, 'result': {}}


class AsyncService(Service):
    """The N64 live path (alpha.43): async, hands Library patch actions on to the RMG service."""

    async def request(self, action, args):
        return Service.request(self, action, args)


class EveryPlatform(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        d = self.dir
        # GBA / DS / PS1 / PS2: the shared code-patch store (what GbaDebugger library_save writes)
        self.code = PatchLibrary(os.path.join(d, 'gba-patches', 'library'))
        for platform, key in (('gba', 'AGBE'), ('ds', 'ADSE'), ('ps1', 'SLUS00001'), ('ps2', 'SLUS20001')):
            self.code.save(platform, key, f'{platform} game', [{'name': f'{platform} patch', 'address': '0x08000100',
                           'thumb': False, 'original_hex': '00000000', 'patched_hex': '01000000', 'keep': True}])
        # Switch: ARM64 patch library
        self.arm64 = Arm64PatchLibrary(d)
        context = '1F2003D5' * 4 + 'E00300AA' + '1F2003D5' * 4
        self.arm64.save('Switch patch', 'Switch game', {
            'address': '0x80001000', 'program_id': '0x0100000000010000', 'locator': LOCATOR,
            'original_bytes': 'E00300AA', 'replacement_bytes': '1F2003D5', 'context_bytes': context,
            'context_sha256': hashlib.sha256(bytes.fromhex(context)).hexdigest()})
        # 3DS: code patches are saved as Azahar cheats
        self.cheats = CheatLibrary(os.path.join(d, 'azahar-cheats'))
        self.cheats.save('0004000000030000', {'title_id': '0004000000030000', 'name': '3DS game',
                         'cheats': [{'id': 'c1', 'name': '3DS patch', 'enabled': True, 'lines': ['00100000 00000001']}]})
        # PC: native x86 code patches
        PcPatchLibrary(d).request('save', {'appid': '480', 'address': '0x401000', 'before': '74 05', 'after': '90 90',
                                           'name': 'PC patch'})
        # PS3 / PSP: values and patches (what Rpcs3Service / PpssppService / their debuggers write)
        for sub, rows in (('rpcs3-cheats', [{'id': 'v3', 'name': 'PS3 value', 'address': '0x20000000', 'value': '9', 'enabled': True}]),
                          ('rpcs3-patches', [{'id': 'p3', 'name': 'PS3 patch', 'address': '0x00010000', 'before': '38600001', 'after': '60000000', 'enabled': True}]),
                          ('ppsspp-cheats', [{'id': 'vp', 'name': 'PSP value', 'address': '0x08A00000', 'value': '5', 'enabled': True}]),
                          ('ppsspp-patches', [{'id': 'pp', 'name': 'PSP patch', 'address': '0x08804000', 'before': '0100023C', 'after': '00000000', 'enabled': True}]),
                          ('rmg-patches', [{'id': 'np', 'name': 'N64 patch', 'address': '0x80100204', 'before': '24420001', 'after': '00000000', 'enabled': True, 'game': 'SUPER MARIO 64'}]),
                          ('cemu-patches', [{'id': 'wp', 'name': 'Wii U patch', 'address': '0x021D42C4', 'before': '918AD04C', 'after': '60000000', 'enabled': True, 'game': 'Pinball', 'checksum': '0x1BB9A1B3'}])):
            os.makedirs(os.path.join(d, sub))
            serial = ('BLUS30001' if sub.startswith('rpcs3') else '635A2BFF-8B022326' if sub.startswith('rmg')
                      else '0005000010183600' if sub.startswith('cemu') else 'ULUS10041')
            with open(os.path.join(d, sub, serial + '.json'), 'w') as f:
                json.dump(rows, f)
        self.log = []
        scope = {'asyncio': asyncio, 'os': os, 'library_all': library_all, 'PatchLibraryError': PatchLibraryError,
                 'Arm64PatchLibraryError': Arm64PatchLibraryError,
                 'decky': types.SimpleNamespace(DECKY_PLUGIN_SETTINGS_DIR=d)}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[METHOD], type_ignores=[])), '<main>', 'exec'), scope)
        self.plugin = types.SimpleNamespace(
            _code_patches=self.code, _arm64_patches=self.arm64, _cheat_titles=self.cheats,
            _arm64_patch_lock=asyncio.Lock(), _pc_patches=None,
            _rpcs3=Service(self.log), _ppsspp=Service(self.log), _rmg=Service(self.log), _cemu=Service(self.log),
            _n64_live=AsyncService(self.log),
            _rpcs3_debug=Debugger('BLUS30001', self.log), _ppsspp_debug=Debugger(None, self.log))
        self.call = lambda action, **args: asyncio.run(scope['malory_library'](self.plugin, action, args))

    def test_every_platform_is_listed(self):
        view = self.call('overview')
        self.assertTrue(view['ok'], view)
        seen = {(g['platform'], g['kind']) for g in view['result']['groups']}
        for want in (('gba', 'patches'), ('ds', 'patches'), ('ps1', 'patches'), ('ps2', 'patches'),
                     ('switch', 'patches'), ('3ds', 'cheats'), ('pc', 'patches'),
                     ('ps3', 'patches'), ('ps3', 'values'), ('psp', 'patches'), ('psp', 'values'), ('n64', 'patches'), ('wiiu', 'patches')):
            self.assertIn(want, seen, f'{want} missing from Library › All')
        pc = next(g for g in view['result']['groups'] if g['platform'] == 'pc')
        self.assertEqual((pc['key'], pc['items'][0]['name'], pc['items'][0]['detail']), ('480', 'PC patch', '7405 → 9090'))

    def test_export_has_every_store(self):
        reply = self.call('export')
        self.assertTrue(reply['ok'], reply)
        with open(reply['result']['path'], encoding='utf-8') as f:
            bundle = json.load(f)
        for key in ('code_patches', 'switch_patches', '3ds_titles', 'rpcs3-cheats', 'rpcs3-patches',
                    'ppsspp-cheats', 'ppsspp-patches', 'pc-patches', 'rmg-patches', 'cemu-patches'):
            self.assertIn(key, bundle['records'], key)
        self.assertEqual(bundle['records']['pc-patches']['480'][0]['name'], 'PC patch')
        self.assertEqual(bundle['records']['ppsspp-patches']['ULUS10041'][0]['name'], 'PSP patch')
        self.assertEqual({g['platform'] for g in bundle['groups']} >= {'pc', 'ps3', 'psp'}, True)

    def test_pc_rename_and_delete_from_the_library(self):
        pid = next(g for g in self.call('overview')['result']['groups'] if g['platform'] == 'pc')['items'][0]['id']
        renamed = self.call('rename', platform='pc', key='480', kind='patches', id=pid, name='Infinite jumps')
        self.assertTrue(renamed['ok'], renamed)
        pc = next(g for g in renamed['result']['groups'] if g['platform'] == 'pc')
        self.assertEqual(pc['items'][0]['name'], 'Infinite jumps')
        gone = self.call('delete', platform='pc', key='480', kind='patches', id=pid)
        self.assertFalse(any(g['platform'] == 'pc' for g in gone['result']['groups']))

    def test_ps3_psp_routing(self):
        ok = self.call('delete', platform='ps3', key='BLUS30001', kind='patches', id='p3')
        self.assertTrue(ok['ok'], ok)
        self.assertIn(('patch_delete', {'id': 'p3', 'name': None}), self.log, 'through the PS3 debugger (RPCS3 files too)')
        self.assertEqual(ok['result']['note'], 'Removed from the running game now.')
        refused = self.call('delete', platform='psp', key='ULUS10041', kind='patches', id='pp')
        self.assertFalse(refused['ok'])
        self.assertIn('Start this game in PPSSPP', refused['error'])
        self.call('rename', platform='psp', key='ULUS10041', kind='values', id='vp', name='Gil')
        self.assertIn(('cheat_rename', {'serial': 'ULUS10041', 'id': 'vp', 'name': 'Gil'}), self.log,
                      'values: Malory\'s own store, no game needed')
        self.call('rename', platform='n64', key='635A2BFF-8B022326', kind='values', id='vn', name='Lives')
        self.assertIn(('cheat_rename', {'serial': '635A2BFF-8B022326', 'id': 'vn', 'name': 'Lives'}), self.log,
                      'N64 values (alpha.29) go to the RMG service')
        self.call('delete', platform='n64', key='635A2BFF-8B022326', kind='patches', id='np')
        self.assertIn(('patch_delete', {'serial': '635A2BFF-8B022326', 'id': 'np', 'name': None}), self.log,
                      'N64 patches (alpha.41) go to the RMG service too, no game needed')


if __name__ == '__main__':
    unittest.main()
