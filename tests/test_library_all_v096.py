import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import malory_library_all as L
from malory_patch_library import PatchLibrary
from malory_azahar_cheats import CheatLibrary


class Arm64Stub:
    def list(self):
        return [{'id': 'a' * 32, 'name': 'No cooldown', 'game': 'Some Switch Game', 'address': '0x1000',
                 'original_bytes': '1F2003D5', 'replacement_bytes': '00000000'}]


class Overview(unittest.TestCase):
    def test_every_platform_in_one_view_and_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            patches = PatchLibrary(f'{d}/p')
            patches.save('ps1', 'SCUS_941.54', 'Crash 2', [{'address': '0x80001008', 'original_hex': '000082AC', 'patched_hex': '00000000'}])
            patches.save('gba', 'AXVE', 'Pokemon', [{'address': '0x08000100', 'original_hex': '0000A0E1', 'patched_hex': '0100A0E3'}])
            cheats = CheatLibrary(f'{d}/c')
            cheats.save('0004000000123400', {'title_id': '0004000000123400', 'name': 'Zelda', 'cheats': [{'id': 'x', 'name': 'Inf hearts', 'enabled': True}]})
            Path(f'{d}/pointers.json').write_text(json.dumps({'1234': [{'module': 'game.exe', 'module_offset': '0x10', 'offsets': ['0x4', '0x8']}]}))
            data = L.backup_snapshot(patches, Arm64Stub(), cheats, f'{d}/pointers.json')
            self.assertEqual({g['platform'] for g in data['groups']}, {'ps1', 'gba', 'switch', '3ds', 'pc'})
            self.assertEqual(data['total'], 5)
            ps1 = next(g for g in data['groups'] if g['platform'] == 'ps1')
            self.assertEqual((ps1['game'], ps1['items'][0]['detail']), ('Crash 2', '000082AC → 00000000'))
            out = L.export_bundle(f'{d}/exports', data)
            self.assertEqual(json.loads(Path(out['path']).read_text())['total'], 5)
            self.assertNotEqual(out['path'], L.export_bundle(f'{d}/exports', data)['path'])

    def test_rename_and_delete_in_every_store(self):
        with tempfile.TemporaryDirectory() as d:
            cheats = CheatLibrary(f'{d}/c')
            cheats.save('0004000000123400', {'title_id': '0004000000123400', 'name': 'Zelda',
                                             'cheats': [{'id': 'x', 'name': 'Inf hearts'}, {'id': 'y', 'name': 'Other'}]})
            cheats.rename('0004000000123400', 'x', '  Infinite   hearts ')
            self.assertEqual(cheats.load('0004000000123400')['cheats'][0]['name'], 'Infinite hearts')
            with self.assertRaises(ValueError):
                cheats.rename('0004000000123400', 'x', ' ')
            with self.assertRaises(ValueError):
                cheats.rename('0004000000123400', 'zzz', 'A')
            cheats.remove('0004000000123400', 'y')
            self.assertEqual([c['id'] for c in cheats.load('0004000000123400')['cheats']], ['x'])
            data = L.overview(PatchLibrary(f'{d}/p'), Arm64Stub(), cheats, f'{d}/nope.json')
            self.assertTrue(all(i['renamable'] and i['deletable'] for g in data['groups'] for i in g['items']))

    def test_missing_stores_do_not_blank_the_view(self):
        with tempfile.TemporaryDirectory() as d:
            class Broken:
                def list(self): raise RuntimeError('bad')
            data = L.overview(PatchLibrary(f'{d}/none'), Broken(), CheatLibrary(f'{d}/none2'), f'{d}/nope.json')
            self.assertEqual(data['groups'], [])


if __name__ == '__main__':
    unittest.main()
