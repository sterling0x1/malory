"""Persistent user patch files must load safely and resist mismatched code."""
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('malory_arm64_patch_library', ROOT / 'malory_arm64_patch_library.py')
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class SavedArm64Patches(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.library = module.Arm64PatchLibrary(self.folder.name)
        self.context = bytes.fromhex('1F2003D5' * 9)
        self.snapshot = {'address': '0x7100000000', 'original_bytes': '1F2003D5',
                         'replacement_bytes': 'C0035FD6', 'context_bytes': self.context.hex().upper(),
                         'context_sha256': hashlib.sha256(self.context).hexdigest(),
                         'program_id': '0x0100000000010000',
                         'locator': {'kind': 'module', 'name': 'Bravely.nss',
                                     'index': 1, 'size': 0x10000, 'offset': 0}}

    def tearDown(self):
        self.folder.cleanup()

    def test_roundtrip_file_is_persistent_after_reconstructing_library(self):
        saved = self.library.save('No shop payment', 'Bravely Default II', self.snapshot)
        self.assertEqual(len(saved['id']), 32)
        self.assertEqual(self.library.list()[0]['id'], saved['id'])
        new_session = module.Arm64PatchLibrary(self.folder.name)
        loaded = new_session.load(saved['id'])
        self.assertEqual(loaded, saved)
        self.assertEqual(saved['version'], 2)
        self.assertTrue((new_session.directory / (saved['id'] + '.rpatch')).is_file())

    def test_rename_changes_only_the_name(self):
        saved = self.library.save('Old name', 'Bravely Default II', self.snapshot)
        renamed = self.library.rename(saved['id'], '  New   name ')
        self.assertEqual(renamed['name'], 'New name')
        loaded = self.library.load(saved['id'])
        self.assertEqual({k: v for k, v in loaded.items() if k != 'name'}, {k: v for k, v in saved.items() if k != 'name'})
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.rename(saved['id'], '   ')
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.rename('0' * 32, 'x')

    def test_file_validation_rejects_tampered_instruction_and_filename(self):
        saved = self.library.save('NOP', 'Bravely Default II', self.snapshot)
        path = self.library.directory / (saved['id'] + '.rpatch')
        broken = dict(saved, original_bytes='00000000')
        path.write_text(json.dumps(broken), encoding='utf-8')
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.load(saved['id'])
        self.assertEqual(self.library.list(), [])
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.load('../../secret')

    def test_invalid_snapshot_rejected_before_any_file_written(self):
        wrong = dict(self.snapshot, context_sha256='0'*64)
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.save('No shop payment', 'Game', wrong)
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.save(' ', 'Game', self.snapshot)
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.save('Not portable', 'Game', {k:v for k,v in self.snapshot.items() if k!='locator'})
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.save('Wrong locator', 'Game', dict(self.snapshot, locator={'kind':'module','name':'X','index':0,'offset':9,'size':100}))
        self.assertEqual(self.library.list(), [])

    def test_v1_existing_file_still_loads_without_upgrading(self):
        record = self.library.save('Old original', 'BD2', self.snapshot)
        old = {k:v for k,v in record.items() if k not in ('program_id','locator')}
        old['version'] = 1
        (self.library.directory / (record['id']+'.rpatch')).write_text(json.dumps(old), encoding='utf-8')
        self.assertEqual(self.library.load(record['id']), old)

    def test_delete_removes_exact_file_from_disk_and_saved_list(self):
        first = self.library.save('No spending', 'BD2', self.snapshot)
        second = self.library.save('JP multiplier', 'BD2', self.snapshot)
        removed = self.library.delete(first['id'])
        self.assertEqual(removed, {'id': first['id'], 'name': first['name'], 'deleted': True})
        self.assertFalse(self.library._path(first['id']).exists())
        self.assertEqual([p['id'] for p in self.library.list()], [second['id']])
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.delete(first['id'])
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.delete('../../anything')

    def test_delete_refuses_symlink_and_does_not_follow_other_file(self):
        saved = self.library.save('Original', 'BD2', self.snapshot)
        import pathlib
        other = pathlib.Path(self.folder.name) / 'keep.txt'
        other.write_text('important', encoding='utf-8')
        self.library._path(saved['id']).unlink()
        self.library._path(saved['id']).symlink_to(other)
        with self.assertRaises(module.Arm64PatchLibraryError):
            self.library.delete(saved['id'])
        self.assertEqual(other.read_text(encoding='utf-8'), 'important')


if __name__ == '__main__':
    unittest.main()
