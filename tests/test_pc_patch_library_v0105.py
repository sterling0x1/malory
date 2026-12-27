"""Saved PC code patches: module-relative so they survive a restart at another base."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_pc_patch_library import PcPatchLibrary, module_at  # noqa: E402

GAME = '/home/deck/.steam/steamapps/common/Game/Game.exe'


def maps(base):
    return (f'{base:x}-{base + 0x1000:x} r--p 00000000 08:01 7 {GAME}\n'
            f'{base + 0x1000:x}-{base + 0x200000:x} r-xp 00001000 08:01 7 {GAME}\n'
            f'7f0000000000-7f0000100000 rw-p 00000000 00:00 0 \n')


class PcPatches(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='rp-pcp-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.base = 0x140000000
        self.lib = PcPatchLibrary(self.dir, maps=lambda pid: maps(self.base))

    def ok(self, action, **args):
        r = self.lib.request(action, {'appid': '1245620', **args})
        self.assertTrue(r['ok'], r)
        return r['result']

    def test_save_resolve_after_restart_rename_delete(self):
        saved = self.ok('save', pid=42, address='0x140012340', before='2B C8', after='90 90', name='No damage')
        patch = saved['patch']
        self.assertEqual((patch['module'], patch['offset'], patch['before'], patch['after']),
                         ('Game.exe', 0x12340, '2BC8', '9090'))
        self.base = 0x150000000                         # the game restarted at another base
        self.assertEqual(self.ok('resolve', pid=43, id=patch['id'])['address'], '0x150012340')
        self.assertEqual(self.ok('rename', id=patch['id'], name='God mode')['patches'][0]['name'], 'God mode')
        self.assertEqual(self.ok('list')['patches'][0]['name'], 'God mode')
        self.assertEqual(self.ok('delete', id=patch['id'])['patches'], [])

    def test_anonymous_memory_keeps_the_absolute_address(self):
        patch = self.ok('save', pid=42, address='0x7F0000000100', before='C3', after='90')['patch']
        self.assertIsNone(patch['module'])
        self.assertEqual(self.ok('resolve', pid=42, id=patch['id'])['address'], '0x7F0000000100')

    def test_rejects_bad_patches(self):
        for before, after in (('2BC8', '90'), ('2BC8', '2BC8'), ('ZZ', '90'), ('', '')):
            r = self.lib.request('save', {'appid': '1', 'pid': 42, 'address': '0x140012340', 'before': before, 'after': after})
            self.assertFalse(r['ok'], (before, after))
        self.assertFalse(self.lib.request('list', {'appid': '../etc'})['ok'], 'appid is a number, never a path')

    def test_module_missing_after_restart_is_reported(self):
        patch = self.ok('save', pid=42, address='0x140012340', before='2BC8', after='9090')['patch']
        self.lib.maps = lambda pid: '7f0000000000-7f0000100000 rw-p 00000000 00:00 0 \n'
        r = self.lib.request('resolve', {'appid': '1245620', 'pid': 1, 'id': patch['id']})
        self.assertFalse(r['ok'])
        self.assertIn('Game.exe', r['error'])

    def test_module_at(self):
        self.assertEqual(module_at(maps(0x140000000), 0x140012340), (GAME, 0x140000000))
        self.assertEqual(module_at(maps(0x140000000), 0x7F0000000100), (None, None))


if __name__ == '__main__':
    unittest.main()
