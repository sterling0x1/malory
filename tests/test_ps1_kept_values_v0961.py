"""0.9.4-alpha.61: "Add to patches" on a PS1 Find result — a kept value in the game's patch library.

No GDB connection: the value is written straight into DuckStation's RAM (peek/poke) and written back whenever the game
changes it, until it is switched off (released: nothing written back) or deleted.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from malory_ps1_debug import Ps1Debugger  # noqa: E402

BASE = 0x80000000


class FakeRam:
    def __init__(self):
        self.ram = bytearray(0x200000)
        self.writes = 0

    def __call__(self, address, length):
        o = address & 0x1FFFFF
        return bytes(self.ram[o:o + length])

    def poke(self, address, data):
        o = address & 0x1FFFFF
        self.ram[o:o + len(data)] = data
        self.writes += 1
        return True


class KeptValues(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ram = FakeRam()
        self.ram.ram[0xAD8FD] = 0x42
        self.dbg = Ps1Debugger(patch_dir=self.tmp.name, peek=self.ram)   # service None: standalone owner check
        self.game = {'game': 'CRASH', 'game_code': 'SCUS-94154'}

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, action, **args):
        reply = self.dbg.request(action, {**self.game, **args})
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_add_writes_keeps_and_lists_it_on(self):
        out = self.call('library_value_save', address='0x800AD8FD', value='99', value_type='u8', name='Lives')
        self.assertTrue(out['written'])
        self.assertEqual(self.ram.ram[0xAD8FD], 99)
        row = out['patches'][0]
        self.assertEqual((row['name'], row['kind'], row['applied']), ('Lives', 'value', True))
        self.assertIn('keep u8 = 99', row['text'])
        self.assertIn('0x800AD8FD', out['state']['patches'])
        self.ram.ram[0xAD8FD] = 3                              # the game loses a life
        self.dbg._keep_once()
        self.assertEqual(self.ram.ram[0xAD8FD], 99)
        self.assertEqual(self.dbg._values[0x800AD8FD]['rewritten'], 1)

    def test_off_releases_and_on_again(self):
        out = self.call('library_value_save', address='0x800AD8FD', value='7', value_type='u8')
        entry = out['patches'][0]
        self.call('patch_restore', address='0x800AD8FD')
        self.ram.ram[0xAD8FD] = 1
        self.dbg._keep_once()
        self.assertEqual(self.ram.ram[0xAD8FD], 1)             # released: the game owns it
        self.assertFalse(self.call('library_list')['patches'][0]['applied'])
        self.call('library_apply', id=entry['id'])             # no GDB connection needed
        self.assertEqual(self.ram.ram[0xAD8FD], 7)

    def test_wider_values_and_limits(self):
        self.call('library_value_save', address='0x800A0414', value='0x12345678', value_type='u32')
        self.assertEqual(bytes(self.ram.ram[0xA0414:0xA0418]), bytes.fromhex('78563412'))
        bad = self.dbg.request('library_value_save', {**self.game, 'address': '0x800AD8FD', 'value': '300',
                                                      'value_type': 'u8'})
        self.assertFalse(bad['ok'])
        bad = self.dbg.request('library_value_save', {**self.game, 'address': '0x1F800000', 'value': '1',
                                                      'value_type': 'u8'})
        self.assertFalse(bad['ok'])

    def test_delete_stops_keeping(self):
        out = self.call('library_value_save', address='0x800AD8FD', value='5', value_type='u8')
        self.call('library_delete', id=out['patches'][0]['id'])
        self.ram.ram[0xAD8FD] = 0
        self.dbg._keep_once()
        self.assertEqual(self.ram.ram[0xAD8FD], 0)
        self.assertEqual(self.call('library_list')['patches'], [])

    def test_saved_value_survives_a_new_session(self):
        self.call('library_value_save', address='0x800AD8FD', value='9', value_type='u8', name='Lives')
        fresh = Ps1Debugger(patch_dir=self.tmp.name, peek=self.ram)
        rows = fresh.request('library_list', self.game)['result']['patches']
        self.assertEqual((rows[0]['name'], rows[0]['applied']), ('Lives', False))
        self.assertTrue(fresh.request('library_apply', {**self.game, 'id': rows[0]['id']})['ok'])
        self.assertIn(0x800AD8FD, fresh._values)


if __name__ == '__main__':
    unittest.main()
