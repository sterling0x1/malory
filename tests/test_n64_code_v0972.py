"""N64 code editing (0.9.4-alpha.41), against the model RMG (tests/fixtures/n64; NOT mupen64plus): assembling for
the VR4300, live edits that mark mupen64plus's code-change table (invalid_code) in the interpreter and are refused in
the Dynamic Recompiler, and saved patches written whenever their game runs, only over the original code."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_library_all as library_all  # noqa: E402
import malory_n64_code as n64code  # noqa: E402
import malory_n64_cpu as cpu  # noqa: E402
import malory_rmg as rmg  # noqa: E402
from malory_mgba_direct import read_process, start_time, write_process  # noqa: E402

HERE = os.path.join(ROOT, 'tests', 'fixtures', 'n64')


class Units(unittest.TestCase):
    def test_assemble_several_and_hex(self):
        self.assertEqual(n64code.assemble('addiu v0, zero, 99; nop', 0x80100200).hex().upper(), '2402006300000000')
        self.assertEqual(n64code.assemble('ld t0, 8(sp)', 0x80100200).hex().upper(), 'DFA80008', 'o32 t0 = $8')
        self.assertEqual(n64code.assemble('beq v0, zero, 0x80100210', 0x80100200).hex().upper(), '10400003')
        self.assertEqual(n64code.parse_hex('0000 0000 2442 0001').hex().upper(), '0000000024420001')
        for bad in ('', '123', 'zz000000', '00' * 20):
            with self.assertRaises(ValueError):
                n64code.parse_hex(bad)
        with self.assertRaises(ValueError):
            n64code.assemble('frobnicate v0', 0x80100200)
        rows = n64code.rows_of(bytes.fromhex('ACA20040'), 0x80100200)
        self.assertEqual((rows[0]['bytes'], rows[0]['text']), ('ACA20040', 'sw v0, 0x40(a1)'))


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        subprocess.run(['cc', '-O1', '-fPIC', '-shared', '-o', os.path.join(cls.build, 'libmupen64plus.so'),
                        os.path.join(HERE, 'fake_core.c')], check=True)
        cls.exe = os.path.join(cls.build, 'RMG')
        subprocess.run(['cc', '-O1', '-o', cls.exe, os.path.join(HERE, 'fake_rmg.c'), '-Wl,--no-as-needed',
                        '-L' + cls.build, '-lmupen64plus', '-Wl,-rpath,' + cls.build], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def start(self, options='interp', settings=None):
        game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '0'] + ([options] if options else []),
                                stdout=subprocess.PIPE, text=True)
        game.stdout.readline()
        self.addCleanup(game.wait)
        self.addCleanup(game.kill)
        rmg.forget(game.pid)
        cpu.forget_cpu()
        time.sleep(0.1)
        self.settings = settings or tempfile.mkdtemp()
        svc = rmg.RmgService(settings_dir=self.settings, running_fn=lambda: [(game.pid, start_time(game.pid))])
        self.addCleanup(svc.close)
        return game, svc

    def ok(self, svc, action, **args):
        reply = svc.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def word(self, svc, address):
        return self.ok(svc, 'disassemble', address=address, count=1)['rows'][0]

    def test_live_edit_marks_the_code_change_table(self):
        game, svc = self.start()
        inst = svc.instance()
        table = svc.code.table(inst)
        self.assertIsNotNone(table)
        self.assertEqual(read_process(game.pid, table + 0x80100, 1), b'\x00', 'page compiled before the edit')
        refused = svc.request('live_apply', {'address': '0x80100200', 'expected': '00000000', 'nop': True})
        self.assertFalse(refused['ok'], 'the shown bytes must match')
        done = self.ok(svc, 'live_apply', address='0x80100200', expected='ACA20040', nop=True)
        self.assertEqual(done['mode'], 'interpreter')
        self.assertIn('re-reads that code', done['note'])
        self.assertEqual((read_process(game.pid, table + 0x80100, 1), read_process(game.pid, table + 0xA0100, 1)),
                         (b'\x01', b'\x01'), 'KSEG0 and KSEG1 pages marked changed')
        row = self.word(svc, '0x80100200')
        self.assertEqual((row['bytes'], row['live']), ('00000000', True))
        self.assertEqual(self.ok(svc, 'live_list')['live']['edits'][0]['before'], 'ACA20040')
        self.ok(svc, 'live_apply', address='0x80100204', expected='24420001', text='addiu v0, v0, 5; nop')
        self.assertEqual(self.word(svc, '0x80100208')['bytes'], '00000000', 'two instructions')
        self.ok(svc, 'live_undo', address='0x80100200')
        self.assertEqual(self.word(svc, '0x80100200')['bytes'], 'ACA20040')
        self.ok(svc, 'live_undo_all')
        self.assertEqual((self.word(svc, '0x80100204')['bytes'], self.ok(svc, 'live_list')['live']['edits']),
                         ('24420001', []))

    def test_recompiler_refuses_live_edits_and_says_why(self):
        _game, svc = self.start(options='')
        reply = svc.request('live_apply', {'address': '0x80100200', 'nop': True})
        self.assertFalse(reply['ok'])
        self.assertIn('Cached Interpreter', reply['error'])
        self.assertEqual(self.ok(svc, 'disassemble', address='0x80100200', count=1)['mode'], 'recompiler')

    def test_saved_patch_on_off_delete_and_over_the_original_only(self):
        game, svc = self.start()
        saved = self.ok(svc, 'patch_save', address='0x80100204', text='addiu v0, v0, 2', name='Two')
        patch = saved['patch']
        self.assertEqual((patch['before'], patch['after'], patch['text']), ('24420001', '24420002', 'addiu v0, v0, 2'))
        row = self.word(svc, '0x80100204')
        self.assertEqual((row['bytes'], row['patch']['name']), ('24420002', 'Two'), 'applied to the running game')
        self.ok(svc, 'patch_toggle', id=patch['id'])
        self.assertEqual(self.word(svc, '0x80100204')['bytes'], '24420001', 'OFF puts the original back')
        # code loaded over it (an overlay): the patch must not be written there
        inst = svc.instance()
        write_process(game.pid, inst.base + 0x100204, (0x11111111).to_bytes(4, 'little'))
        self.ok(svc, 'patch_toggle', id=patch['id'])
        time.sleep(0.3)
        self.assertEqual(self.word(svc, '0x80100204')['bytes'], '11111111', 'not over other code')
        write_process(game.pid, inst.base + 0x100204, (0x24420001).to_bytes(4, 'little'))
        time.sleep(0.4)
        self.assertEqual(self.word(svc, '0x80100204')['bytes'], '24420002', 'the background writer puts it back in')
        self.assertIn('81100204 2442\n81100206 0002', self.ok(svc, 'patch_gameshark')['text'])
        self.ok(svc, 'patch_delete', id=patch['id'])
        self.assertEqual((self.word(svc, '0x80100204')['bytes'], self.ok(svc, 'patch_list')['patches']),
                         ('24420001', []))

    def test_patch_applies_when_the_game_starts_again(self):
        _game, svc = self.start()
        self.ok(svc, 'patch_save', address='0x80100204', nop=True, name='Nop')
        svc.close()
        _again, svc2 = self.start(settings=self.settings)
        svc2.start_background()
        time.sleep(0.5)
        self.assertEqual(self.word(svc2, '0x80100204')['bytes'], '00000000', 'written by the background writer')

    def test_library_all_lists_and_routes_n64_patches(self):
        _game, svc = self.start()
        self.ok(svc, 'patch_save', address='0x80100204', nop=True, name='Lib patch')
        groups = library_all._ps3_groups(self.settings)
        group = next(g for g in groups if g['platform'] == 'n64' and g['kind'] == 'patches')
        self.assertEqual(group['items'][0]['name'], 'Lib patch')
        self.assertIn('24420001 → 00000000', group['items'][0]['detail'])
        # the Library deletes it through the service with the game's CRC (no game needed)
        key = group['key']
        self.assertTrue(svc.request('patch_delete', {'serial': key, 'id': group['items'][0]['id']})['ok'])
        self.assertFalse(any(g['platform'] == 'n64' and g['kind'] == 'patches' for g in library_all._ps3_groups(self.settings)))


if __name__ == '__main__':
    unittest.main()
