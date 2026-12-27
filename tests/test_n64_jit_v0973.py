"""N64 writers in RMG's Dynamic Recompiler (0.9.4-alpha.42): the code map (N64 block address -> compiled code,
found by shape), the block that holds a hit, and which of its loads / stores did it (base register in the host
registers). Against tests/fixtures/n64 (a model of mupen64plus's new_dynarec tables, NOT mupen64plus)."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_n64_jit as jit  # noqa: E402
import malory_rmg as rmg  # noqa: E402

HERE = os.path.join(ROOT, 'tests', 'fixtures', 'n64')
BLOCK = [(0x80100200, 0xACA20040), (0x80100204, 0xACA30044), (0x80100208, 0x03E00008), (0x8010020C, 0x00000000),
         (0x80100210, 0xACA20048)]                                    # after jr ra + delay slot: another block


class Units(unittest.TestCase):
    def test_the_store_whose_base_register_is_live(self):
        regs = {'rdi': '0x7f0000100040', 'rsi': '0x5', 'rdx': '0x80100000', 'rip': '0x80100000'}
        out = jit.candidates(BLOCK, 0x80100200, 0x100040, 0x100044, 'write', regs, after=5)
        self.assertEqual([(c['pc'], c['matched'], c['value']) for c in out],
                         [(0x80100200, True, True), (0x80100204, False, None)], 'stops after jr ra and its delay slot')
        self.assertEqual(jit.candidates(BLOCK, 0x80100200, 0x100044, 0x100048, 'write', regs)[1]['matched'], True,
                         'sw v1, 0x44(a1) for the next word')
        self.assertFalse(any(c['matched'] for c in jit.candidates(BLOCK, 0x80100200, 0x100040, 0x100044, 'write',
                                                                  {'rip': '0x80100000'})),
                         'rip is not an N64 register')

    def test_a_byte_inside_the_word(self):
        out = jit.candidates(BLOCK, 0x80100200, 0x100042, 0x100043, 'write', {'rdx': '0xFFFFFFFF80100000'})
        self.assertTrue(out[0]['matched'], 'sign-extended host register value, byte 2 of the stored word')

    def test_exec_rows(self):
        rows = [(0x1000, 0x2000, 'r-xp', '/usr/lib/libc.so.6'), (0x3000, 0x5000, 'rwxp', ''),
                (0x6000, 0x7000, 'r-xp', ''), (0x8000, 0x9000, 'r-xp', '[vdso]')]
        self.assertEqual(jit.exec_rows(rows), [(0x3000, 0x5000), (0x6000, 0x7000)])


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

    def setUp(self):
        self.game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '0'], stdout=subprocess.PIPE, text=True)
        self.game.stdout.readline()
        self.addCleanup(self.game.wait)
        self.addCleanup(self.game.kill)
        rmg.forget(self.game.pid)
        time.sleep(0.1)
        self.rows = rmg.maps(self.game.pid)
        self.inst = rmg.locate_instance(self.game.pid)

    def test_code_map_and_block_of_a_host_address(self):
        started = time.monotonic()
        pairs = jit.find_pairs(self.game.pid, self.rows, self.inst.size)
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertEqual(sorted(v for v, _h, _w in pairs), [0x80100180, 0x80100200, 0x80100300])
        host = next(h for v, h, _w in pairs if v == 0x80100200)
        self.assertEqual(jit.block_of(self.game.pid, self.inst, host + 4, self.rows), (0x80100200, host))
        self.assertIsNone(jit.block_of(self.game.pid, self.inst, host - 0x100000, self.rows), 'before every block')

    def test_without_the_block_table_all_compiled_code_is_searched(self):
        """alpha.46 (Deck: RMG's main block table not found, so writers went unnamed): the hit's host registers alone
        pick the store whose address register (and value register) fit."""
        svc = rmg.RmgService(running_fn=lambda: [])
        self.addCleanup(svc.close)
        found = jit.search_code(svc, self.inst, 0x100040, 0x100044, 'write', {'rdx': '0x80100000', 'rsi': '0x9'}, after=9)
        self.assertEqual([(c['pc'], c['text']) for c in found],
                         [(0x80100200, 'sw v0, 0x40(a1)'), (0x80100300, 'sb v0, 0x40(a1)')],
                         'by registers alone both fit (the decoy has the same base register and offset)')
        exact = jit.narrow(svc, self.inst, 0x100040, 4, 'write', {'rdx': '0x80100000', 'rsi': '0x9'}, 9, near=0x80100300)
        self.assertEqual([c['text'] for c in exact], ['sw v0, 0x40(a1)'], 'alpha.47: the x86 store size decides')
        self.assertEqual(jit.n64_store(self.inst.base + 0x100042, 1, self.inst), (0x100041, 1), 'byte at A ^ 3')
        self.assertEqual(jit.n64_store(self.inst.base + 0x100040, 2, self.inst), (0x100042, 2), 'halfword at A ^ 2')
        saved = jit.block_of
        jit.block_of = lambda *a, **k: None
        try:
            out = jit.explain(svc, self.inst, 0x1234, {'rdx': '0x80100000', 'rsi': '0x9'}, 0x100040, 0x100044, 'write',
                              after=9)
        finally:
            jit.block_of = saved
        self.assertEqual((out['writer'], len(out['candidates'])), (None, 2), 'two fit: nothing guessed, both listed')
        self.assertEqual(jit.search_code(svc, self.inst, 0x100040, 0x100044, 'write', {'rdx': '0x12345678'}), [],
                         'no register fits: nothing guessed')

    def test_block_list_nodes_in_a_big_heap_row(self):
        """alpha.48 (Deck: only the 32-entry return cache was found): block list nodes live in RMG's heap, rows of which
        are far bigger than the 64 MiB searched before."""
        game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '128', 'llentry'], stdout=subprocess.PIPE, text=True)
        game.stdout.readline()
        self.addCleanup(game.wait)
        self.addCleanup(game.kill)
        rmg.forget(game.pid)
        jit._MAPS.clear()
        time.sleep(0.1)
        rows = rmg.maps(game.pid)
        inst = rmg.locate_instance(game.pid)
        started = time.monotonic()
        pairs = jit.find_pairs(game.pid, rows, inst.size)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertIn(0x80100200, {v for v, _h, _w in pairs}, 'found in the 128 MiB row')
        host = next(h for v, h, _w in pairs if v == 0x80100200)
        self.assertEqual(jit.block_of(game.pid, inst, host + 4, rows)[0], 0x80100200)

    def test_explain_and_probe(self):
        host = next(h for v, h, _w in jit.find_pairs(self.game.pid, self.rows, self.inst.size) if v == 0x80100200)
        svc = rmg.RmgService(running_fn=lambda: [])
        self.addCleanup(svc.close)
        found = jit.explain(svc, self.inst, host + 4, {'rdx': '0x80100000', 'rsi': '0x7'}, 0x100040, 0x100044,
                            'write', after=7)
        self.assertEqual((found['block'], found['writer']['text'], found['how']),
                         (0x80100200, 'sw v0, 0x40(a1)', 'the base register matches'))
        steps = {s['step']: s for s in rmg.probe(self.game.pid)}
        self.assertTrue(steps['Recompiler code map']['ok'])
        self.assertIn('3 N64 address → compiled code pairs (3 in the core', steps['Recompiler code map']['detail'])
        self.assertTrue(steps['Cheat engine API (live code edits)']['ok'], steps['Cheat engine API (live code edits)'])


if __name__ == '__main__':
    unittest.main()
