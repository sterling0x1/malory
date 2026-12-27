"""0.9.4-alpha.67: PS1 conditional patch for a shared store (Crash's 0x8003A3D8 `sw v1,(v0)`).

The stubs run on the small R3000 executor from test_ps1_delay_slot_v0960: the store is skipped (or the watched byte
set) ONLY when it targets the watched address; every other object's field is still written. The debugger flow
(apply, one library row, off, on again) runs against the DuckStation GDB protocol model.
"""
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
sys.path.insert(0, HERE)

import malory_ps1_skip as skip  # noqa: E402
from test_ps1_delay_slot_v0960 import R3000, addiu, lui, sw, NOP  # noqa: E402,F401


def b_to(at, target):                     # b target (beq zero, zero): always taken
    return (4 << 26) | (((target - at - 4) >> 2) & 0xFFFF)

V0, V1, AT, T0, S5 = 2, 3, 1, 8, 21
LOOP = 0x8003A06C
B = 0x8003A3D4
STORE = 0x8003A3D8
WORD = 0x800AD8FC            # where the store writes (v0)
BYTE = 0x800AD8FD            # the byte Sterling watched
STUB = 0x80150000


def install(m, mode, value=0):
    words = skip.plan(sw(V1, 0, V0), WORD, BYTE, 1, mode, value, LOOP,
                      skip.scratch_register(m.word, LOOP, {V0, V1}))
    m.put(STUB, *words)
    m.put(B, skip.j(STUB), NOP)


def machine():
    m = R3000()
    m.put(LOOP, lui(AT, 0x8006), NOP)                 # the loop head writes `at` first: at is free there
    m.put(B, b_to(B, LOOP), sw(V1, 0, V0))
    m.r[V1] = 0x0900
    return m


def run_handler(m, v0):
    m.r[V0] = v0
    m.run(B, until=LOOP)


class Stub(unittest.TestCase):
    def test_scratch_is_a_register_written_first_at_the_target(self):
        m = machine()
        self.assertEqual(skip.scratch_register(m.word, LOOP, {V0, V1}), AT)
        m.put(LOOP, addiu(T0, AT, 1), NOP, NOP)          # now `at` is READ first: not free, t0 is not proven
        self.assertNotEqual(skip.scratch_register(m.word, LOOP, {V0, V1}), AT)

    def test_skip_only_for_the_watched_word(self):
        m = machine()
        install(m, 'skip')
        run_handler(m, WORD)
        self.assertEqual(m.word(WORD), 0)                 # skipped
        run_handler(m, 0x800A0000)
        self.assertEqual(m.word(0x800A0000), 0x0900)      # every other object still gets its field

    def test_set_keeps_the_watched_byte(self):
        m = machine()
        install(m, 'set', 99)
        run_handler(m, WORD)
        self.assertEqual(m.ram[BYTE & 0x1FFFFF], 99)      # apples held at 99
        self.assertEqual(m.ram[WORD & 0x1FFFFF], 0x00)    # the rest of the word as stored
        run_handler(m, 0x800A0000)
        self.assertEqual(m.word(0x800A0000), 0x0900)

    def test_refuses_bytes_outside_the_store_and_partial_stores(self):
        with self.assertRaises(ValueError):
            skip.plan(sw(V1, 0, V0), WORD, WORD + 8, 1, 'skip', 0, LOOP, AT)
        with self.assertRaises(ValueError):
            skip.plan(0xA8430000, WORD, WORD, 1, 'skip', 0, LOOP, AT)   # swl
        with self.assertRaises(ValueError):
            skip.plan(sw(V1, 0, V0), WORD, BYTE, 1, 'set', 300, LOOP, AT)


class Flow(unittest.TestCase):
    def setUp(self):
        from duck_fake_gdb import FakeDuck
        from malory_ps1_debug import Ps1Debugger
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = FakeDuck()
        self.fake.ram[0x10000:0x1F0000] = b'\xAA' * 0x1E0000
        self.fake.ram[0x150000:0x150400] = bytes(0x400)
        self.fake.put(LOOP, lui(AT, 0x8006), NOP)
        self.fake.put(B, b_to(B, LOOP), sw(V1, 0, V0))

        def peek(address, length):
            if length > 0x100000:
                return None
            o = address & 0x1FFFFF
            return bytes(self.fake.ram[o:o + length])
        self.dbg = Ps1Debugger(port=self.fake.port, peek=peek, patch_dir=self.tmp.name)
        self.assertTrue(self.dbg.request('connect', {'resume': False})['ok'])
        self.game = {'game': 'CRASH', 'game_code': 'SCUS-94154'}

    def tearDown(self):
        self.dbg.close()
        self.fake.close()
        self.tmp.cleanup()

    def w(self, address):
        o = address & 0x1FFFFF
        return int.from_bytes(self.fake.ram[o:o + 4], 'little')

    def call(self, action, **args):
        r = self.dbg.request(action, {**self.game, **args})
        self.assertTrue(r['ok'], r)
        return r['result']

    def test_apply_off_on(self):
        out = self.call('patch_conditional', store=f'0x{STORE:08X}', branch=f'0x{B:08X}', ea=f'0x{WORD:08X}',
                        address=f'0x{BYTE:08X}', length=1, mode='set', value='99', name='Apples 99')
        stub = int(out['stub'], 16)
        self.assertEqual(self.w(B), skip.j(stub))
        self.assertEqual(self.w(STORE), 0)
        self.assertEqual(self.w(stub), sw(V1, 0, V0))       # the stub starts with the original store
        rows = out['patches']
        self.assertEqual(len(rows), 1)                       # one library row for the three parts
        self.assertEqual((rows[0]['name'], rows[0]['applied'], rows[0]['address']), ('Apples 99', True, f'0x{B:08X}'))
        self.assertIn('keep 0x800AD8FD = 99', rows[0]['text'])
        # off: store and jump back
        self.call('patch_restore', address=f'0x{B:08X}')
        self.assertEqual(self.w(B), b_to(B, LOOP))
        self.assertEqual(self.w(STORE), sw(V1, 0, V0))
        self.assertFalse(self.call('library_list')['patches'][0]['applied'])
        # on again from the library
        self.call('library_apply', id=rows[0]['id'])
        self.assertEqual(self.w(B), skip.j(stub))
        self.assertEqual(self.w(STORE), 0)
        self.assertTrue(self.call('library_list')['patches'][0]['applied'])


if __name__ == '__main__':
    unittest.main()
