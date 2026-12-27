"""0.9.4-alpha.64: PS1 Confirm writer by tagged jumps.

The Deck (Crash, alpha.62): nine script handlers end with `b 0x8003a06c` + `sw v1,(v0)` in the delay slot, and all fit
the hit. alpha.63's breakpoints stopped on every run of those shared handlers (game unplayable). Now each candidate's
jump is pointed at its own trampoline (`j 0x8003a06c; nop`) in unused RAM and the ordinary watch stays armed:
DuckStation reports the next PC after the store = the trampoline, which names the handler. Protocol model of
DuckStation's GDB server (duck_fake_gdb), not a real emulator.
"""
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from duck_fake_gdb import RAM, FakeDuck  # noqa: E402
from malory_ps1_debug import Ps1Debugger  # noqa: E402

LOOP = RAM + 0x3A06C
A, B = RAM + 0x3A1AC, RAM + 0x3A2D8          # the `b LOOP` instructions; the stores are at +4
SW_V1_0_V0 = 0xAC430000                       # sw v1, 0(v0)
WATCHED = RAM + 0xAD8FC


def b_to(at, target):                         # bgez zero, target
    return (1 << 26) | (0 << 21) | (1 << 16) | (((target - at - 4) >> 2) & 0xFFFF)


def word(fake, address):
    o = address & 0x1FFFFF
    return int.from_bytes(fake.ram[o:o + 4], 'little')


def wait_for(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return False


class ConfirmWriter(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDuck()
        self.fake.ram[0x10000:0x1F0000] = b'\xAA' * 0x1E0000      # "used" RAM ...
        self.fake.ram[0x150000:0x150400] = bytes(0x400)           # ... except one unused hole
        for at in (A, B):
            self.fake.put(at, b_to(at, LOOP), SW_V1_0_V0)

        def peek(address, length):
            if length > 0x100000:
                return None
            o = address & 0x1FFFFF
            return bytes(self.fake.ram[o:o + length])
        self.dbg = Ps1Debugger(port=self.fake.port, peek=peek)
        r = self.dbg.request('connect', {'resume': False})
        self.assertTrue(r['ok'], r)
        self.cands = [{'address': f'0x{A + 4:08X}', 'branch': f'0x{A:08X}'},
                      {'address': f'0x{B + 4:08X}', 'branch': f'0x{B:08X}'}]

    def tearDown(self):
        self.dbg.close()
        self.fake.close()

    def status(self):
        return self.dbg.request('status', {})['result']

    def confirm(self):
        r = self.dbg.request('trace_confirm', {'candidates': self.cands, 'address': f'0x{WATCHED + 1:08X}',
                                               'length': 1})
        self.assertTrue(r['ok'], r)
        return {t['branch']: t for t in [dict(v, tramp=k) for k, v in self.dbg._confirm['tags'].items()]}

    def test_tagged_jump_names_the_writer_without_breakpoints(self):
        tags = self.confirm()
        self.assertEqual(self.fake.breaks, [])                    # no breakpoints: the game keeps its speed
        self.assertTrue(self.fake.watches)                        # the ordinary watch is armed
        for at in (A, B):
            tramp = tags[at]['tramp']
            self.assertTrue(0x80150000 <= tramp < 0x80150400)
            self.assertEqual(word(self.fake, at), (2 << 26) | ((tramp >> 2) & 0x3FFFFFF))      # j tramp
            self.assertEqual(word(self.fake, tramp), (2 << 26) | ((LOOP >> 2) & 0x3FFFFFF))   # j LOOP
            self.assertEqual(word(self.fake, tramp + 4), 0)
            self.assertEqual(word(self.fake, at + 4), SW_V1_0_V0)                             # store untouched
        # handler B ran its `sw v1,(v0)` into the watched word; DuckStation stops at B's trampoline
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.regs[2], self.fake.regs[3] = WATCHED, 0x5100
        self.assertTrue(self.fake.fire(WATCHED, 'watch', pc=tags[B]['tramp']))
        self.assertTrue(wait_for(lambda: (self.status()['trace'].get('total') or 0) >= 1))
        st = self.status()
        hit = st['trace'].get('hit') or st['hits'][-1]
        self.assertEqual(hit['access']['address'], f'0x{B + 4:08X}')
        self.assertTrue(hit['access']['confirmed'])
        self.assertIn('v1 = 0x00005100', hit['access']['stored'])
        # Sterling watched one byte inside the word: v1 = 0x5100 puts 0x51 (81) there (Crash keeps counters x256)
        self.assertEqual(hit['access']['watched'], f'byte 0x{WATCHED + 1:08X} = 0x51 (81) (register >> 8)')
        self.assertEqual(st['confirm']['writer'], f'0x{B + 4:08X}')
        # stop: originals back; trampolines KEPT (the CPU or translated code may still be at one)
        self.assertTrue(self.dbg.request('trace_confirm_stop', {})['ok'])
        self.assertEqual(word(self.fake, A), b_to(A, LOOP))
        self.assertEqual(word(self.fake, B), b_to(B, LOOP))
        self.assertEqual(word(self.fake, tags[B]['tramp']), (2 << 26) | ((LOOP >> 2) & 0x3FFFFFF))
        self.assertEqual(self.fake.watches, [])
        self.assertEqual(self.status()['confirm']['state'], 'done')
        self.assertTrue(self.fake.wait_state('running'))

    def test_stop_with_a_watch_stop_pending_at_a_trampoline_leaves_the_game_running(self):
        # alpha.64 on the Deck: the game froze. A watch stop at a trampoline may be pending when Stop is pressed;
        # the game must be resumed, and the trampoline it stands on must still be there.
        tags = self.confirm()
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.regs[2], self.fake.regs[3] = WATCHED, 1
        self.assertTrue(self.fake.fire(WATCHED, 'watch', pc=tags[A]['tramp']))
        self.assertTrue(self.dbg.request('trace_confirm_stop', {})['ok'])
        self.assertTrue(self.fake.wait_state('running'))
        self.assertEqual(word(self.fake, tags[A]['tramp']), (2 << 26) | ((LOOP >> 2) & 0x3FFFFFF))
        self.assertEqual(word(self.fake, A), b_to(A, LOOP))

    def test_watch_timeout_also_restores(self):
        tags = self.confirm()
        self.dbg._trace['seconds'] = 0
        self.status()
        self.assertTrue(wait_for(lambda: word(self.fake, A) == b_to(A, LOOP)))
        self.assertNotEqual(word(self.fake, tags[A]['tramp']), 0)

    def test_conditional_jumps_are_skipped_not_hooked(self):
        self.fake.put(B, (5 << 26) | (2 << 21) | (3 << 16) | (((LOOP - B - 4) >> 2) & 0xFFFF))   # bne v0, v1, LOOP
        self.confirm()
        view = self.status()['confirm']
        self.assertEqual([s['address'] for s in view['skipped']], [f'0x{B + 4:08X}'])
        self.assertEqual(word(self.fake, B) >> 26, 5)              # untouched
        self.dbg.request('trace_confirm_stop', {})


if __name__ == '__main__':
    unittest.main()
