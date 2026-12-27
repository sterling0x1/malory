"""RetroArch wave 3 (0.9.5-alpha.44): PSP (PPSSPP) and Dreamcast (Flycast).

Lab results against the real cores are recorded in the changelog; these tests pin the logic offline.
"""
import asyncio
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_retro_isa as isa  # noqa: E402
import malory_retroarch as ra  # noqa: E402
import malory_retroarch_debug as rd  # noqa: E402


def mapping(start, end, mode='rw-s'):
    return ra.Mapping(start, end, mode, 0, (0, 1), 7, '/dev/shm/x')


class Wave3Cpus(unittest.TestCase):
    def test_sh4_round_trip(self):
        at = 0x8C010024
        for text, code in (('mov.l r3,@r2', '3222'), ('mov.l @r2,r3', '2263'), ('add #1,r3', '0173'),
                           ('nop', '0900'), ('bra 0x8c010022', 'fdaf'), ('mov #-5,r3', 'fbe3'), ('rts', '0b00')):
            self.assertEqual(isa.assemble('sh4', text, at, 2).hex(), code, text)
            self.assertEqual(isa.decode('sh4', bytes.fromhex(code), at), (2, text))
        self.assertEqual(isa.assemble('sh4', 'nop', at, 6), bytes.fromhex('090009000900'))

    def test_allegrex_is_little_endian_mips(self):
        code = isa.assemble('allegrex', 'sw t1, 0x100(t0)', 0x08804000, 4)
        self.assertEqual(code, bytes.fromhex('000109ad'))
        self.assertEqual(isa.decode('allegrex', code, 0x08804000), (4, 'sw t1, 0x100(t0)'))
        self.assertEqual(isa.assemble('allegrex', 'nop', 0x08804000, 4), bytes(4))


class ReadableCoverage(unittest.TestCase):
    def memory(self, rows):
        m = ra._Memory.__new__(ra._Memory)
        m.rows = rows
        return m

    def test_split_mappings_count_when_contiguous(self):
        m = self.memory([mapping(0x1000, 0x2000), mapping(0x2000, 0x3000, 'r--s'), mapping(0x3000, 0x5000)])
        self.assertTrue(m.readable(0x1800, 0x2000))                  # spans all three
        self.assertFalse(m.readable(0x1800, 0x2000, write=True))     # the middle page is write-protected
        self.assertTrue(m.readable(0x3000, 0x1000, write=True))

    def test_gaps_and_edges(self):
        m = self.memory([mapping(0x1000, 0x2000), mapping(0x3000, 0x4000)])
        self.assertFalse(m.readable(0x1800, 0x1000))                 # runs into the gap
        self.assertFalse(m.readable(0x0800, 0x1000))
        self.assertTrue(m.readable(0x1FFF, 1))
        self.assertFalse(m.readable(0x2000, 1))
        self.assertFalse(m.readable(0x1000, 0))


class FlycastWriter(unittest.TestCase):
    """The PC Flycast keeps is the start of the compiled block; the writer is the one store in that block whose
    address (from the live registers) covers the watched bytes."""

    def profile(self, code):
        p = rd.Flycast.__new__(rd.Flycast)
        base = 0x8C010022
        p.read_code = lambda memory, address, n: code[address - base:address - base + n]
        return p, base

    def code(self, *texts):
        return b''.join(isa.assemble('sh4', t, 0x8C010022 + 2 * i, 2) for i, t in enumerate(texts))

    def regs(self, **values):
        regs = {f'r{i}': 0 for i in range(16)}
        regs.update(values)
        return regs

    def test_single_store_in_block(self):
        p, base = self.profile(self.code('add #1,r3', 'mov.l r3,@r2', 'nop', 'nop', 'bra 0x8c010022', 'nop'))
        found = p.writer(None, self.regs(r2=0x8C100100, r3=5), base, {}, 0x8C100100, 4)
        self.assertEqual(found[:3], (0x8C010024, 2, 'mov.l r3,@r2'))
        # the same RAM through another view (0x0C / 0xAC) still matches
        self.assertEqual(p.writer(None, self.regs(r2=0x0C100100), base, {}, 0x8C100102, 1)[0], 0x8C010024)

    def test_displacement_and_r0_indexed_stores(self):
        p, base = self.profile(self.code('mov.l r3,@(8,r4)', 'mov.w r1,@(r0,r5)', 'rts', 'nop'))
        regs = self.regs(r4=0x8C100000, r5=0x8C100200, r0=6)
        self.assertEqual(p.writer(None, regs, base, {}, 0x8C100008, 4)[0], base)
        self.assertEqual(p.writer(None, regs, base, {}, 0x8C100207, 1)[0], base + 2)

    def test_stops_after_the_delay_slot_and_refuses_ambiguity(self):
        p, base = self.profile(self.code('bra 0x8c010022', 'nop', 'mov.l r3,@r2'))
        self.assertIsNone(p.writer(None, self.regs(r2=0x8C100100), base, {}, 0x8C100100, 4))
        p, base = self.profile(self.code('mov.l r3,@r2', 'mov.l r4,@r2', 'rts', 'nop'))
        self.assertIsNone(p.writer(None, self.regs(r2=0x8C100100), base, {}, 0x8C100100, 4))

    def test_unlock_calls_only_for_protected_pages(self):
        p = rd.Flycast.__new__(rd.Flycast)
        p.binding = type('B', (), {'core': type('C', (), {'start': 0x7F0000000000})()})()
        p.build = {'ram_write_access': 0x8C4910}
        p.ram, p.size = 0x10000000, 0x1000000
        p.host_of = lambda memory, address: p.ram + (address & 0xFFFFFF)
        memory = type('M', (), {'readable': lambda self, h, n, write=False: not (write and 0x10010000 <= h < 0x10011000)})()
        calls = p.unlock_calls(memory, 0x8C010FFE, 4)                 # straddles a protected and a free page
        self.assertEqual(calls, [(0x7F00008C4910, [0x8C010000])])
        self.assertEqual(p.unlock_calls(memory, 0x8C020000, 4), [])


class FakeBridge:
    def __init__(self):
        self.calls = []

    async def request(self, action, args):
        self.calls.append((action, args))
        return {'ok': True, 'result': {} if action == 'debug_state' else True}


class SafeWriteCalls(unittest.TestCase):
    def test_unlock_calls_run_while_paused_before_the_write(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        dbg.session = type('B', (), {'pid': 1, 'start': '1'})()
        dbg._unlock_calls = lambda address, size, *_pinned: [(0x1234, [address])]
        order = []
        dbg._write_if_outside = lambda *a: order.append('write') or True
        asyncio.run(dbg._safe_write(0x8C010026, b'\x32\x22', b'\x09\x00'))
        actions = [a for a, _ in dbg.bridge.calls]
        self.assertLess(actions.index('debug_pause'), actions.index('call'))
        self.assertLess(actions.index('call'), actions.index('debug_continue'))
        self.assertEqual(dict(dbg.bridge.calls)['call'], {'address': '0x1234', 'args': [0x8C010026], 'blobs': []})
        self.assertEqual(order, ['write'])


class Wave3Layouts(unittest.TestCase):
    def test_debug_cores_per_system(self):
        self.assertEqual(rd.SYSTEM_CORES['PSP'], 'PPSSPP')
        self.assertEqual(rd.SYSTEM_CORES['DC'], 'Flycast')
        self.assertIn(('flycast', 'DC'), rd.PROFILES)
        self.assertIn(('ppsspp', 'PSP'), rd.PROFILES)
        self.assertIn('flycast', ra.DC_CORES)
        self.assertIn('ppsspp', ra.PSP_CORES)


if __name__ == '__main__':
    unittest.main()
