"""Switch (Eden) Auto type: 8/16/32-bit together, checked hit-for-hit against a direct calculation."""
import os
import random
import shutil
import struct
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from malory_eden import EdenService, parse_maps  # noqa: E402
from malory_target_core import TargetRegistry  # noqa: E402

FMT = {1: '<B', 2: '<H', 4: '<I'}


def truth(memory, widths, keep):
    out = []
    for w in widths:
        for off in range(0, len(memory) - w + 1, w):
            v = struct.unpack_from(FMT[w], memory, off)[0]
            if keep(off, w, v):
                out.append((off, w, v))
    return sorted(out)


class EdenAuto(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        rnd = random.Random(5)
        self.memory = bytearray(rnd.choice((0, 0, 1, 2, 3)) for _ in range(1 << 20))
        self.maps = parse_maps(f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
                               '/memfd:HostMemory (deleted)')
        self.scratch = tempfile.mkdtemp(prefix='rp-eden-auto-')
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.writes = []

        def read(pid, addr, length):
            off = addr - self.base
            return bytes(self.memory[off:off + length])

        def write(pid, addr, data):
            off = addr - self.base
            self.memory[off:off + len(data)] = data
            self.writes.append((off, bytes(data)))

        self.service = EdenService(read_fn=read, write_fn=write, maps_fn=lambda pid: self.maps,
                                   processes_fn=lambda: [(123, 's')], start_fn=lambda pid: 's')
        self.service.xor_scratch_dir = self.scratch

    def call(self, action, **args):
        reply = self.service.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def first(self, value):
        self.call('numeric-auto-start', kind='exact', type='auto', value=str(value))
        for _ in range(500):
            state = self.call('numeric-auto-status')
            if not state['scan_auto_running']:
                break
            time.sleep(0.01)
        self.assertFalse(state['scan_auto_error'], state)
        return state

    def rows(self):
        return self.service._auto_rows(self.service.numeric)

    def test_first_and_refinements_match_direct_calculation(self):
        state = self.first(1)
        expected = truth(self.memory, (1, 2, 4), lambda o, w, v: v == 1)
        self.assertEqual(self.rows(), expected)
        self.assertEqual(state['scan_count'], len(expected))
        self.assertEqual(state['scan_type'], 'auto')
        self.assertTrue(state['scan_hits_hidden'])
        before = bytes(self.memory)
        rnd = random.Random(9)
        for _ in range(60000):
            self.memory[rnd.randrange(len(self.memory))] = rnd.choice((0, 1, 2, 3))
        kept = {(o, w) for o, w, _ in self.rows()}

        def old(o, w):
            return struct.unpack_from(FMT[w], before, o)[0]
        self.call('numeric-next', mode='unchanged')
        self.assertEqual(self.rows(), truth(self.memory, (1, 2, 4), lambda o, w, v: (o, w) in kept and v == old(o, w)))
        kept = {(o, w) for o, w, _ in self.rows()}
        before = bytes(self.memory)
        for i in range(0, len(self.memory), 7):
            self.memory[i] = (self.memory[i] + 1) & 0xFF
        self.call('numeric-next', mode='increased')
        self.assertEqual(self.rows(), truth(self.memory, (1, 2, 4), lambda o, w, v: (o, w) in kept and v > old(o, w)))
        kept = {(o, w) for o, w, _ in self.rows()}
        result = self.call('numeric-next', mode='exact', value='2')
        self.assertEqual(self.rows(), truth(self.memory, (1, 2, 4), lambda o, w, v: (o, w) in kept and v == 2))
        self.assertEqual(result['undo_depth'], 3)

    def test_value_too_big_for_8_bit_is_not_wrapped_and_rows_show_width(self):
        self.memory[:] = bytes(len(self.memory))
        struct.pack_into('<H', self.memory, 0x40, 300)
        struct.pack_into('<I', self.memory, 0x80, 300)
        self.memory[0x200] = 300 & 0xFF          # 44: must not be an 8-bit hit for 300
        state = self.first(300)
        self.assertEqual(state['scan_auto_widths'], [16, 32])
        self.assertEqual([(m['address'], m['bits'], m['value']) for m in state['scan_matches']],
                         [('+0x40', 16, '300'), ('+0x40', 32, '300'), ('+0x80', 16, '300'), ('+0x80', 32, '300')])

    def test_undo_edit_and_reset(self):
        self.memory[:] = bytes(len(self.memory))
        for off in (0x10, 0x1000, 0x20000):
            struct.pack_into('<I', self.memory, off, 70)
        self.assertEqual(self.first(70)['scan_count'], 9)          # each spot is an 8-, 16- and 32-bit 70
        struct.pack_into('<I', self.memory, 0x10, 71)
        one = self.call('numeric-next', mode='changed')
        self.assertEqual((one['scan_count'], one['undo_depth']), (3, 1))
        back = self.call('numeric-undo')
        self.assertEqual((back['scan_count'], back['undo_depth']), (9, 0))
        self.call('numeric-next', mode='changed')
        edited = self.call('numeric-edit', address='+0x10', value='999', expected='71', width=4)
        self.assertEqual(edited['edited']['value'], '999')
        self.assertEqual(self.writes[-1], (0x10, struct.pack('<I', 999)))
        self.call('numeric-reset')
        self.assertEqual(os.listdir(self.scratch), [], 'every scratch file is deleted when the scan ends')

    def test_auto_unknown_changed_and_undo(self):
        first = self.call('numeric-first', kind='unknown', type='auto')
        self.assertEqual(first['scan_count'], len(self.memory)*7//4)
        self.memory[16] = 9
        got = self.call('numeric-next', mode='increased')
        self.assertEqual(got['scan_count'], 3)
        self.assertEqual([r['bits'] for r in got['scan_matches']], [8,16,32])
        self.memory[17] = 10
        self.assertEqual(self.call('numeric-next', mode='changed')['scan_count'], 2)
        self.assertEqual(self.call('numeric-undo')['scan_count'], 3)
        self.assertEqual(self.call('numeric-undo')['scan_count'], first['scan_count'])
        self.assertGreaterEqual(self.call('numeric-next', mode='exact', value='2569')['scan_count'], 1)

    def test_auto_unknown_chunked_refinement(self):
        self.memory = bytearray(2 << 20)
        self.maps = parse_maps(f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
                               '/memfd:HostMemory (deleted)')
        first = self.call('numeric-first', kind='unknown', type='auto', budget_mib=1)
        self.assertTrue(first['scan_more'])
        full = self.call('numeric-more', budget_mib=1)
        self.assertFalse(full['scan_more'])
        self.memory[100] = 4
        self.memory[(1 << 20) + 101] = 5
        partial = self.call('numeric-next', mode='changed', budget_mib=1)
        self.assertTrue(partial['scan_unknown_refining'])
        got = self.call('numeric-next', mode='changed', budget_mib=1)
        self.assertEqual(got['scan_count'], 6)
        self.assertEqual(got['undo_depth'], 1)
        self.assertEqual(self.call('numeric-undo')['scan_count'], full['scan_count'])
        self.assertEqual(self.call('numeric-next', mode='unchanged')['scan_count'], full['scan_count']-6)
        self.call('numeric-reset')
        self.assertEqual(os.listdir(self.scratch), [])

    def test_unified_scan_sends_auto(self):
        reg = TargetRegistry()
        command, out = reg._translate_scan('eden', 'first', {'value_type': 'auto', 'mode': 'exact', 'value': '5',
                                                             'auto': True})
        self.assertEqual((command, out['type'], out['kind']), ('numeric-auto-start', 'auto', 'exact'))
        command, out = reg._translate_scan('eden', 'first', {'value_type': 'auto', 'mode': 'unknown'})
        self.assertEqual((command, out['kind'], out['type']), ('numeric-first', 'unknown', 'auto'))
        _, out = reg._translate_scan('eden', 'edit', {'value_type': 'u16', 'address': '+0x40', 'value': '1'})
        self.assertEqual(out['width'], 2)


if __name__ == '__main__':
    unittest.main()
