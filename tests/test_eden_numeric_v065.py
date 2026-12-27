"""Synthetic physical-memory coverage for Eden scan and guarded-edit paths."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps


class EdenNumericTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(4 * 1024 * 1024)
        self.maps = parse_maps(
            f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
            '/memfd:HostMemory (deleted)')
        self.session = 'start1'
        self.writes = []

        def read(pid, addr, length):
            self.assertEqual(pid, 123)
            self.assertLessEqual(length, 1024 * 1024)
            off = addr - self.base
            self.assertGreaterEqual(off, 0)
            self.assertLessEqual(off + length, len(self.memory))
            return bytes(self.memory[off:off + length])

        def write(pid, addr, data):
            self.writes.append((addr, bytes(data)))
            off = addr - self.base
            self.memory[off:off + len(data)] = data

        self.service = EdenService(read_fn=read, write_fn=write,
                                   maps_fn=lambda pid: self.maps,
                                   processes_fn=lambda: [(123, self.session)],
                                   start_fn=lambda pid: self.session)

    def request(self, action, **args):
        return self.service.request(action, args)

    def test_first_exact_refine_then_verified_write(self):
        locations = [0x12344, 0x3FFF0, 0x120004]
        for off in locations:
            struct.pack_into('<I', self.memory, off, 450)
        first = self.request('numeric-first', kind='exact', width=4,
                             value='450', budget_mib=1)
        self.assertTrue(first['ok'], first)
        self.assertEqual(first['result']['scan_count'], 2)
        self.assertTrue(first['result']['scan_more'])
        more = self.request('numeric-more', budget_mib=1)
        self.assertEqual(more['result']['scan_count'], 3)
        self.assertIn('+0x120004', [r['address'] for r in more['result']['scan_matches']])

        struct.pack_into('<I', self.memory, locations[0], 500)
        struct.pack_into('<I', self.memory, locations[1], 500)
        refined = self.request('numeric-next', mode='increased')
        self.assertEqual(refined['result']['scan_count'], 2)
        self.assertFalse(refined['result']['scan_more'])

        address = f'+0x{locations[0]:X}'
        refused = self.request('numeric-edit', address=address, expected='450', value='999')
        self.assertFalse(refused['ok'])
        self.assertEqual(self.writes, [])
        edited = self.request('numeric-edit', address=address, expected='500', value='999')
        self.assertTrue(edited['ok'], edited)
        self.assertEqual(struct.unpack_from('<I', self.memory, locations[0])[0], 999)
        self.assertTrue(edited['result']['edited']['readback'])

    def test_stale_value_rejected_before_any_write(self):
        struct.pack_into('<H', self.memory, 0x1100, 55)
        self.assertTrue(self.request('numeric-first', kind='exact', width=2,
                                     value='55', budget_mib=1)['ok'])
        struct.pack_into('<H', self.memory, 0x1100, 54)
        reply = self.request('numeric-edit', address='+0x1100', expected='55', value='999')
        self.assertFalse(reply['ok'])
        self.assertIn('changed', reply['error'].lower())
        self.assertEqual(self.writes, [])

    def test_unknown_changed_and_exact_followup(self):
        off = 0x400
        struct.pack_into('<I', self.memory, off, 1000)
        first = self.request('numeric-first', kind='unknown', width=4, budget_mib=1)
        self.assertTrue(first['ok'], first)
        self.assertEqual(first['result']['scan_count'], 262144,
                         'Unknown now reports captured candidate slots before refinement')
        struct.pack_into('<I', self.memory, off, 2000)
        next_reply = self.request('numeric-next', mode='changed')
        self.assertTrue(next_reply['ok'], next_reply)
        self.assertEqual(next_reply['result']['scan_count'], 1)
        self.assertEqual(next_reply['result']['scan_matches'][0]['address'], '+0x400')
        next_reply = self.request('numeric-next', mode='exact', value='2000')
        self.assertEqual(next_reply['result']['scan_count'], 1)

    def test_invalid_values_and_process_restart_fail_closed(self):
        self.assertFalse(self.request('numeric-first', kind='exact', width=4, value='-1')['ok'])
        self.assertFalse(self.request('numeric-first', kind='exact', width=1, value='256')['ok'])
        self.assertFalse(self.request('numeric-first', kind='exact', width=3, value='42')['ok'])
        self.assertFalse(self.request('numeric-first', kind='exact', width=4,
                                      value='42', start_mib=9)['ok'])
        struct.pack_into('<Q', self.memory, 4096, 0x123456789AB)
        first = self.request('numeric-first', kind='exact', width=8,
                             value='0x123456789AB', budget_mib=1)
        self.assertEqual(first['result']['scan_count'], 1)
        self.session = 'start2'
        self.assertFalse(self.request('numeric-edit', address='+0x1000', expected='0x123456789AB', value='0')['ok'])
        self.assertEqual(self.writes, [])

    def test_write_only_to_a_current_candidate(self):
        self.assertTrue(self.request('numeric-first', kind='exact', width=4,
                                     value='123', budget_mib=1)['ok'])
        self.assertFalse(self.request('numeric-edit', address='+0x100', expected='123', value='500')['ok'])
        self.assertFalse(self.request('numeric-edit', address='0x100', expected='123', value='500')['ok'])
        self.assertEqual(self.writes, [])

    def test_headers_and_pikachu_strings_are_anchors_not_guest_address(self):
        self.memory[0x24000:0x24004] = b'MOD0'
        self.memory[0x28000:0x28007] = b'Pikachu'
        reply = self.request('anchors', start_mib=0)
        self.assertTrue(reply['ok'], reply)
        self.assertIn('MOD0', [x['name'] for x in reply['result']['anchors']])
        self.assertIn('Pikachu UTF-8', [x['name'] for x in reply['result']['anchors']])
        self.assertFalse(reply['result']['confirmed'])

    def test_candidate_pages_show_more_than_first_24(self):
        for i in range(30):
            struct.pack_into('<I', self.memory, 0x1000 + i * 8, 777)
        first = self.request('numeric-first', kind='exact', width=4,
                             value='777', budget_mib=1)
        self.assertEqual(first['result']['scan_count'], 30)
        self.assertEqual(first['result']['scan_pages'], 2)
        self.assertEqual(len(first['result']['scan_matches']), 24)
        last = self.request('numeric-page', page=2)
        self.assertEqual(last['result']['scan_page'], 2)
        self.assertEqual(len(last['result']['scan_matches']), 6)


if __name__ == '__main__':
    unittest.main()
