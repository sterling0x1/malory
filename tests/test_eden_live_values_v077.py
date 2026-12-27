"""Live previews reread memory without modifying scan candidates or result paging."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps


class EdenLiveValuesTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(2 * 1024 * 1024)
        self.run_id = 'session-one'
        maps = parse_maps(f'{self.base:x}-{self.base+len(self.memory):x} rw-s 00000000 00:01 451 '
                          '/memfd:HostMemory (deleted)')
        self.reads = []

        def read(pid, address, length):
            self.assertEqual(pid, 432)
            off = address - self.base
            self.assertGreaterEqual(off, 0)
            self.assertLessEqual(off + length, len(self.memory))
            self.reads.append((off, length))
            return bytes(self.memory[off:off + length])

        self.service = EdenService(read_fn=read, maps_fn=lambda _: maps,
                                   processes_fn=lambda: [(432, self.run_id)],
                                   start_fn=lambda _: self.run_id)

    def request(self, action, **args):
        reply = self.service.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_changed_live_values_do_not_mutate_scan_candidates(self):
        struct.pack_into('<I', self.memory, 0x1000, 250)
        first = self.request('numeric-first', kind='exact', width=4, value='250', budget_mib=1)
        self.assertEqual(first['scan_count'], 1)
        struct.pack_into('<I', self.memory, 0x1000, 750)
        self.reads.clear()
        live = self.request('numeric-live')
        self.assertEqual(live['scan_live_values'], [{'address': '+0x1000', 'value': '750'}])
        self.assertEqual(self.reads, [(0x1000, 4)])
        self.assertEqual(self.request('numeric-page', page=1)['scan_matches'][0]['value'], '250')
        refined = self.request('numeric-next', mode='increased')
        self.assertEqual(refined['scan_matches'][0]['value'], '750')

    def test_live_edit_rechecks_snapshot_and_current_memory(self):
        struct.pack_into('<I', self.memory, 0x1000, 250)
        self.request('numeric-first', kind='exact', width=4, value='250', budget_mib=1)
        self.service.write_fn = lambda pid, addr, data: struct.pack_into('4s', self.memory, addr-self.base, data)
        args = dict(address='+0x1000', expected='750', scan_value='250', value='999')
        self.assertFalse(self.service.request('numeric-edit', args)['ok'])
        struct.pack_into('<I', self.memory, 0x1000, 750)
        self.assertFalse(self.service.request('numeric-edit', dict(args, scan_value='0'))['ok'])
        self.request('numeric-edit', **args)
        self.assertEqual(struct.unpack_from('<I', self.memory, 0x1000)[0], 999)

    def test_only_current_page_is_read(self):
        for i in range(30):
            struct.pack_into('<I', self.memory, 0x1000+i*8, 111)
        first = self.request('numeric-first', kind='exact', width=4, value='111', budget_mib=1)
        self.assertEqual(first['scan_count'], 30)
        self.request('numeric-page', page=2)
        self.reads.clear()
        live = self.request('numeric-live')
        self.assertEqual(len(live['scan_live_values']), 6)
        self.assertEqual(len(self.reads), 6)
        self.assertEqual(live['scan_page'], 2)

    def test_no_live_reads_until_fewer_than_100_candidates(self):
        for i in range(100):
            struct.pack_into('<I', self.memory, 0x1000+i*8, 121)
        first = self.request('numeric-first', kind='exact', width=4, value='121', budget_mib=1)
        self.assertTrue(first['scan_hits_hidden'])
        self.reads.clear()
        self.assertEqual(self.request('numeric-live')['scan_live_values'], [])
        self.assertEqual(self.reads, [])

    def test_restart_rejects_live_read(self):
        struct.pack_into('<I', self.memory, 0x1000, 250)
        self.request('numeric-first', kind='exact', width=4, value='250', budget_mib=1)
        self.run_id = 'session-two'
        self.assertFalse(self.service.request('numeric-live', {})['ok'])


if __name__ == '__main__':
    unittest.main()
