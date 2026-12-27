"""Full Eden Exact search must retain >40k hits but reveal none until <100."""
import os
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden_candidates import ExactCandidates, CHUNK_BYTES
from malory_eden import EdenService, parse_maps
from malory_eden_fastscan import EdenFastScan


class DiskCandidatesTests(unittest.TestCase):
    def test_dense_bitmap_and_sparse_edit(self):
        with tempfile.TemporaryDirectory() as temp:
            store = ExactCandidates(4, directory=temp)
            store.add_uniform_chunk(0, CHUNK_BYTES, 0)
            self.assertEqual(len(store), 65536)
            self.assertEqual(store.get(CHUNK_BYTES-4), 0)
            self.assertEqual(store.page(65534, 24), [(CHUNK_BYTES-8, 0), (CHUNK_BYTES-4, 0)])
            store[CHUNK_BYTES-4] = 123
            self.assertEqual(store[CHUNK_BYTES-4], 123)
            self.assertEqual(store[0], 0)
            store.add(CHUNK_BYTES+8, 45)
            self.assertEqual(len(store), 65537)
            self.assertEqual(store.page(65536, 24), [(CHUNK_BYTES+8, 45)])
            store.close()

    def test_copy_uniform_chunk_with_new_value(self):
        with tempfile.TemporaryDirectory() as temp:
            old, new = ExactCandidates(4, temp), ExactCandidates(4, temp)
            old.add_uniform_chunk(0, CHUNK_BYTES, 42)
            new.copy_chunk(old, 0, uniform_override=43)
            self.assertEqual(new[0], 43)
            self.assertEqual(len(new), CHUNK_BYTES//4)
            old.close()
            new.close()


class FullScanTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(2 * 1024 * 1024)
        self.maps = parse_maps(f'{self.base:x}-{self.base+len(self.memory):x} rw-s 00000000 '
                               '00:01 351 /memfd:HostMemory (deleted)')
        self.service = EdenService(
            read_fn=lambda pid, addr, length: bytes(self.memory[addr-self.base:addr-self.base+length]),
            write_fn=lambda pid, addr, data: self.memory.__setitem__(slice(addr-self.base,
                                                                          addr-self.base+len(data)), data),
            maps_fn=lambda pid: self.maps, processes_fn=lambda: [(123, 'start')],
            start_fn=lambda pid: 'start')

    def ask(self, action, **args):
        response = self.service.request(action, args)
        self.assertTrue(response['ok'], response)
        return response['result']

    def tearDown(self):
        self.service._clear_numeric()

    def test_full_dense_first_and_last_candidate_survives_refinement(self):
        # Zero occurs 524,288 times. Old behaviour silently saved first 40k.
        first = self.ask('numeric-first', kind='exact', width=4, value='0', budget_mib=1)
        self.assertEqual(first['scan_count'], 262144)
        self.assertTrue(first['scan_more'])
        self.assertTrue(first['scan_hits_hidden'])
        self.assertEqual(first['scan_matches'], [])
        full = self.ask('numeric-more', budget_mib=1)
        self.assertEqual(full['scan_count'], 524288)
        self.assertEqual(full['scan_cursor_mib'], 2)
        self.assertFalse(full['scan_more'])
        self.assertFalse(full['scan_limit_hit'])
        self.assertEqual(full['scan_matches'], [])
        target = len(self.memory)-4
        struct.pack_into('<I', self.memory, target, 250)
        next_scan = self.ask('numeric-next', mode='increased')
        self.assertEqual(next_scan['scan_count'], 1)
        self.assertFalse(next_scan['scan_hits_hidden'])
        self.assertEqual(next_scan['scan_matches'],
                         [{'address': f'+0x{target:X}', 'value': '250'}])
        self.assertTrue(self.ask('numeric-edit', address=f'+0x{target:X}',
                                 expected='250', value='500')['edited']['readback'])

    def test_99_visible_but_100_not_visible(self):
        for count in (100, 99):
            self.service._clear_numeric()
            self.memory[:] = b'\xff' * len(self.memory)
            for i in range(count):
                struct.pack_into('<I', self.memory, 256+i*4, 999)
            self.ask('numeric-first', kind='exact', width=4, value='999', budget_mib=2)
            result = self.ask('numeric-next', mode='unchanged')
            self.assertEqual(result['scan_count'], count)
            self.assertEqual(result['scan_hits_hidden'], count >= 100)
            self.assertEqual(len(result['scan_matches']), 0 if count >= 100 else 24)


class NativeFullScanTests(unittest.TestCase):
    def test_fast_worker_recovers_all_candidates_after_40k_saturation(self):
        binary = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'bin', 'eden-fastscan')
        if not os.path.isfile(binary):
            self.skipTest('Native Eden scanner unavailable')
        fd = os.memfd_create('HostMemory', os.MFD_CLOEXEC)
        size = 8 * 1024 * 1024
        try:
            os.ftruncate(fd, size)
            stats = os.fstat(fd)
            device = f'{os.major(stats.st_dev):02x}:{os.minor(stats.st_dev):02x}'
            base = 0x700000000000
            maps = parse_maps(f'{base:x}-{base+size:x} rw-s 00000000 '
                              f'{device} {stats.st_ino} /memfd:HostMemory (deleted)')
            service = EdenService(read_fn=lambda _, addr, length: os.pread(fd, length, addr-base),
                                  maps_fn=lambda _: maps, processes_fn=lambda: [(os.getpid(), 'start')],
                                  start_fn=lambda _: 'start')
            service.fast_exact = EdenFastScan(binary)
            reply = service.request('numeric-auto-start', {'width': 4, 'value': '0'})
            self.assertTrue(reply['ok'], reply)
            deadline = time.monotonic()+10
            while time.monotonic()<deadline:
                status = service.request('numeric-auto-status', {})
                if not status['result']['scan_auto_running']:
                    break
                time.sleep(.01)
            self.assertFalse(status['result']['scan_auto_running'])
            self.assertEqual(status['result']['scan_auto_error'], '')
            self.assertEqual(status['result']['scan_cursor_mib'], 8)
            self.assertEqual(status['result']['scan_count'], size//4)
            self.assertTrue(status['result']['scan_hits_hidden'])
            self.assertEqual(status['result']['scan_matches'], [])
            os.pwrite(fd, struct.pack('<I', 777), size-4)
            refined = service.request('numeric-next', {'mode': 'increased'})
            self.assertTrue(refined['ok'], refined)
            self.assertEqual(refined['result']['scan_matches'],
                             [{'address': f'+0x{size-4:X}', 'value': '777'}])
            service._clear_numeric()
        finally:
            os.close(fd)


if __name__ == '__main__':
    unittest.main()
