"""Native mmap+Zstd Unknown/XOR snapshot capture and atomic disk caps."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_xor import CHUNK_BYTES, XORBaseline


@unittest.skipUnless(hasattr(os, 'memfd_create'), 'Linux memfd required')
class NativeCaptureTests(unittest.TestCase):
    def setUp(self):
        self.fd = os.memfd_create('eden-test-HostMemory')
        self.size = 4 << 20
        os.ftruncate(self.fd, self.size)
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self):
        os.close(self.fd)
        self.temp.cleanup()

    def baseline(self, cap=64 << 20):
        baseline = XORBaseline(directory=None, max_bytes=cap)
        self.assertIsNotNone(baseline.native, 'compiled native/Zstd helper should load')
        self.addCleanup(baseline.close)
        return baseline

    def test_native_roundtrip_zero_repeated_and_random_records(self):
        repeated = struct.pack('<I', 0x12345678) * (CHUNK_BYTES // 4)
        random = os.urandom(CHUNK_BYTES)
        os.pwrite(self.fd, repeated, CHUNK_BYTES)
        os.pwrite(self.fd, random, 2 * CHUNK_BYTES)
        baseline = self.baseline()
        self.assertTrue(baseline.capture_native(self.fd, 0, CHUNK_BYTES * 3, 4))
        self.assertEqual([row[4] for row in baseline.index[:2]], [2, 2])
        for index, expected in enumerate((bytes(CHUNK_BYTES), repeated, random)):
            self.assertEqual(baseline.read_entry(index), (index * CHUNK_BYTES, expected))
        self.assertLess(baseline.bytes_used, CHUNK_BYTES + 10000)
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_native_cap_discards_entire_failed_window(self):
        baseline = self.baseline(cap=64)
        self.assertTrue(baseline.capture_native(self.fd, 0, CHUNK_BYTES, 4))
        expected = list(baseline.index)
        os.pwrite(self.fd, os.urandom(CHUNK_BYTES), CHUNK_BYTES)
        self.assertFalse(baseline.capture_native(self.fd, CHUNK_BYTES, CHUNK_BYTES, 4))
        self.assertTrue(baseline.storage_limit)
        self.assertEqual(baseline.index, expected)
        self.assertEqual(baseline.bytes_used, 0)
        self.assertEqual(os.fstat(baseline.file.fileno()).st_size, 0)

    def test_unaligned_user_window_captures_exact_bytes(self):
        offset = 0x1134
        payload = os.urandom(512 * 1024)
        os.pwrite(self.fd, payload, offset)
        baseline = self.baseline()
        self.assertTrue(baseline.capture_native(self.fd, offset, len(payload), 4))
        self.assertEqual(b''.join(baseline.read_entry(i)[1]
                                  for i in range(len(baseline.index))), payload)

    def test_eden_unknown_uses_native_hostmemory_capture_and_refines(self):
        base = 0x700000000000
        addr = (2 << 20) + 64
        maps = parse_maps(f'{base:x}-{base+self.size:x} rw-s 00000000 00:01 853 /memfd:HostMemory (deleted)')
        service = EdenService(
            read_fn=lambda pid, address, length: os.pread(self.fd, length, address - base),
            write_fn=lambda pid, address, data: os.pwrite(self.fd, data, address - base),
            maps_fn=lambda pid: maps,
            processes_fn=lambda: [(123, 'session')],
            start_fn=lambda pid: 'session',
            xor_scratch_dir=self.temp.name)
        service._backing_fd = lambda pid, backing: os.dup(self.fd)
        try:
            for i in range(4):
                result = service.request('numeric-first' if i == 0 else 'numeric-more',
                                         {'kind':'unknown', 'width':4, 'budget_mib':1})
                self.assertTrue(result['ok'], result)
                self.assertEqual(result['result']['scan_engine'], 'native mmap x2 / Zstd snapshot')
                self.assertEqual(result['result']['scan_native_capture_mib'], i + 1)
                self.assertEqual(result['result']['scan_fallback_capture_mib'], 0)
                self.assertEqual(result['result']['scan_fallback_reason'], '')
            self.assertEqual(result['result']['scan_cursor_mib'], 4)
            os.pwrite(self.fd, struct.pack('<I', 452), addr)
            next_result = service.request('numeric-next', {'mode':'changed', 'budget_mib':4})
            self.assertTrue(next_result['ok'], next_result)
            self.assertEqual(next_result['result']['scan_matches'],
                             [{'address':f'+0x{addr:X}', 'value':'452'}])
        finally:
            service._clear_numeric()

    def test_mixed_fallback_and_native_coverage_is_reported(self):
        base = 0x700000000000
        maps = parse_maps(f'{base:x}-{base+self.size:x} rw-s 00000000 00:01 853 /memfd:HostMemory (deleted)')
        service = EdenService(
            read_fn=lambda pid, address, length: os.pread(self.fd, length, address - base),
            maps_fn=lambda pid: maps,
            processes_fn=lambda: [(123, 'session')],
            start_fn=lambda pid: 'session',
            xor_scratch_dir=self.temp.name)
        calls = [0]

        def fd_for_window(pid, backing):
            calls[0] += 1
            return -1 if calls[0] == 1 else os.dup(self.fd)

        service._backing_fd = fd_for_window
        try:
            first = service.request('numeric-first', {'kind':'xor', 'width':4, 'value':'80', 'budget_mib':1})
            self.assertTrue(first['ok'], first)
            self.assertIn('HostMemory fd', first['result']['scan_fallback_reason'])
            more = service.request('numeric-more', {'budget_mib':1})
            self.assertTrue(more['ok'], more)
            self.assertEqual(more['result']['scan_engine'], 'native mmap x2 / Zstd snapshot')
            self.assertEqual(more['result']['scan_fallback_capture_mib'], 1)
            self.assertEqual(more['result']['scan_native_capture_mib'], 1)
        finally:
            service._clear_numeric()


if __name__ == '__main__':
    unittest.main()
