"""Scans say what they could not read: an unreadable game is an error, a partial scan says so, a clean scan with no
matches stays a normal zero result (audit F07)."""
import ctypes
import mmap
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from malory_pc_scan import PcScan, PcScanError  # noqa: E402

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'azahar-scan.so')
PID = os.getpid()


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.mem = mmap.mmap(-1, 1 << 20)
        self.host = ctypes.addressof(ctypes.c_char.from_buffer(self.mem))
        struct.pack_into('<I', self.mem, 0x1000, 777)
        # An address range nothing is mapped at (just below the null guard): reads fail.
        self.hole = (0x10000, 0x10000 + (1 << 20))

    def tearDown(self):
        self.mem = None

    def scan(self, regions):
        return PcScan(LIB, PID, regions=regions, big_endian=False, address_base=0, modes=('exact', 'unknown', 'xor'))

    def test_nothing_readable_is_an_error_not_zero_matches(self):
        scan = self.scan([self.hole])
        with self.assertRaises(PcScanError) as caught:
            scan.first(3, 'exact', '777')
        self.assertIn('Could not read any of the game', str(caught.exception))
        scan.close()

    def test_partial_scan_reports_its_coverage(self):
        scan = self.scan([(self.host, self.host + (1 << 20)), self.hole])
        page = scan.first(3, 'exact', '777')
        self.assertEqual(page['count'], 1)
        self.assertIn('Partial scan: 1 of 2 memory region(s) could not be read', page['coverage'])
        scan.close()

    def test_region_read_only_in_part_is_partial(self):
        # 2 MiB mapped, then the second MiB unmapped: the read stops halfway through the one region (alpha.24).
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        size = 2 << 20
        at = libc.mmap(None, size, 3, 0x22, -1, 0)
        self.assertNotEqual(at, ctypes.c_void_p(-1).value)
        self.addCleanup(libc.munmap, at, size)
        ctypes.memmove(at + 0x2000, struct.pack('<I', 777), 4)
        self.assertEqual(libc.munmap(at + (1 << 20), 1 << 20), 0)
        scan = self.scan([(at, at + size)])
        page = scan.first(3, 'exact', '777')
        self.assertEqual(page['count'], 1)
        self.assertIn('1 region(s) could only be read in part', page['coverage'])
        self.assertIn('1 of 2 MiB missed', page['coverage'])
        scan.close()

    def test_clean_scan_with_no_matches_is_a_normal_zero(self):
        scan = self.scan([(self.host, self.host + (1 << 20))])
        page = scan.first(3, 'exact', '123456789')
        self.assertEqual(page['count'], 0)
        self.assertIsNone(page['coverage'])
        scan.close()


if __name__ == '__main__':
    unittest.main()
