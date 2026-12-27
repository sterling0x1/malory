"""Native Eden Exact scanner: real Linux memory reads and safe Python fallback."""
import ctypes
import mmap
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_scan import NativeExactScanner, NativeScanUnavailable
from malory_mgba_direct import read_process


NATIVE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'bin', 'eden-scan.so')


@unittest.skipUnless(os.path.isfile(NATIVE_PATH), 'Native exact library has not been built')
class EdenNativeExactTests(unittest.TestCase):
    def setUp(self):
        self.memory = mmap.mmap(-1, 2 * 1024 * 1024, access=mmap.ACCESS_WRITE)
        self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        self.pid = os.getpid()
        self.native = NativeExactScanner(NATIVE_PATH)
        self.assertTrue(self.native.available)

    def tearDown(self):
        self.memory.close()

    def test_native_exact_all_widths_and_alignment(self):
        cases = [(1, 0x101, 222), (2, 0x312, 65530),
                 (4, 0x410, 0x72AE3951), (8, 0x500, 0x1234567887654321)]
        for width, at, value in cases:
            struct.pack_into({1: '<B', 2: '<H', 4: '<I', 8: '<Q'}[width],
                             self.memory, at, value)
            hits, processed, failures = self.native.scan(
                self.pid, self.base, 0, len(self.memory), width, value, 64)
            self.assertEqual(hits, [at])
            self.assertEqual(processed, len(self.memory))
            self.assertEqual(failures, 0)

    def test_capacity_is_bounded(self):
        hits, processed, failures = self.native.scan(
            self.pid, self.base, 0, len(self.memory), 4, 0, 2)
        self.assertEqual(hits, [0, 4])
        self.assertLessEqual(processed, len(self.memory))
        self.assertEqual(failures, 0)

    def test_nonzero_window_ignores_outside_matches(self):
        value = 0x1A2B3C4D
        start = 1 * 1024 * 1024
        length = 128 * 1024
        before, first, second, after = start - 4, start + 8, start + 0x124, start + length
        for offset in (before, first, second, after):
            struct.pack_into('<I', self.memory, offset, value)
        hits, processed, failures = self.native.scan(
            self.pid, self.base, start, length, 4, value, 16)
        self.assertEqual(hits, [first, second])
        self.assertEqual(processed, length)
        self.assertEqual(failures, 0)

    def test_eden_service_uses_native_and_retains_verified_edit(self):
        struct.pack_into('<I', self.memory, 0x12340, 4529)
        start = 'start123'
        maps = parse_maps(f'{self.base:x}-{self.base + len(self.memory):x} '
                          'rw-s 00000000 00:01 123 /memfd:HostMemory (deleted)')
        writes = []

        def guarded_write(pid, addr, data):
            self.assertEqual(pid, self.pid)
            writes.append((addr, bytes(data)))
            self.memory[addr - self.base:addr - self.base + len(data)] = data

        service = EdenService(read_fn=read_process, write_fn=guarded_write,
                              maps_fn=lambda pid: maps,
                              processes_fn=lambda: [(self.pid, start)],
                              start_fn=lambda pid: start)
        first = service.request('numeric-first',
                                {'kind': 'exact', 'width': 4, 'value': '4529', 'budget_mib': 1})
        self.assertTrue(first['ok'], first)
        self.assertIn(first['result']['scan_engine'], ('memscan remote', 'native C'))
        self.assertGreater(first['result']['scan_last_ms'], 0)
        self.assertEqual(first['result']['scan_last_mib'], 1.0)
        self.assertGreater(first['result']['scan_last_mib_s'], 0)
        self.assertEqual(first['result']['scan_matches'],
                         [{'address': '+0x12340', 'value': '4529'}])
        # The CI sandbox hides /proc/<numeric PID>/mem even for self-process
        # reads. Keep native scanning under test but use the injected reader
        # for the existing read-before-write safety check.
        service.read_fn = lambda pid, addr, length: bytes(
            self.memory[addr - self.base:addr - self.base + length])
        edit = service.request('numeric-edit',
                               {'address': '+0x12340', 'expected': '4529', 'value': '6000'})
        self.assertTrue(edit['ok'], edit)
        self.assertEqual(struct.unpack_from('<I', self.memory, 0x12340)[0], 6000)
        self.assertEqual(len(writes), 1)

        class Denied:
            available = True

            @staticmethod
            def scan(*_args):
                raise NativeScanUnavailable('simulated process_vm_readv denied')

        service.native_exact = Denied()
        service.memscan_exact = None
        again = service.request('numeric-first',
                                {'kind': 'exact', 'width': 4, 'value': '6000', 'budget_mib': 1})
        self.assertTrue(again['ok'], again)
        self.assertEqual(again['result']['scan_engine'], 'python fallback')
        self.assertEqual(again['result']['scan_count'], 1)
        self.assertIn('simulated', again['result']['scan_fallback_reason'])

    def test_native_load_error_is_explained(self):
        missing = NativeExactScanner('/definitely/not/installed/eden-scan.so')
        self.assertFalse(missing.available)
        self.assertIn('missing', missing.load_error)
        with self.assertRaisesRegex(NativeScanUnavailable, 'missing'):
            missing.scan(self.pid, self.base, 0, 4096, 4, 123, 8)

    def test_unreadable_page_does_not_hide_adjacent_results(self):
        memory = mmap.mmap(-1, 3 * 4096, access=mmap.ACCESS_WRITE)
        base = ctypes.addressof(ctypes.c_char.from_buffer(memory))
        struct.pack_into('<I', memory, 0x80, 0xDEADBEEF)
        struct.pack_into('<I', memory, 2 * 4096 + 0x80, 0xDEADBEEF)
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.mprotect.restype = ctypes.c_int
        self.assertEqual(libc.mprotect(base + 4096, 4096, 0), 0)
        try:
            hits, processed, failures = self.native.scan(
                self.pid, base, 0, 3 * 4096, 4, 0xDEADBEEF, 8)
            self.assertEqual(hits, [0x80, 2 * 4096 + 0x80])
            self.assertEqual(processed, 3 * 4096)
            # /proc/self/mem can read PROT_NONE pages via FOLL_FORCE, whereas
            # process_vm_readv cannot. Either path must retain both hits.
            self.assertGreaterEqual(failures, 0)
        finally:
            self.assertEqual(libc.mprotect(base + 4096, 4096, 3), 0)
            memory.close()


if __name__ == '__main__':
    unittest.main()
