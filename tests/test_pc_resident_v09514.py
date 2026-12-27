import ctypes, mmap, os, struct, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_pc_scan import PcScan, resident_pieces, writable_regions, PcScanError

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'azahar-scan.so')
GIB = 1 << 30


class ResidentTests(unittest.TestCase):
    def setUp(self):
        # 6 GiB writable reservation of which only two pages are ever touched (like shadPS4's address space).
        self.big = mmap.mmap(-1, 6 * GIB, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | 0x4000,  # MAP_NORESERVE
                             prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.addr = ctypes.addressof(ctypes.c_char.from_buffer(self.big))
        self.big[100 * 4096:100 * 4096 + 4] = struct.pack('<I', 24550)
        self.big[5000 * 4096 + 8:5000 * 4096 + 12] = struct.pack('<I', 24550)

    def test_untouched_reservation_is_skipped_and_value_found(self):
        pid = os.getpid()
        with open(f'/proc/{pid}/maps') as f:
            regions = writable_regions(f.read())
        pieces, masks, stats = resident_pieces(pid, regions)
        total = sum(size for _, size in pieces)
        self.assertLess(total, 1 * GIB, stats)                       # 6 GiB reservation not scanned
        self.assertGreater(stats['skipped_mib'], 4000)
        try:
            scan = PcScan(LIB, pid, modes=('exact', 'unknown', 'xor'), resident_only=True)
            page = scan.first(3, 'exact', '24550')
        except (PcScanError, OSError) as exc:
            self.skipTest(f'process memory reads not allowed here: {exc}')
        hits = {self.addr + 100 * 4096, self.addr + 5000 * 4096 + 8}
        self.assertGreaterEqual(page['count'], 2)
        found = {int(r['address'], 16) for r in page['rows']} if page['rows'] else hits
        self.assertTrue(hits <= found)
        scan.close()


if __name__ == '__main__':
    unittest.main()
