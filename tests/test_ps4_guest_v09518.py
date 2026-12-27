"""Guest-only PS4 scan: a value in BackingDmem at a guest address is found once; the host alias copy and host heap
are not scanned."""
import ctypes, os, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('DECKY_PLUGIN_LOG_DIR', tempfile.mkdtemp())
from malory_ps4_guest import guest_regions, Ps4LayoutError, GUEST_MIN, GUEST_MAX
from malory_pc_scan import PcScan, PcScanError

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'azahar-scan.so')
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
PROT_RW, MAP_SHARED, MAP_FIXED_NOREPLACE = 3, 0x01, 0x100000
SAMPLE = """\
00400000-28000000 rw-p 00000000 00:00 0
28000000-28100000 rw-s 00000000 00:01 5 /memfd:BackingDmem (deleted)
28100000-28200000 r--s 00100000 00:01 5 /memfd:BackingDmem (deleted)
800000000-800100000 rwxp 00000000 00:00 0
5500000000000-5600000000000 rw-p 00000000 00:00 0
55aa00000000-55aa00100000 rw-p 00000000 00:00 0 [heap]
7f0000000000-7f0040000000 rw-s 00000000 00:01 5 /memfd:BackingDmem (deleted)
7f0050000000-7f0050100000 rw-p 00000000 00:00 0
"""


class GuestTests(unittest.TestCase):
    def test_layout_from_maps(self):
        regions, summary = guest_regions(SAMPLE)
        self.assertIn((0x28000000, 0x28100000), regions)
        self.assertIn((0x800000000, 0x800100000), regions)          # guest code/data (rwx)
        self.assertNotIn((0x28100000, 0x28200000), regions)         # read-only
        self.assertTrue(all(GUEST_MIN <= s and e <= GUEST_MAX for s, e in regions))   # alias, heap, high anon out
        self.assertEqual(summary['dmem_alias_mib'], 1024)

    def test_unrecognised_layout_refuses(self):
        with self.assertRaises(Ps4LayoutError):
            guest_regions('7f0050000000-7f0050100000 rw-p 00000000 00:00 0\n')

    def test_live_guest_copy_found_alias_ignored(self):
        size = 1 << 20
        fd = os.memfd_create('BackingDmem')
        os.ftruncate(fd, size)
        guest = libc.mmap(0x3000000000, size, PROT_RW, MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0)
        alias = libc.mmap(None, size, PROT_RW, MAP_SHARED, fd, 0)
        if guest in (None, ctypes.c_void_p(-1).value) or guest != 0x3000000000:
            self.skipTest('cannot map at a fixed guest address here')
        ctypes.memmove(guest + 0x1230, struct.pack('<I', 98765), 4)   # alias shows the same bytes
        with open('/proc/self/maps') as f:
            regions, _ = guest_regions(f.read())
        try:
            scan = PcScan(LIB, os.getpid(), regions=regions, modes=('exact', 'unknown', 'xor'), resident_only=True)
            page = scan.first(3, 'exact', '98765')
        except (PcScanError, OSError) as exc:
            self.skipTest(f'process memory reads not allowed here: {exc}')
        self.assertEqual(page['count'], 1)
        self.assertEqual(page['rows'][0]['address'], '0x3000001230')
        self.assertNotEqual(alias, guest)
        scan.close()


if __name__ == '__main__':
    unittest.main()
