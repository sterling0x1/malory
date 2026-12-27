import sys, unittest
sys.path.insert(0, '.')
import malory_autoscan as A


class AutoScan(unittest.TestCase):
    def mem(self):
        m = bytearray(64)
        m[4] = 100                                   # u8 100
        m[8:10] = (100).to_bytes(2, 'little')         # u16 100
        m[16:20] = (100).to_bytes(4, 'little')        # u32 100
        return bytes(m)

    def find(self, snap, value):
        def f(w):
            return [o for o in range(0, len(snap), w) if int.from_bytes(snap[o:o + w], 'little') == value]
        return f

    def test_first_finds_all_three_widths(self):
        snap = self.mem()
        keys = A.first(self.find(snap, 100), 100)
        got = {A.unpack(k) for k in keys}
        self.assertTrue({(4, 1), (8, 2), (16, 4)} <= got)
        # u32 at 16 also reads as u16 100 at 16 and u8 100 at 16
        self.assertIn((16, 1), got); self.assertIn((16, 2), got)

    def test_value_too_big_for_narrow_widths(self):
        snap = bytearray(16); snap[0:4] = (70000).to_bytes(4, 'little')
        keys = A.first(self.find(bytes(snap), 70000), 70000)
        self.assertEqual([A.unpack(k) for k in keys], [(0, 4)])

    def test_refine_each_width_on_its_own_bytes(self):
        before = self.mem(); after = bytearray(before)
        after[4] = 90; after[16:20] = (80).to_bytes(4, 'little')
        keys = A.first(self.find(before, 100), 100)
        dec = {A.unpack(k) for k in A.refine(keys, before, bytes(after), 'decreased', 0)}
        self.assertIn((4, 1), dec); self.assertIn((16, 4), dec)
        self.assertNotIn((8, 2), dec)
        same = {A.unpack(k) for k in A.refine(keys, before, bytes(after), 'unchanged', 0)}
        self.assertIn((8, 2), same)
        ex = {A.unpack(k) for k in A.refine(keys, before, bytes(after), 'exact', 80)}
        self.assertIn((16, 4), ex); self.assertNotIn((4, 1), ex)


if __name__ == '__main__':
    unittest.main()
