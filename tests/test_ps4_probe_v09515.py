import ctypes, mmap, os, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ['DECKY_PLUGIN_LOG_DIR'] = tempfile.mkdtemp()
import malory_ps4_probe as probe

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'azahar-scan.so')


class ProbeTests(unittest.TestCase):
    def test_patterns(self):
        labels = [p[0] for p in probe.patterns('24550')]
        self.assertEqual(labels, ['i32', 'i32 x100', 'i64', 'i64 x100', 'f32', 'f64'])
        self.assertEqual(probe.patterns('0000014550'), probe.patterns('14550'))   # the zero-padded value box text
        self.assertEqual(probe.patterns('abc'), [])
        self.assertEqual(probe.patterns('0'), [])
        self.assertEqual([p[0] for p in probe.patterns('1.5')], ['f32', 'f64'])

    def test_finds_values_by_mapping(self):
        big = mmap.mmap(-1, 4 << 30, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | 0x4000,
                        prot=mmap.PROT_READ | mmap.PROT_WRITE)
        addr = ctypes.addressof(ctypes.c_char.from_buffer(big))
        big[64 * 4096:64 * 4096 + 4] = struct.pack('<I', 14550)
        big[70 * 4096:70 * 4096 + 4] = struct.pack('<I', 1455000)    # cents
        result = probe.run_probe(os.getpid(), LIB, '0000014550')
        self.assertTrue(result['ok'], result)
        text = ' '.join(s['detail'] for s in result['steps'])
        self.assertIn(hex(addr + 64 * 4096), text)
        self.assertIn(hex(addr + 70 * 4096), text)
        self.assertTrue(os.path.exists(result['report']))

    def test_cents_and_diff_between_probes(self):
        big = mmap.mmap(-1, 1 << 30, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | 0x4000,
                        prot=mmap.PROT_READ | mmap.PROT_WRITE)
        addr = ctypes.addressof(ctypes.c_char.from_buffer(big))
        spot = addr + 300 * 4096 + 16
        big[300 * 4096 + 16:300 * 4096 + 20] = struct.pack('<I', 1450137)     # $14,501.37 in cents
        first = probe.run_probe(os.getpid(), LIB, '14501')
        text = ' '.join(s['detail'] for s in first['steps'])
        self.assertIn(hex(spot), text)                                       # found by the cents range
        big[300 * 4096 + 16:300 * 4096 + 20] = struct.pack('<I', 1422150)     # money changed: $14,221.50
        second = probe.run_probe(os.getpid(), LIB, '14221')
        held = [s for s in second['steps'] if s['step'].startswith('Held 14501 then 14221 as i32 cents')]
        self.assertTrue(held, [s['step'] for s in second['steps']])
        self.assertIn(hex(spot), held[0]['detail'])


if __name__ == '__main__':
    unittest.main()
