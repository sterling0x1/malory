"""XOR two-known-value discovery: compressed first pass, stable key, guarded edit."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_xor import XORBaseline, XORMatcher


class EdenXorTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(2 * 1024 * 1024)
        self.maps = parse_maps(f'{self.base:x}-{self.base+len(self.memory):x} rw-s 00000000 00:01 853 /memfd:HostMemory (deleted)')
        self.session = 'start1'
        self.writes = []

        def read(pid, address, length):
            self.assertEqual(pid, 123)
            off = address - self.base
            self.assertGreaterEqual(off, 0)
            self.assertLessEqual(off + length, len(self.memory))
            return bytes(self.memory[off:off + length])

        def write(pid, address, data):
            self.writes.append((address, data))
            off = address - self.base
            self.memory[off:off+len(data)] = data

        self.temp = tempfile.TemporaryDirectory()
        self.service = EdenService(read_fn=read, write_fn=write,
                                   maps_fn=lambda pid:self.maps,
                                   processes_fn=lambda:[(123,self.session)],
                                   start_fn=lambda pid:self.session,
                                   xor_scratch_dir=self.temp.name)

    def tearDown(self):
        self.service._clear_numeric()
        self.temp.cleanup()

    def call(self, action, **args):
        return self.service.request(action, args)

    def test_two_snapshot_xor_key_then_subsequent_refine_and_write(self):
        addr, key = 0x12340, 0xA1B2C3D4
        struct.pack_into('<I', self.memory, addr, 450 ^ key)
        first = self.call('numeric-first', kind='xor', width=4, value='450', budget_mib=1)
        self.assertTrue(first['ok'], first)
        self.assertEqual(first['result']['scan_count'], 0)
        self.assertEqual(first['result']['scan_engine'], 'Python/zlib fallback')
        self.assertEqual(first['result']['scan_native_capture_mib'], 0)
        self.assertEqual(first['result']['scan_fallback_capture_mib'], 1)
        self.assertIn('HostMemory fd', first['result']['scan_fallback_reason'])
        self.assertTrue(first['result']['scan_more'])
        self.assertTrue(first['result']['scan_xor_awaiting'])
        self.assertTrue(self.call('numeric-more', budget_mib=1)['ok'])
        self.assertFalse(self.call('status')['result']['scan_more'])
        self.assertEqual(os.listdir(self.temp.name), [], 'baseline must be anonymous/unlinked')

        struct.pack_into('<I', self.memory, addr, 500 ^ key)
        wrong_mode = self.call('numeric-next', mode='changed', value='500')
        self.assertFalse(wrong_mode['ok'])
        self.assertFalse(self.call('numeric-next', mode='xor', value='450')['ok'])
        next_one = self.call('numeric-next', mode='xor', value='500', budget_mib=1)
        self.assertTrue(next_one['ok'], next_one)
        self.assertTrue(next_one['result']['scan_xor_refining'])
        next_two = self.call('numeric-next', mode='xor', value='500', budget_mib=1)
        self.assertTrue(next_two['ok'], next_two)
        self.assertEqual(next_two['result']['scan_count'], 1)
        self.assertEqual(next_two['result']['scan_matches'][0], {'address':f'+0x{addr:X}','value':'500'})
        self.assertEqual(self.service.numeric['xor_keys'][addr], key)
        self.assertNotIn('xor_baseline', self.service.numeric, 'compressed disk baseline closed after narrowing')

        struct.pack_into('<I', self.memory, addr, 700 ^ key)
        next_three = self.call('numeric-next', mode='xor', value='700')
        self.assertEqual(next_three['result']['scan_count'], 1)
        bad = self.call('numeric-edit', address=f'+0x{addr:X}', expected='500', value='999')
        self.assertFalse(bad['ok'])
        self.assertFalse(self.writes)
        edited = self.call('numeric-edit', address=f'+0x{addr:X}', expected='700', value='999')
        self.assertTrue(edited['ok'], edited)
        self.assertEqual(struct.unpack_from('<I', self.memory, addr)[0], 999 ^ key)
        self.assertEqual(edited['result']['edited']['value'], '999')

    def test_xor_storage_cap_reports_partial_coverage(self):
        baseline = XORBaseline(max_bytes=128)
        # A truly uniform page is now free to store as repeat metadata;
        # exercise the cap with a compressible-but-nonuniform page instead.
        self.assertFalse(baseline.add(0, b'ZY' * 131072))
        self.assertTrue(baseline.storage_limit)
        baseline.close()

    def test_native_delta_matcher(self):
        matcher = XORMatcher(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'bin', 'eden-xor.so'))
        self.assertIsNotNone(matcher.native, 'shipped x86-64 native matcher must load')
        old = struct.pack('<IIII', 0x11223344, 0x01234567, 8, 99)
        new = struct.pack('<IIII', 0x11223344 ^ 0x55, 0x01234567, 9, 99)
        self.assertEqual(matcher.find(old,new,4,0x55,20), [0])
        for width,values in [(1,[11,22]),(2,[1111,2222]),(8,[0x1234567890ABCDEF,0xBADCAFEBABE])]:
            fmt = {1:'B',2:'H',8:'Q'}[width]
            before = struct.pack('<'+fmt*2,*values)
            after = struct.pack('<'+fmt*2,values[0]^3,values[1])
            self.assertEqual(matcher.find(before,after,width,3,2), [0])

    def test_pid_restart_discards_anonymous_snapshot(self):
        self.assertTrue(self.call('numeric-first',kind='xor',width=4,value='100',budget_mib=1)['ok'])
        self.session='start2'
        self.assertFalse(self.call('numeric-next',mode='xor',value='101')['ok'])
        self.assertIsNone(self.service.numeric)


if __name__ == '__main__':
    unittest.main()
