"""Regression: full-range Unknown, uncapped XOR, Float32/64 and native compare."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_compare import EdenComparator


class FullScanTests(unittest.TestCase):
    def build(self, size):
        self.base = 0x700000000000
        self.memory = bytearray(size)
        self.temp = tempfile.TemporaryDirectory()
        maps = parse_maps(f'{self.base:x}-{self.base+size:x} rw-s 00000000 00:01 853 /memfd:HostMemory (deleted)')

        def read(pid, address, length):
            off = address - self.base
            return bytes(self.memory[off:off+length])

        def write(pid, address, data):
            off = address - self.base
            self.memory[off:off+len(data)] = data

        self.service = EdenService(read_fn=read, write_fn=write,
                                   maps_fn=lambda pid: maps,
                                   processes_fn=lambda: [(123, 'session')],
                                   start_fn=lambda pid: 'session',
                                   xor_scratch_dir=self.temp.name)

    def tearDown(self):
        if hasattr(self, 'service'):
            self.service._clear_numeric()
            self.temp.cleanup()

    def call(self, action, **args):
        reply = self.service.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_unknown_covers_memory_beyond_old_16_mib(self):
        self.build(18 << 20)
        address = (17 << 20) + 4
        self.call('numeric-first', kind='unknown', width=4, budget_mib=16)
        continuation = self.call('numeric-more', budget_mib=2)
        self.assertFalse(continuation['scan_more'])
        self.assertEqual(continuation['scan_cursor_mib'], 18)
        struct.pack_into('<I', self.memory, address, 450)
        self.call('numeric-next', mode='changed', budget_mib=16)
        final = self.call('numeric-next', mode='changed', budget_mib=2)
        self.assertEqual(final['scan_count'], 1)
        self.assertEqual(final['scan_matches'], [{'address':f'+0x{address:X}','value':'450'}])

    def test_xor_does_not_truncate_40001st_result(self):
        self.build(1 << 20)
        key = 0xAABBCCDD
        self.memory[:] = struct.pack('<I', 100 ^ key) * (len(self.memory)//4)
        self.call('numeric-first', kind='xor', width=4, value='100', budget_mib=1)
        self.memory[:] = struct.pack('<I', 200 ^ key) * (len(self.memory)//4)
        refined = self.call('numeric-next', mode='xor', value='200')
        self.assertEqual(refined['scan_count'], (1 << 20)//4)
        self.assertFalse(refined['scan_limit_hit'])
        address = 900000
        struct.pack_into('<I', self.memory, address, 300 ^ key)
        refined = self.call('numeric-next', mode='xor', value='300')
        self.assertEqual(refined['scan_count'], 1)
        self.assertEqual(refined['scan_matches'][0]['address'], f'+0x{address:X}')

    def test_float_exact_edit_and_unknown_refinement(self):
        self.build(1 << 20)
        addr32, addr64 = 0x100, 0x200
        for width, name, fmt, address, old, new in [
            (4, 'f32', '<f', addr32, 2.5, 3.125),
            (8, 'f64', '<d', addr64, 20.125, 41.5),
        ]:
            with self.subTest(name=name):
                self.call('numeric-reset') if self.service.numeric else None
                struct.pack_into(fmt, self.memory, address, old)
                first = self.call('numeric-first', kind='exact', width=width,
                                  type=name, value=str(old), budget_mib=1)
                self.assertEqual(first['scan_count'], 1)
                self.assertEqual(first['scan_matches'][0]['value'], str(old))
                self.call('numeric-edit', address=f'+0x{address:X}', expected=str(old), value=str(new))
                self.assertEqual(struct.unpack_from(fmt, self.memory, address)[0], new)
                self.call('numeric-reset')
                self.call('numeric-first', kind='unknown', width=width, type=name, budget_mib=1)
                struct.pack_into(fmt, self.memory, address, old)
                next_scan = self.call('numeric-next', mode='changed')
                self.assertEqual(next_scan['scan_count'], 1)
                self.assertEqual(next_scan['scan_matches'][0]['value'], str(old))

    def test_comparison_native_library_loaded(self):
        lib = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'bin', 'eden-compare.so')
        matcher = EdenComparator(lib)
        self.assertIsNotNone(matcher.native)
        old = struct.pack('<ffff', 1.0, 2.0, 3.0, 4.0)
        new = struct.pack('<ffff', 1.0, 3.0, 2.0, 4.0)
        self.assertEqual(matcher.find(old, new, 4, 'f32', 'increased'), [4])
        self.assertEqual(matcher.find(old, new, 4, 'f32', 'decreased'), [8])


if __name__ == '__main__':
    unittest.main()
