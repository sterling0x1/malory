"""Kayon memscan v0.3.0 Eden range integration against real sparse memfds."""
import ctypes
from dataclasses import replace
import mmap
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_memscan import EdenMemscan
from malory_mgba_direct import read_process

ROOT = os.path.dirname(os.path.dirname(__file__))
EXE = os.path.join(ROOT, 'bin', 'eden-memscan')


@unittest.skipUnless(hasattr(os, 'memfd_create') and os.path.isfile(EXE),
                     'Dedicated Kayon memscan helper not built')
class EdenMemscanTests(unittest.TestCase):
    def setUp(self):
        self.fd = os.memfd_create('HostMemory', flags=0)
        self.size = 64 * 1024 * 1024
        os.ftruncate(self.fd, self.size)
        self.memory = mmap.mmap(self.fd, self.size)
        self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        with open('/proc/self/maps', encoding='utf-8') as stream:
            self.maps = parse_maps(stream.read())
        self.backing = next(reg for reg in self.maps if reg.start == self.base and
                            reg.size == self.size)
        self.scanner = EdenMemscan(EXE)
        self.assertTrue(self.scanner.available)

    def tearDown(self):
        self.memory.close()
        os.close(self.fd)

    def test_sparse_nonzero_full_range_finds_values(self):
        target = 0xF1A12B3C
        expected = [0x1000, 0x123450, 0x3240000]
        for offset in expected:
            struct.pack_into('<I', self.memory, offset, target)
        hits, covered, failures, engine, skipped = self.scanner.scan(
            os.getpid(), self.backing, 0, self.size, 4, target, 64)
        self.assertEqual(hits, expected)
        self.assertEqual(covered, self.size)
        self.assertEqual(failures, 0)
        self.assertEqual(engine, 'memscan sparse')
        self.assertGreater(skipped, 60 * 1024 * 1024)

    def test_zero_search_includes_holes_and_preserves_cap(self):
        hits, covered, failures, engine, skipped = self.scanner.scan(
            os.getpid(), self.backing, 0, self.size, 4, 0, 3)
        self.assertEqual(hits, [0, 4, 8])
        self.assertEqual(covered, self.size)
        self.assertEqual(failures, 0)
        self.assertEqual(engine, 'memscan full')
        self.assertEqual(skipped, 0)

    def test_nonzero_window_and_width(self):
        value = 0xCAFE
        first, second = (1 << 20) + 4, (1 << 20) + 0x114
        for offset in (0x100, first, second):
            struct.pack_into('<H', self.memory, offset, value)
        hits, covered, _, engine, _ = self.scanner.scan(
            os.getpid(), self.backing, 1 << 20, 1 << 20, 2, value, 64)
        self.assertEqual(hits, [first, second])
        self.assertEqual(covered, 1 << 20)
        self.assertEqual(engine, 'memscan sparse')

    def test_descriptor_identity_rejects_wrong_inode_or_private_mapping(self):
        wrong_inode = replace(self.backing, inode=str(int(self.backing.inode) + 1))
        wrong_perms = replace(self.backing, perms='rw-p')
        self.assertEqual(self.scanner._validated_fd(os.getpid(), wrong_inode), -1)
        self.assertEqual(self.scanner._validated_fd(os.getpid(), wrong_perms), -1)

    def test_16_mib_coverage_continuation_finds_later_value(self):
        struct.pack_into('<I', self.memory, 34 * (1 << 20) + 0x40, 987654321)
        identity = 'running'
        service = EdenService(read_fn=read_process,
                              maps_fn=lambda pid: self.maps,
                              start_fn=lambda pid: identity,
                              processes_fn=lambda: [(os.getpid(), identity)])
        first = service.request('numeric-first',
                                {'kind': 'exact', 'width': 4, 'value': '987654321',
                                 'budget_mib': 16})
        self.assertTrue(first['ok'], first)
        self.assertEqual(first['result']['scan_count'], 0)
        self.assertTrue(first['result']['scan_more'])
        second = service.request('numeric-more', {'budget_mib': 16})
        self.assertTrue(second['ok'], second)
        self.assertEqual(second['result']['scan_count'], 0)
        third = service.request('numeric-more', {'budget_mib': 16})
        self.assertTrue(third['ok'], third)
        self.assertEqual(third['result']['scan_engine'], 'memscan sparse')
        self.assertEqual(third['result']['scan_matches'],
                         [{'address': '+0x2200040', 'value': '987654321'}])

    def test_service_prefers_kayon_without_mutating_original_pc_scanner(self):
        struct.pack_into('<I', self.memory, 0x221000, 18768)
        identity = 'alive'
        writes = []
        def write(pid, addr, data):
            writes.append((addr, bytes(data)))
            self.memory[addr - self.base:addr - self.base + len(data)] = data
        service = EdenService(read_fn=read_process,
                              maps_fn=lambda pid: self.maps,
                              start_fn=lambda pid: identity,
                              processes_fn=lambda: [(os.getpid(), identity)],
                              write_fn=write)
        result = service.request('numeric-first',
                                 {'kind': 'exact', 'width': 4, 'value': '18768',
                                  'budget_mib': 64})
        self.assertTrue(result['ok'], result)
        scan = result['result']
        self.assertEqual(scan['scan_engine'], 'memscan sparse')
        self.assertEqual(scan['scan_count'], 1)
        self.assertEqual(scan['scan_matches'],
                         [{'address': '+0x221000', 'value': '18768'}])
        self.assertGreater(scan['scan_skipped_mib'], 60)
        service.read_fn = lambda pid, addr, size: bytes(
            self.memory[addr - self.base:addr - self.base + size])
        edit = service.request('numeric-edit',
                               {'address': '+0x221000', 'expected': '18768', 'value': '30000'})
        self.assertTrue(edit['ok'], edit)
        self.assertEqual(struct.unpack_from('<I', self.memory, 0x221000)[0], 30000)
        self.assertEqual(len(writes), 1)


if __name__ == '__main__':
    unittest.main()
