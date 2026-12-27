"""Regression tests for mGBA native mapping detection against synthetic mappings."""
import pathlib
import sys
import struct
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import malory_mgba_direct as direct

class NativeFinderTests(unittest.TestCase):
    def test_prioritizes_heap_and_accepts_named_anon_target(self):
        target = direct.Map(0x40000000, 0x40048000, 'rw-p', '[anon:mgba-work-ram]')
        # The giant mapping comes first in address order and would exhaust the
        # old address-ordered search budget without reaching the correct heap.
        giant = direct.Map(0x10000000, 0x18000000, 'rw-p', '')
        heap = direct.Map(0x30000000, 0x30002000, 'rw-p', '[heap]')
        heap_data = bytearray(heap.size)
        struct.pack_into('<QQ', heap_data, 0x180, target.start, target.start + direct.EWRAM)
        seen = []
        def read(pid, addr, length):
            seen.append((addr, length))
            if heap.start <= addr and addr + length <= heap.end:
                return bytes(heap_data[addr - heap.start:addr - heap.start + length])
            return b'\0' * length
        base = direct.find_ram(42, read_fn=read, map_fn=lambda pid: [giant, heap, target])
        self.assertEqual(base, target.start)
        self.assertEqual(seen[0][0], heap.start)  # prioritize valid source

    def test_permission_failure_is_reported(self):
        src = direct.Map(0x30000000, 0x30001000, 'rw-p', '[heap]')
        target = direct.Map(0x40000000, 0x40048000, 'rw-p', '')
        def denied(pid, addr, length):
            raise direct.DirectUnavailable('Host memory access denied: Permission denied')
        with self.assertRaisesRegex(direct.DirectUnavailable, 'unreadable.*Permission denied'):
            direct.find_ram(42, read_fn=denied, map_fn=lambda pid: [src, target])

    def test_no_guessed_mapping(self):
        target = direct.Map(0x40000000,0x40048000,'rw-p','')
        with self.assertRaisesRegex(direct.DirectUnavailable, 'No verified'):
            direct.find_ram(42, read_fn=lambda pid, addr, length: b'\0'*length,
                            map_fn=lambda pid: [target])

if __name__ == '__main__': unittest.main()
