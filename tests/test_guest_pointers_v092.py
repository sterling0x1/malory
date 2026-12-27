"""Reverse guest pointers: GBA/3DS-shaped 32-bit and Switch-shaped 64-bit maps."""
import os
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malory_guest_pointers import GuestPointerError, reverse_pointer_chains  # noqa: E402
from malory_session import process_start  # noqa: E402
from malory_azahar import AzaharService  # noqa: E402


class PointerCore(unittest.TestCase):
    def test_two_levels_of_guest_u32_addresses(self):
        mem = bytearray(4096)
        # target 0x08000300 <- [0x08000100]=0x080002F0 (+0x10)
        # slot   0x08000100 <- [0x08000140]=0x080000F0 (+0x10)
        struct.pack_into('<I', mem, 0x100, 0x080002F0)
        struct.pack_into('<I', mem, 0x140, 0x080000F0)
        result = reverse_pointer_chains(lambda: iter([(0x08000000, bytes(mem))]),
                                        '0x08000300', width=4, max_depth=2,
                                        max_offset=0x20, budget_bytes=4096)
        deep = next(c for c in result['chains'] if c['depth'] == 2)
        self.assertEqual(deep['root'], '0x08000140')
        self.assertEqual([s['offset'] for s in deep['chain']], ['+0x10', '+0x10'])
        self.assertFalse(result['bounded'])

    def test_guest_u64_and_process_guard(self):
        blob = bytearray(4096)
        struct.pack_into('<Q', blob, 0x80, 0x1100001F0)
        self.assertEqual(reverse_pointer_chains(
            lambda: iter([(0x110000000, bytes(blob))]), 0x110000200,
            width=8, max_depth=1, budget_bytes=4096)['chains'][0]['root'], '0x110000080')
        with self.assertRaisesRegex(GuestPointerError, 'changed'):
            reverse_pointer_chains(lambda: iter([(0x1000, bytes(blob))]), 0x2000,
                                   budget_bytes=4096, still_valid=lambda: False)

    def test_rejects_unbounded_or_invalid_requests(self):
        with self.assertRaises(GuestPointerError):
            reverse_pointer_chains(lambda: iter(()), 0x1000, width=16)
        with self.assertRaises(GuestPointerError):
            reverse_pointer_chains(lambda: iter(()), 0x1000, max_depth=99)


class AzaharGuestAdapter(unittest.TestCase):
    def test_page_table_translation_and_full_coverage(self):
        address = 0x08000180
        pages = [bytearray(4096) for _ in range(3)]
        struct.pack_into('<I', pages[0], 0x100, address - 0x20)
        struct.pack_into('<I', pages[1], 0x080, 0x080000F0)
        base = 0x20000000
        pid = os.getpid()
        current = {'pid': pid, 'starttime': str(process_start(pid)),
                   'fcram': base, 'table': 0x30000000}

        class Native:
            def read(self, got_pid, host, count):
                assert got_pid == pid and count == 4096
                return bytes(pages[(host - base) // 4096])

        service = AzaharService.__new__(AzaharService)
        service._discover = lambda: current
        service._reverse_map = lambda _t, max_age=0: (0, [0x08000, 0x08001, 0x08002], [1, 1, 1], 3)
        service._table_still_valid = lambda _t: True
        service.native = lambda: Native()
        result = service._do_pointer_scan({'address': hex(address), 'depth': 2,
                                           'max_offset': '0x100', 'budget_mib': 1})
        self.assertEqual(result['address_space'], 'guest')
        self.assertEqual(result['coverage_percent'], 100.0)
        self.assertFalse(result['bounded'])
        self.assertTrue(any(c['depth'] == 2 for c in result['chains']))


if __name__ == '__main__':
    unittest.main()
