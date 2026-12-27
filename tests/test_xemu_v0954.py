"""Original Xbox through xemu (0.9.5-alpha.4): find the Xbox RAM in the emulator process by its kernel image, find the
page directory by its self-map, scan in the game's virtual addresses, edit and poke through the page tables, read
the title from the XBE header. Lab test: tests/fixtures/xbox/fake_xemu.c lays RAM out like a booted Xbox."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_xemu as xemu  # noqa: E402

SRC = os.path.join(ROOT, 'tests', 'fixtures', 'xbox', 'fake_xemu.c')


def ram_reader(data):
    return lambda pa, n: bytes(data[pa:pa + n])


class PageTables(unittest.TestCase):
    def build(self):
        ram = bytearray(8 << 20)
        struct.pack_into('<I', ram, 0x5000 + 0x300 * 4, 0x5000 | 3)
        struct.pack_into('<I', ram, 0x5000 + 0x200 * 4, 0x83)                 # 0x80000000 -> PA 0 (4 MiB)
        struct.pack_into('<I', ram, 0x5000, 0x6000 | 7)                       # PT for VA 0..4 MiB
        struct.pack_into('<I', ram, 0x6000 + 0x10 * 4, 0x200000 | 7)          # VA 0x10000 -> PA 0x200000
        return ram

    def test_page_directory_found_by_its_self_map(self):
        ram = self.build()
        self.assertEqual(xemu.find_page_directory(bytes(ram)), 0x5000)

    def test_translate_and_walk(self):
        ram = self.build()
        r = ram_reader(ram)
        self.assertEqual(xemu.translate(r, 0x5000, 0x10ABC, len(ram)), 0x200ABC)
        self.assertEqual(xemu.translate(r, 0x5000, 0x80123456, len(ram)), 0x123456)
        self.assertIsNone(xemu.translate(r, 0x5000, 0x20000, len(ram)))
        pairs = dict(xemu.walk(r, 0x5000, len(ram)))
        self.assertEqual(pairs[0x10000], 0x200000)
        self.assertEqual(pairs[0x80001000], 0x1000)
        self.assertNotIn(0xC0000000, pairs, 'the self-map window is not game memory')

    def test_kernel_signature(self):
        pe = bytearray(0x200)
        pe[0:2] = b'MZ'
        struct.pack_into('<I', pe, 0x3C, 0x80)
        pe[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<H', pe, 0x84, 0x14C)
        self.assertTrue(xemu.is_xbox_kernel(bytes(pe)))
        struct.pack_into('<H', pe, 0x84, 0x8664)
        self.assertFalse(xemu.is_xbox_kernel(bytes(pe)), 'a 64-bit PE is not the Xbox kernel')


@unittest.skipUnless(shutil.which('cc'), 'needs cc')
class FakeXemu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.exe = os.path.join(cls.dir, 'xemu')
        subprocess.run(['cc', '-O1', '-o', cls.exe, SRC], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, True)

    def setUp(self):
        self.game = subprocess.Popen([self.exe], stdout=subprocess.PIPE, text=True)
        self.host = int(self.game.stdout.readline(), 16)

    def tearDown(self):
        self.game.kill()
        self.game.wait()
        self.game.stdout.close()
        xemu._CACHE.clear()

    def test_locate_identity_and_addresses(self):
        inst = xemu.locate_instance(self.game.pid)
        self.assertEqual((inst.base, inst.ram_size, inst.pd), (self.host, 64 << 20, 0xF000))
        self.assertEqual((inst.title_id, inst.title), ('4D530004', 'Halo'))
        self.assertEqual(inst.index_to_address(0x300040), 0x00200040, 'game memory shows its virtual address')
        self.assertEqual(inst.index_to_address(0x400000), 0x80400000, "unmapped by the game: the kernel's view")
        self.assertEqual(inst.address_to_index(0x00200040, 4), 0x300040)
        self.assertEqual(inst.address_to_index(0x80300040, 4), 0x300040)
        with self.assertRaises(ValueError):
            inst.address_to_index(0x00500000, 4)

    def test_scan_edit_poke_through_the_scanner(self):
        scanner = xemu.Xemu()
        processes = scanner.request('processes', {})
        self.assertTrue(processes['ok'], processes)
        self.assertTrue(scanner.request('select-process', {'pid': self.game.pid})['ok'])
        status = scanner.request('status', {})
        self.assertTrue(status['ok'], status)
        self.assertEqual((status['result']['game'], status['result']['code'], status['result']['console']),
                         ('Halo', '4D530004', 'Xbox'))
        first = scanner.request('first', {'bits': 32, 'value': str(0x12345678), 'mode': 'exact'})
        self.assertTrue(first['ok'], first)
        rows = first['result']['rows']
        self.assertEqual([r['address'] for r in rows], ['0x00200040'], rows)
        edit = scanner.request('edit', {'address': '0x00200040', 'bits': 32, 'value': '1000'})
        self.assertTrue(edit['ok'], edit)
        with open(f'/proc/{self.game.pid}/mem', 'rb') as mem:
            mem.seek(self.host + 0x300040)
            self.assertEqual(struct.unpack('<I', mem.read(4))[0], 1000)
        poke = scanner.request('poke', {'address': '0x00200040', 'bits': 16, 'value': 7})
        self.assertTrue(poke['ok'], poke)
        with open(f'/proc/{self.game.pid}/mem', 'rb') as mem:
            mem.seek(self.host + 0x300040)
            self.assertEqual(struct.unpack('<H', mem.read(2))[0], 7)


if __name__ == '__main__':
    unittest.main()
