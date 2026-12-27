"""Regression tests for script-free ROM-anchored mGBA RAM discovery."""
import pathlib
import sys
import struct
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import malory_mgba_direct as direct
import malory_mgba_rom as rom


def make_header(title=b'POKEMON EMER', code=b'BPEE'):
    h=bytearray(0xC0)
    h[:4]=bytes.fromhex('2e0000ea')
    h[4:20]=rom.ROM_PREFIX
    h[0xA0:0xAC]=title.ljust(12,b'\0')
    h[0xAC:0xB0]=code
    h[0xB0:0xB2]=b'01'
    h[0xB2]=0x96
    h[0xBD]=(-(sum(h[0xA0:0xBD])+0x19)) & 0xff
    assert rom.inspect_rom_header(h)
    return bytes(h)

class MappingTests(unittest.TestCase):
    def setUp(self):
        self.rbase=0x50000000
        self.wbase=0x60000000
        self.hbase=0x30000000
        self.maps=[direct.Map(self.hbase,self.hbase+0x2000,'rw-p','[heap]'),
                   direct.Map(self.rbase,self.rbase+0x20000,'r--p','/rom/emerald.gba'),
                   direct.Map(self.wbase,self.wbase+rom.TOTAL_RAM,'rw-p','[anon:gba-work]')]
        self.buffers={m.start:bytearray(m.size) for m in self.maps}
        self.buffers[self.rbase][:0xC0]=make_header()
        struct.pack_into('<QQQQ',self.buffers[self.hbase],0x120,0x20000000,
                         self.wbase,self.wbase+rom.EWRAM,self.rbase)
        self.buffers[self.wbase][0x1234:0x1238]=(5000^0xAABBCCDD).to_bytes(4,'little')
    def read(self,pid,addr,n):
        for m in self.maps:
            if m.start<=addr and addr+n<=m.end:
                buf=self.buffers[m.start]
                return bytes(buf[addr-m.start:addr-m.start+n])
        raise direct.DirectUnavailable('invalid address')
    def test_find_rom_anchor_and_mapped_ram(self):
        mapping=rom.locate_native_ram(42,self.maps,self.read,rom_budget=1024*1024,struct_budget=1024*1024)
        self.assertEqual(mapping.ram_base,self.wbase)
        self.assertEqual(mapping.rom_base,self.rbase)
        self.assertIn('POKEMON',mapping.title)
    def test_wrong_rom_checksum_cannot_authorize(self):
        self.buffers[self.rbase][0xBD]^=1
        self.assertIsNone(rom.inspect_rom_header(self.buffers[self.rbase]))
        with self.assertRaisesRegex(rom.RomDiscoveryError,'No validated'):
            rom.locate_native_ram(42,self.maps,self.read)
    def test_decoy_rom_header_not_enough(self):
        struct.pack_into('<Q',self.buffers[self.hbase],0x138,0x11111111)
        with self.assertRaisesRegex(rom.RomDiscoveryError,'no matching'):
            rom.locate_native_ram(42,self.maps,self.read)
    def test_false_adjacent_ram_mismatch_rejected(self):
        struct.pack_into('<Q',self.buffers[self.hbase],0x130,self.wbase+rom.EWRAM+0x10)
        with self.assertRaises(rom.RomDiscoveryError):
            rom.locate_native_ram(42,self.maps,self.read)
    def test_ambiguous_rom_sessions_rejected(self):
        heap=self.buffers[self.hbase]
        struct.pack_into('<QQQQ',heap,0x180,0x20000000,
                         self.wbase+0x1000,self.wbase+0x1000+rom.EWRAM,self.rbase)
        # No second 288KB writable space, so second record gets rejected.
        mapping=rom.locate_native_ram(42,self.maps,self.read)
        self.assertEqual(mapping.ram_base,self.wbase)
    def test_active_session_rejects_rom_change(self):
        bridge=direct.DirectBridge()
        bridge.pid=42
        bridge.started='fake-start'
        bridge.base=self.wbase
        bridge.rom_base=self.rbase
        bridge.rom_id=rom.inspect_rom_header(self.buffers[self.rbase])[0]
        # Simulate ROM replacement while mGBA's process and RAM allocation live.
        self.buffers[self.rbase][:0xC0]=make_header(b'NEW GAME',b'BPRE')
        with patch.object(direct,'start_time',lambda pid:'fake-start'), \
             patch.object(direct,'read_process',self.read):
            with self.assertRaisesRegex(direct.DirectUnavailable,'ROM changed'):
                bridge._check()

    def test_rom_change_fingerprint(self):
        old=rom.inspect_rom_header(self.buffers[self.rbase][:0xC0])[0]
        new=make_header(b'ANOTHER GAME',b'BPRE')
        self.buffers[self.rbase][:0xC0]=new
        self.assertNotEqual(old,rom.inspect_rom_header(new)[0])

if __name__=='__main__':unittest.main()
