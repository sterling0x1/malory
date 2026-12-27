"""VBA-M 0.6.1 ROM-header-independent memoryMap signature regression tests."""
import pathlib
import struct
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from malory_mgba_direct import Map
import malory_vbam as vb

class MemMapFixture(unittest.TestCase):
    def create(self, stride=16, bad_rom=False):
        self.pid = 42
        bases = {
            'table':0x10000000,'wram':0x21000000,'iram':0x22000000,
            'io':0x23000000,'palette':0x24000000,'vram':0x25000000,
            'oam':0x26000000,'rom':0x27000000
        }
        sizes = {'table':0x2000,'wram':0x40000,'iram':0x8000,
                 'io':0x1000,'palette':0x1000,'vram':0x20000,'oam':0x1000,
                 'rom':0x1000}
        self.blocks = {bases[k]:bytearray(sizes[k]) for k in bases}
        self.maps=[Map(bases[k],bases[k]+sizes[k],'rw-p','/usr/lib/libvbam.so' if k=='table' else '[heap]') for k in bases]
        self.bases=bases
        self.table=bases['table'] + 0x100
        self.stride=stride
        ptrs={0:0x0, 2:bases['wram'], 3:bases['iram'],4:bases['io'],5:bases['palette'],
              6:bases['vram'],7:bases['oam'],8:bases['rom'],9:bases['rom'],10:bases['rom'],12:bases['rom']}
        for i in range(14):
            struct.pack_into('<QI',self.blocks[bases['table']],0x100+i*stride,
                             ptrs.get(i,0),vb.MAP_MASKS.get(i,0))
        hdr=self.blocks[bases['rom']]
        hdr[:4]=b'\x18\xF0\x9F\xE5'
        hdr[0xA0:0xAC]=b'TEST GAME   '
        hdr[0xAC:0xB0]=b'ABCD'
        if not bad_rom:
            from malory_mgba_rom import ROM_PREFIX
            hdr[4:20]=ROM_PREFIX
            hdr[0xB2]=0x96
            hdr[0xBD]=(-(sum(hdr[0xA0:0xBD])+0x19))&0xFF
        self.blocks[bases['wram']][0x414:0x416] = (12 ^ 0xC0DE).to_bytes(2,'little')

    def read(self,pid,addr,length):
        self.assertEqual(pid,self.pid)
        for base,buf in self.blocks.items():
            if base<=addr and addr+length<=base+len(buf):
                return bytes(buf[addr-base:addr-base+length])
        raise vb.VbamUnavailable('invalid address')

    def write(self,pid,addr,data):
        self.assertEqual(pid,self.pid)
        for base,buf in self.blocks.items():
            if base<=addr and addr+len(data)<=base+len(buf):
                buf[addr-base:addr-base+len(data)]=data
                return
        raise vb.VbamUnavailable('invalid address')

    def test_map_without_cartridge_header(self):
        self.create(bad_rom=True)
        m=vb.locate_vbam_ram(self.pid,self.maps,self.read)
        self.assertEqual(m.layout,'map:16')
        self.assertEqual((m.rom,m.wram,m.iram),(self.bases['rom'],self.bases['wram'],self.bases['iram']))
        o=vb.VbamBridge()
        o.pid=self.pid; o.started='start42'; o.mapping=m
        with patch.object(vb,'read_process',self.read),patch.object(vb,'write_process',self.write),\
             patch.object(vb,'start_time',lambda pid:'start42'),patch.object(vb,'maps_for',lambda pid:self.maps):
            self.assertEqual(o.probe(),6)
            self.assertEqual(int.from_bytes(o.snapshot()[0x414:0x416],'little'),12^0xC0DE)
            o.write(0x02000414,16,99)
            self.assertEqual(int.from_bytes(o.snapshot()[0x414:0x416],'little'),99)
            # Corrupt a mask during the session; editing MUST reject stale map.
            struct.pack_into('<I',self.blocks[self.bases['table']],0x100+3*16+8,0)
            with self.assertRaisesRegex(vb.VbamUnavailable,'signature changed'):
                o.write(0x02000414,16,100)

    def test_debugger_enabled_stride(self):
        self.create(stride=48)
        m=vb.locate_vbam_ram(self.pid,self.maps,self.read)
        self.assertEqual(m.layout,'map:48')

    def test_false_signature_rejected(self):
        self.create(bad_rom=True)
        struct.pack_into('<Q',self.blocks[self.bases['table']],0x100+10*16,self.bases['wram'])
        with self.assertRaisesRegex(vb.VbamUnavailable,'No validated VBA-M GBA memoryMap table'):
            vb.locate_vbam_map_ram(self.pid,self.maps,self.read)

    def test_rom_change_rejected(self):
        self.create(bad_rom=True)
        m=vb.locate_vbam_map_ram(self.pid,self.maps,self.read)
        o=vb.VbamBridge();o.pid=self.pid;o.started='start42';o.mapping=m
        self.blocks[self.bases['rom']][0xA0]=ord('Q')
        with patch.object(vb,'read_process',self.read),patch.object(vb,'start_time',lambda pid:'start42'),patch.object(vb,'maps_for',lambda pid:self.maps):
            with self.assertRaisesRegex(vb.VbamUnavailable,'ROM contents changed'):
                o.snapshot()

if __name__=='__main__':unittest.main()
