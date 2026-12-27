"""VBA-M adapter tests against segregated ROM / WRAM / IRAM buffers.
Does not establish compatibility with a real VBA-M installation.
"""
import pathlib
import struct
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from malory_mgba_direct import Map
from malory_mgba_rom import ROM_PREFIX
import malory_vbam as v
import malory_mgba as scan


def header():
    h=bytearray(0xC0)
    h[4:20]=ROM_PREFIX
    h[0xA0:0xAC]=b'POKEMON EMER'
    h[0xAC:0xB0]=b'BPEE'
    h[0xB2]=0x96
    h[0xBD]=(-(sum(h[0xA0:0xBD])+0x19))&255
    return h

class TestAdapter(unittest.TestCase):
    def setUp(self):
        self.rom=0x50000000
        self.wram=0x61000000
        self.iram=0x62000000
        self.heap=0x70000000
        self.maps=[Map(self.rom,self.rom+0x1000,'r--p','/rom/game.gba'),
                   Map(self.wram,self.wram+v.EWRAM,'rw-p','[heap]'),
                   Map(self.iram,self.iram+v.IWRAM,'rw-p','[heap]'),
                   Map(self.heap,self.heap+0x2000,'rw-p','[heap]')]
        self.blocks={m.start:bytearray(m.size) for m in self.maps}
        self.blocks[self.rom][:0xC0]=header()
        self.slot=self.heap+0x208
        struct.pack_into('<6Q',self.blocks[self.heap],0x200,
                         0x45000000,self.rom,0,self.iram,self.wram,0x63000000)
        self.blocks[self.wram][0x220:0x222]=(20^0xBEEF).to_bytes(2,'little')
    def read(self,pid,addr,size):
        for m in self.maps:
            if m.start<=addr and addr+size<=m.end:
                return bytes(self.blocks[m.start][addr-m.start:addr-m.start+size])
        raise v.VbamUnavailable('Out of mapped memory')
    def write(self,pid,addr,data):
        for m in self.maps:
            if m.perms.startswith('rw') and m.start<=addr and addr+len(data)<=m.end:
                self.blocks[m.start][addr-m.start:addr-m.start+len(data)]=data
                return
        raise v.VbamUnavailable('Out of mapped memory')
    def test_separate_ram_rom_signature(self):
        m=v.locate_vbam_ram(7,self.maps,self.read)
        self.assertEqual((m.wram,m.iram,m.rom),(self.wram,self.iram,self.rom))
    def test_bad_pointer_cluster_rejected(self):
        struct.pack_into('<Q',self.blocks[self.heap],0x220,self.iram)
        with self.assertRaisesRegex(v.VbamUnavailable,'no matching'):
            v.locate_vbam_ram(7,self.maps,self.read)
    def test_corrupt_header_rejected(self):
        self.blocks[self.rom][0xBD]^=1
        with self.assertRaisesRegex(v.VbamUnavailable,'No validated'):
            v.locate_vbam_ram(7,self.maps,self.read)
    def test_read_write_and_universal_xor_scanner(self):
        mapping=v.locate_vbam_ram(7,self.maps,self.read)
        obj=v.VbamBridge()
        obj.pid=7;obj.started='abc';obj.mapping=mapping
        with patch.object(v,'read_process',self.read),patch.object(v,'write_process',self.write),\
             patch.object(v,'maps_for',lambda pid:self.maps),patch.object(v,'start_time',lambda pid:'abc'):
            self.assertEqual(obj.probe(),6)
            first=obj.snapshot()
            self.assertEqual(int.from_bytes(first[0x220:0x222],'little'),20^0xBEEF)
            self.write(7,self.wram+0x220,(18^0xBEEF).to_bytes(2,'little'))
            second=obj.snapshot()
            # Verify the existing Go XOR scanner can find the 16-bit encrypted value.
            candidates=scan.scan_native('first',16,'unknown',0,first,None,None)
            matches=scan.scan_native('next',16,'xor',20^18,second,first,candidates)
            self.assertIn(0x220,matches)
            obj.write(0x02000220,16,25^0xBEEF)
            self.assertEqual(int.from_bytes(obj.snapshot()[0x220:0x222],'little')^0xBEEF,25)

    def test_vbam_three_round_xor_300_295_290_with_false_hit(self):
        """Full VBA-M backend flow: two plausible hits must refine to one."""
        mapping=v.locate_vbam_ram(7,self.maps,self.read)
        bridge=v.VbamBridge()
        bridge.pid=7;bridge.started='abc';bridge.mapping=mapping
        actual,decoy,key=0x620,0x840,0xC0FFEE12
        initial_decoy=0x12345678
        self.write(7,self.wram+actual,(300^key).to_bytes(4,'little'))
        self.write(7,self.wram+decoy,initial_decoy.to_bytes(4,'little'))
        with patch.object(v,'read_process',self.read),patch.object(v,'write_process',self.write),\
             patch.object(v,'maps_for',lambda pid:self.maps),patch.object(v,'start_time',lambda pid:'abc'),\
             patch.object(scan,'VbamBridge',lambda selected=None:nullcontext(bridge)):
            engine=scan.MGBA('vbam')
            first=engine.request('first',{'bits':32,'mode':'xor','value':'300'})
            self.assertTrue(first['ok'],first)
            self.assertTrue(first['result']['awaiting'],first)
            self.write(7,self.wram+actual,(295^key).to_bytes(4,'little'))
            self.write(7,self.wram+decoy,(initial_decoy^(300^295)).to_bytes(4,'little'))
            second=engine.request('next',{'bits':32,'mode':'xor','value':'295'})
            self.assertTrue(second['ok'],second)
            self.assertEqual(second['result']['count'],2,second)
            self.write(7,self.wram+actual,(290^key).to_bytes(4,'little'))
            third=engine.request('next',{'bits':32,'mode':'xor','value':'290'})
            self.assertTrue(third['ok'],third)
            self.assertEqual(third['result']['count'],1,third)
            self.assertEqual(third['result']['rows'][0]['address'],'0x02000620')
            self.assertEqual(third['result']['rows'][0]['value'],290)

    def test_vbam_xor_zero_hits_explains_prior_address_changes(self):
        """When an XOR key rotates, report why an earlier hit disappeared."""
        mapping=v.locate_vbam_ram(7,self.maps,self.read)
        bridge=v.VbamBridge()
        bridge.pid=7;bridge.started='abc';bridge.mapping=mapping
        offset=0x620
        key=0xC0FFEE12
        self.write(7,self.wram+offset,(300^key).to_bytes(4,'little'))
        with patch.object(v,'read_process',self.read),patch.object(v,'write_process',self.write),\
             patch.object(v,'maps_for',lambda pid:self.maps),patch.object(v,'start_time',lambda pid:'abc'),\
             patch.object(scan,'VbamBridge',lambda selected=None:nullcontext(bridge)):
            engine=scan.MGBA('vbam')
            self.assertTrue(engine.request('first',{'bits':32,'mode':'xor','value':'300'})['ok'])
            self.write(7,self.wram+offset,(295^key).to_bytes(4,'little'))
            second=engine.request('next',{'bits':32,'mode':'xor','value':'295'})
            self.assertEqual(second['result']['count'],1,second)
            # Rogue-style rekeying or a false positive: same guest address,
            # but the old key no longer decrypts to the displayed amount.
            self.write(7,self.wram+offset,(290^0xDEADBEEF).to_bytes(4,'little'))
            third=engine.request('next',{'bits':32,'mode':'xor','value':'290'})
            self.assertTrue(third['ok'],third)
            self.assertEqual(third['result']['count'],0,third)
            detail=third['result']['xor_diagnostics']
            self.assertEqual(detail['previous_hits'],1)
            self.assertEqual(detail['expected_delta'],'0x5')
            self.assertTrue(detail['sampled'][0]['raw_changed'])
            self.assertEqual(detail['sampled'][0]['address'],'0x02000620')
            self.assertIn('did not keep the same XOR key',third['result']['hint'])
    def test_runtime_recheck_prevents_stale_writes(self):
        mapping=v.locate_vbam_ram(7,self.maps,self.read)
        obj=v.VbamBridge()
        obj.pid=7;obj.started='abc';obj.mapping=mapping
        struct.pack_into('<Q',self.blocks[self.heap],0x218,0x66000000)
        with patch.object(v,'read_process',self.read),patch.object(v,'write_process',self.write),\
             patch.object(v,'maps_for',lambda pid:self.maps),patch.object(v,'start_time',lambda pid:'abc'):
            with self.assertRaisesRegex(v.VbamUnavailable,'pointers changed'):
                obj.write(0x02000220,16,100)
if __name__=='__main__':unittest.main()
