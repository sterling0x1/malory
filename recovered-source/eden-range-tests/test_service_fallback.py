# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration: inject only owned memfd reads, and the new binary binding."""
import ctypes, mmap, os, struct, unittest
from pathlib import Path
from sys import path
ROOT=Path(__file__).resolve().parents[1]
path.insert(0,str(ROOT/'integration'))
from malory_eden import EdenService, parse_maps
from malory_eden_memscan import EdenMemscan, NativeScanUnavailable
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.fd=os.memfd_create('HostMemory')
        self.size=1<<20
        os.ftruncate(self.fd,self.size)
        self.mm=mmap.mmap(self.fd,self.size)
        self.base=ctypes.addressof(ctypes.c_char.from_buffer(self.mm))
        self.maps=[r for r in parse_maps(Path('/proc/self/maps').read_text()) if r.start==self.base and r.size==self.size]
        assert len(self.maps)==1
        self.reads=[]
        def read(pid,address,length):
            assert pid==os.getpid()
            offset=address-self.base
            assert offset>=0 and offset+length<=self.size
            self.reads.append((offset,length))
            return self.mm[offset:offset+length]
        self.service=EdenService(read_fn=read,maps_fn=lambda pid:self.maps,start_fn=lambda pid:'owned',processes_fn=lambda:[(os.getpid(),'owned')])
        self.helper=EdenMemscan(str(ROOT/'eden-memscan'))
        self.service.memscan_exact=self.helper
    def tearDown(self):
        self.mm.close();os.close(self.fd)
    def test_saturated_helper_rescans_entire_window(self):
        self.mm[:]=b'\x08\0\0\0'*(self.size//4)
        r=self.service.request('numeric-first',{'kind':'exact','width':4,'value':'8','budget_mib':16})
        self.assertTrue(r['ok'],r)
        self.assertEqual(r['result']['scan_count'],self.size//4) # 262,144, not a hidden 40k cap
        self.assertFalse(r['result']['scan_more'])
        self.assertGreaterEqual(sum(n for _,n in self.reads),self.size)
    def test_error_uses_reference_fallback(self):
        struct.pack_into('<I',self.mm,0x1000,87654)
        def bad(*args,**kw):raise NativeScanUnavailable('injected short read from helper')
        self.helper.scan=bad
        r=self.service.request('numeric-first',{'kind':'exact','width':4,'value':'87654','budget_mib':16})
        self.assertTrue(r['ok'],r)
        self.assertEqual(r['result']['scan_count'],1)
        self.assertEqual(r['result']['scan_matches'],[{'address':'+0x1000','value':'87654'}])
        self.assertIn('short read',r['result']['scan_fallback_reason'])
if __name__=='__main__':unittest.main()
