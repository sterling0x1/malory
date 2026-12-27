# SPDX-License-Identifier: GPL-3.0-or-later
"""New helper tests. All memory is owned synthetic memfd data."""
import ctypes, json, mmap, os, random, re, struct, subprocess, tempfile, unittest
from dataclasses import dataclass
from pathlib import Path
from sys import path
ROOT=Path(__file__).resolve().parents[1]
path.insert(0,str(ROOT/'integration'))
from malory_eden_memscan import EdenMemscan, NativeScanUnavailable
EXE=ROOT/'eden-memscan'
MIB=1<<20

@dataclass
class Backing:
    start:int
    size:int
    device:str
    inode:str
    offset:int=0
    perms:str='rw-s'
    name:str='/memfd:HostMemory (deleted)'

class HelperTests(unittest.TestCase):
    def setUp(self):
        self.fd=os.memfd_create('HostMemory')
        self.size=3*MIB+13
        os.ftruncate(self.fd,self.size)
        self.mm=mmap.mmap(self.fd,self.size)
        self.read=os.open('/proc/self/fd/'+str(self.fd),os.O_RDONLY)
        st=os.fstat(self.fd)
        self.backing=Backing(ctypes.addressof(ctypes.c_char.from_buffer(self.mm)), self.size,
                         f'{os.major(st.st_dev):x}:{os.minor(st.st_dev):x}',str(st.st_ino))
        self.adapter=EdenMemscan(str(EXE))
    def tearDown(self):
        self.mm.close();os.close(self.read);os.close(self.fd)
    def query(self,off=0,length=None,width=4,value=8,cap=40000,fd=None,**kw):
        fd=self.read if fd is None else fd
        q=dict(pid=os.getpid(),backing=self.backing.start,offset=off,length=self.size-off if length is None else length,
               width=width,value=value,capacity=cap,fd=fd)
        q.update(kw)
        p=subprocess.run([str(EXE)],input=json.dumps(q),text=True,capture_output=True,timeout=15,
                         pass_fds=(fd,),check=True)
        return json.loads(p.stdout)
    def oracle(self,off,length,w,value,cap):
        data=self.mm[off:off+length]; needle=value.to_bytes(w,'little');ret=[];p=data.find(needle)
        while p>=0:
            if (off+p)%w==0:
                ret.append(off+p)
                if len(ret)==cap:break
            p=data.find(needle,p+1)
        return ret
    def test_sparse_dense_cap_oracle_all_widths(self):
        g=random.Random(92543)
        for width in (1,2,4,8):
            mask=(1<<(width*8))-1
            for populated in (False, True):
                # Build a new sparse fixture on each sparse case by punching through truncate.
                self.mm.close();os.ftruncate(self.fd,0);os.ftruncate(self.fd,self.size)
                self.mm=mmap.mmap(self.fd,self.size)
                if populated:self.mm[:]=g.randbytes(self.size)
                for value in (0,8,mask):
                    for a in (0,8,16,24,32,4096-8,4096, MIB-8,MIB,2*MIB,3*MIB+4):
                        self.mm[a:a+width]=value.to_bytes(width,'little')
                    for off,length in ((0,self.size),(3,self.size-4),(MIB-11,2*MIB+19),(1,10)):
                        for cap in (3,37,40000):
                            result=self.query(off,length,width,value,cap)
                            self.assertNotIn('error',result,result)
                            self.assertEqual(result['processed'],length)
                            self.assertEqual(result['read_bytes']+result['skipped_bytes'],length)
                            if value==0:
                                self.assertEqual(result['read_bytes'],length)
                                self.assertEqual(result['engine'],'memscan full')
                            self.assertEqual(result['offsets'],self.oracle(off,length,width,value,cap))
    def test_explicit_saturation_contract(self):
        self.mm[:]=b'\x08\0\0\0'*(self.size//4)+bytes(self.size%4)
        a=self.query(width=4,value=8,cap=40000)
        self.assertEqual(a['offsets'],list(range(0,40000*4,4)))
        self.assertEqual(a['read_bytes'],self.size)
        self.assertEqual(a['processed'],self.size)
        # Existing adapter compatibility; cap is a deliberate dense-rescan signal,
        # not a claim of total result enumeration (verified in EdenService's tests).
        got,covered,failures,_,_=self.adapter.scan(os.getpid(),self.backing,0,self.size,4,8,40000)
        self.assertEqual(got,a['offsets']);self.assertEqual(covered,self.size);self.assertEqual(failures,0)
    def test_descriptor_failures(self):
        def check(fd,**kw):
            r=self.query(fd=fd,**kw);self.assertIn('error',r);self.assertEqual(r['offsets'],[]);self.assertEqual(r['failures'],1)
        check(self.fd)
        check(self.read,length=self.size+1)
        wrong=os.memfd_create('Other')
        try:
            os.ftruncate(wrong,self.size)
            w=os.open('/proc/self/fd/'+str(wrong),os.O_RDONLY)
            try:check(w)
            finally:os.close(w)
        finally:os.close(wrong)
        with tempfile.TemporaryFile() as tmp:
            tmp.truncate(self.size);r=os.open('/proc/self/fd/'+str(tmp.fileno()),os.O_RDONLY)
            try:check(r)
            finally:os.close(r)
        for bad in ({'width':3},{'capacity':40001},{'value':2**64},{'width':1,'value':256},{'pid':0},{'offset':2**63-1,'length':32},{'backing':2**64-1}):
            check(self.read,**bad)
    def test_no_memory_writes(self):
        self.mm[4:8]=b'\x08\0\0\0'
        before=self.mm[:]
        self.query()
        self.assertEqual(self.mm[:],before)

if __name__=='__main__':unittest.main()
