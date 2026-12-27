import ctypes
import mmap
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from malory_pc_scan import PcScan, PcScanError
import malory_scan_trace as trace

class DiskAuto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(dir='.')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.lib = str(Path(cls.tmp.name)/'test.so')
        source = Path(cls.tmp.name)/'local.c'
        source.write_text('''
#include <sys/uio.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
uintptr_t hole;

ssize_t __wrap_process_vm_readv(pid_t pid, const struct iovec *dst, unsigned long n,
 const struct iovec *src, unsigned long m, unsigned long flags) {
    if(n!=1 || m!=1 || src->iov_len!=dst->iov_len) return -1;
    uintptr_t start = (uintptr_t)src->iov_base;
    if(hole && start == hole) { errno = EFAULT; return -1; }
    if(hole > start && hole-start < src->iov_len) {
        memcpy(dst->iov_base, src->iov_base, hole-start);
        return hole-start;
    }
    memcpy(dst->iov_base, src->iov_base, src->iov_len);
    return src->iov_len;
}
''')
        subprocess.run(['cc','-O3','-shared','-fPIC','-Wl,--wrap=process_vm_readv',
                        str(Path(__file__).resolve().parents[1]/'native/azahar_scan.c'),
                        str(source),'-lm','-o',cls.lib],check=True)

    def fixture(self,size=8192,limit=4096):
        ram=mmap.mmap(-1,size,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)
        self.addCleanup(ram.close)
        base=ctypes.addressof(ctypes.c_char.from_buffer(ram))
        scan=PcScan(self.lib,os.getpid(),regions=[(base,base+size)],snapshot_limit=limit,
                    snapshot_dir=self.tmp.name,address_base=base)
        self.addCleanup(scan.close)
        return scan,ram

    def test_refine(self):
        scan,ram=self.fixture()
        start=scan.first(7,'unknown','')
        self.assertIn('Disk snapshot',start['hint'])
        self.assertEqual(start['count'],8192*7//4)
        ram[4096]=4
        result=scan.next('increased','')
        self.assertEqual([r['bits'] for r in result['rows']],[8,16,32])
        self.assertEqual(result['undo_depth'],0)
        ram[4096]=1
        self.assertEqual(scan.next('decreased','')['count'],3)
        scan.close()
        self.assertFalse(scan.disk_bytes)

    def test_partial_page_range(self):
        scan,ram=self.fixture(3*4096)
        hole=ctypes.c_size_t.in_dll(scan.lib,'hole')
        hole.value=ctypes.addressof(ctypes.c_char.from_buffer(ram))+4096
        try:
            self.assertEqual(scan.first(7,'unknown','')['count'],8192*7//4)
            self.assertEqual(scan.coverage['unreadable_bytes'],4096)
        finally:
            hole.value=0
        ram[0]=ram[4096]=ram[8192]=1
        result=scan.next('changed','')
        self.assertEqual(result['count'],6)
        self.assertEqual({int(r['address'],16) for r in result['rows']},{0,8192})

    def test_implicit_and_filtered_pages(self):
        scan,ram=self.fixture()
        ram[2]=5
        count=scan.first(7,'unknown','')['count']
        ram[0]=3
        self.assertEqual(scan.next('unchanged','')['count'],count-3)
        ram[0]=7
        ram[4096]=1
        self.assertEqual(scan.next('changed','')['count'],3)
        self.assertEqual(scan.next('unchanged','')['count'],3)
        self.assertEqual(scan.next('changed','')['count'],0)

    def test_exact_large_operand(self):
        scan,ram=self.fixture()
        scan.first(7,'unknown','')
        ram[4096:4100]=(70000).to_bytes(4,'little')
        self.assertEqual([r['bits'] for r in scan.next('exact','70000')['rows']],[32])

    def test_low_space(self):
        scan,_=self.fixture()
        with patch('malory_pc_scan.shutil.disk_usage',return_value=SimpleNamespace(free=4096)):
            with self.assertRaisesRegex(PcScanError,'temporary space'):
                scan.first(7,'unknown','')
        self.assertFalse(scan.scans)
        self.assertNotEqual(trace.snapshot()['state'],'running')

    def test_cancel(self):
        scan,_=self.fixture()
        with patch('malory_pc_scan.scan_trace.cancelled',return_value=True):
            with self.assertRaisesRegex(PcScanError,'stopped'):
                scan.first(7,'unknown','')
        self.assertFalse(scan.scans)
        self.assertEqual(trace.snapshot()['state'],'cancelled')

    def test_original_limits(self):
        scan,_=self.fixture()
        scan.snapshot_dir=None
        with self.assertRaisesRegex(PcScanError,'limit'):
            scan.first(7,'unknown','')
        scan,ram=self.fixture(limit=8192)
        scan.first(7,'unknown','')
        self.assertFalse(scan.disk_bytes)
        ram[0]=3
        self.assertEqual(scan.next('changed','')['undo_depth'],1)

    @unittest.skipUnless(os.environ.get('MALORY_LARGE_TEST'),'opt-in 6.2 GiB scratch test')
    def test_5203_mib(self):
        import resource
        size=5203<<20
        scan,ram=self.fixture(size,4<<30)
        start=scan.first(7,'unknown','')
        print(start['hint'],start['count'],flush=True)
        self.assertEqual(start['count'],size*7//4)
        ram[size-4]=5
        result=scan.next('increased','')
        print(result['rows'],'peak MiB',resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,flush=True)
        self.assertEqual([r['bits'] for r in result['rows']],[8,16,32])
        self.assertTrue(all(int(r['address'],16)==size-4 for r in result['rows']))


class ResetDuringScan(unittest.IsolatedAsyncioTestCase):
    async def test_close_after_worker(self):
        import asyncio
        import threading
        from malory_native_adapter import NativeAdapter
        adapter = NativeAdapter(None,None,None,None)
        entered, leave, closed = [threading.Event() for _ in range(3)]
        adapter.engine = SimpleNamespace(close=closed.set)
        def worker():
            entered.set()
            leave.wait(3)
        call = asyncio.create_task(adapter._engine_call(worker))
        self.assertTrue(await asyncio.to_thread(entered.wait,2))
        call.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await call
        self.assertFalse(closed.is_set())
        leave.set()
        self.assertTrue(await asyncio.to_thread(closed.wait,2))
