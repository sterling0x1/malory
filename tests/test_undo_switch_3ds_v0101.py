"""Undo on Switch (Eden) and 3DS (Azahar) scans, like every other platform."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from malory_eden import EdenService, parse_maps  # noqa: E402
from malory_azahar import _Native, OPS  # noqa: E402


class EdenUndo(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(4 * 1024 * 1024)
        self.maps = parse_maps(f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
                               '/memfd:HostMemory (deleted)')
        self.scratch = tempfile.mkdtemp(prefix='rp-eden-undo-')
        self.addCleanup(shutil.rmtree, self.scratch, True)

        def read(pid, addr, length):
            off = addr - self.base
            return bytes(self.memory[off:off + length])

        self.service = EdenService(read_fn=read, write_fn=lambda *a: None, maps_fn=lambda pid: self.maps,
                                   processes_fn=lambda: [(123, 's')], start_fn=lambda pid: 's')
        self.service.xor_scratch_dir = self.scratch

    def call(self, action, **args):
        reply = self.service.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_exact_refines_then_undo_back_to_each_step(self):
        for off in (0x100, 0x2000, 0x30000):
            struct.pack_into('<I', self.memory, off, 450)
        first = self.call('numeric-first', kind='exact', width=4, value='450', budget_mib=8)
        self.assertEqual((first['scan_count'], first['undo_depth']), (3, 0))
        struct.pack_into('<I', self.memory, 0x100, 500)
        struct.pack_into('<I', self.memory, 0x2000, 500)
        one = self.call('numeric-next', mode='increased')
        self.assertEqual((one['scan_count'], one['undo_depth']), (2, 1))
        struct.pack_into('<I', self.memory, 0x100, 400)
        two = self.call('numeric-next', mode='decreased')
        self.assertEqual((two['scan_count'], two['undo_depth']), (1, 2))
        back = self.call('numeric-undo')
        self.assertEqual((back['scan_count'], back['undo_depth']), (2, 1))
        back = self.call('numeric-undo')
        self.assertEqual((back['scan_count'], back['undo_depth']), (3, 0))
        self.assertFalse(self.service.request('numeric-undo', {})['ok'], 'nothing left to undo')
        again = self.call('numeric-next', mode='exact', value='450')
        self.assertEqual(again['scan_count'], 1, 'refining again starts from the restored step')

    def test_unknown_baseline_can_be_undone_to_and_files_are_freed(self):
        struct.pack_into('<I', self.memory, 0x400, 1000)
        first = self.call('numeric-first', kind='unknown', width=4, budget_mib=8)
        self.assertEqual(first['scan_count'], 1 << 20)
        struct.pack_into('<I', self.memory, 0x400, 2000)
        step = self.call('numeric-next', mode='changed')
        while step.get('scan_kind') == 'unknown' and step['scan_count'] > 10:      # bounded multi-call refinement
            step = self.call('numeric-next', mode='changed')
        self.assertEqual(step['scan_count'], 1)
        self.assertEqual(step['undo_depth'], 1)
        back = self.call('numeric-undo')
        self.assertEqual(back['scan_count'], 1 << 20, 'back to the Unknown baseline')
        struct.pack_into('<I', self.memory, 0x404, 7)
        step = self.call('numeric-next', mode='changed')
        while step['scan_count'] > 10:
            step = self.call('numeric-next', mode='changed')
        self.assertEqual(step['scan_count'], 2, 'baseline still holds the old values for both words')
        self.call('numeric-reset')
        self.assertEqual(os.listdir(self.scratch), [], 'every scratch file is deleted when the scan ends')


class AzaharUndo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-az-undo-')
        src = os.path.join(cls.dir, 'ram.c')
        with open(src, 'w') as f:
            f.write(r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
int main(void){ size_t n=256u<<20; uint8_t *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 memset(m,0,n); for(size_t i=0;i<n;i+=4096) *(uint32_t*)(m+i+64)=1000; printf("%p\n",(void*)m); fflush(stdout);
 char l[64]; while(fgets(l,sizeof l,stdin)){unsigned long o,v; if(sscanf(l,"%lx %lu",&o,&v)==2)*(uint32_t*)(m+o)=(uint32_t)v; puts("ok"); fflush(stdout);} }''')
        cls.exe = os.path.join(cls.dir, 'ram')
        subprocess.run([cc, '-O1', '-o', cls.exe, src], check=True)

    def setUp(self):
        self.proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.proc.kill)
        self.base = int(self.proc.stdout.readline(), 16)
        self.lib = _Native(os.path.join(ROOT, 'bin', 'azahar-scan.so')).lib
        self.scan = self.lib.az_scan_open(b'/tmp', self.proc.pid, self.base, 256 << 20, 3, None)
        self.addCleanup(self.lib.az_scan_close, self.scan)

    def poke(self, off, value):
        self.proc.stdin.write(f'{off:x} {value}\n')
        self.proc.stdin.flush()
        self.proc.stdout.readline()

    def test_undo_steps_back_and_refines_again(self):
        L, s = self.lib, self.scan
        self.assertEqual(L.az_scan_first(s, 0, 1000, 0.0, 0.0), 65536)
        self.poke(0x1040, 900)
        self.poke(0x2040, 900)
        self.assertEqual(L.az_scan_push(s, 600 << 20), 1)
        self.assertEqual(L.az_scan_next(s, OPS['decreased'], 0, 0.0, 0.0), 2)
        self.assertEqual(L.az_scan_push(s, 600 << 20), 1)
        self.poke(0x1040, 800)
        self.assertEqual(L.az_scan_next(s, OPS['exact'], 800, 0.0, 0.0), 1)
        self.assertEqual(L.az_scan_undo(s), 2)
        self.assertEqual(L.az_scan_undo(s), 65536)
        self.assertLess(L.az_scan_undo(s), 0, 'nothing left')
        self.assertEqual(L.az_scan_next(s, OPS['decreased'], 0, 0.0, 0.0), 2, 'previous values were restored too')

    def test_memory_budget_covers_all_saved_steps(self):
        L, s = self.lib, self.scan
        L.az_scan_first(s, 1, 0, 0.0, 0.0)
        for _ in range(4):
            self.assertEqual(L.az_scan_push(s, 600 << 20), 1)
            L.az_scan_next(s, OPS['unchanged'], 0, 0.0, 0.0)
        self.assertEqual(L.az_scan_depth(s), 2, 'two ~264 MiB steps fit in 600 MiB; older ones dropped')
        self.assertEqual(L.az_scan_push(s, 1 << 20), 0, 'a step bigger than the whole budget is not kept')


if __name__ == '__main__':
    unittest.main()
