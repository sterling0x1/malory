"""PC Auto and XOR scans on Malory's own engine (memscan keeps plain Exact/Unknown)."""
import asyncio
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from malory_pc_scan import PcScan, PcScanError, writable_regions, pieces  # noqa: E402
from malory_native_adapter import NativeAdapter  # noqa: E402

LIB = os.path.join(ROOT, 'bin', 'azahar-scan.so')
SIZE = 3 << 20


class PcEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-pc-')
        src = os.path.join(cls.dir, 'game.c')
        with open(src, 'w') as f:
            f.write(r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
int main(void){ size_t n=3u<<20; uint8_t *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 memset(m,0,n); printf("%p\n",(void*)m); fflush(stdout);
 char l[64]; while(fgets(l,sizeof l,stdin)){unsigned long a,b;
  if(sscanf(l,"w %lx %lu",&a,&b)==2) *(uint32_t*)(m+a)=(uint32_t)b;
  else if(sscanf(l,"r %lx",&a)==1){ printf("%u\n",*(uint32_t*)(m+a)); fflush(stdout); continue; }
  puts("ok"); fflush(stdout);} }''')
        cls.exe = os.path.join(cls.dir, 'game')
        subprocess.run([cc, '-O1', '-o', cls.exe, src], check=True)

    def setUp(self):
        self.proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.proc.kill)
        self.base = int(self.proc.stdout.readline(), 16)
        self.maps = f'{self.base:x}-{self.base + SIZE:x} rw-p 00000000 00:00 0 \n'

    def cmd(self, line):
        self.proc.stdin.write(line + '\n')
        self.proc.stdin.flush()
        return self.proc.stdout.readline().strip()

    def engine(self):
        e = PcScan(LIB, self.proc.pid, maps_text=self.maps)
        self.addCleanup(e.close)
        return e

    def test_regions_split_into_pieces(self):
        maps = ('7f0000000000-7f0030000000 rw-p 00000000 00:00 0 \n'
                '7f0040000000-7f0040001000 r--p 00000000 00:00 0 \n'
                '7ffff7ffa000-7ffff7ffd000 rw-p 00000000 00:00 0 [vvar]\n')
        regions = writable_regions(maps)
        self.assertEqual(regions, [(0x7f0000000000, 0x7f0030000000)])
        self.assertEqual([s for _, s in pieces(regions)], [256 << 20, 256 << 20, 256 << 20])

    def test_auto_finds_every_width_and_refines(self):
        self.cmd('w 1000 300')        # 16- and 32-bit 300
        self.cmd('w 2000 300')
        self.cmd('w 2100 44')         # 300 & 0xFF: never an 8-bit hit for 300
        e = self.engine()
        page = e.first(7, 'exact', '300')
        self.assertEqual(page['count'], 4)
        self.assertEqual([(r['address'], r['bits']) for r in page['rows']],
                         [(f'0x{self.base + 0x1000:X}', 16), (f'0x{self.base + 0x1000:X}', 32),
                          (f'0x{self.base + 0x2000:X}', 16), (f'0x{self.base + 0x2000:X}', 32)])
        self.cmd('w 1000 310')
        page = e.next('increased', '')
        self.assertEqual(page['count'], 2)
        self.assertEqual(page['undo_depth'], 1)
        self.assertEqual(e.undo()['count'], 4)
        with self.assertRaises(PcScanError):
            e.next('greater', '5')

    def test_xor_finds_encoded_value_and_edit_keeps_the_key(self):
        key = 0x13579BDF
        self.cmd(f'w 3000 {500 ^ key}')
        e = self.engine()
        e.first(3, 'xor', '500')
        self.cmd(f'w 3000 {650 ^ key}')
        page = e.next('xor', '650')
        self.assertIn(f'0x{self.base + 0x3000:X}', [r['address'] for r in page['rows']] or ['many'])
        self.cmd(f'w 3000 {20 ^ key}')
        page = e.next('xor', '20')
        self.assertEqual([r['address'] for r in page['rows']], [f'0x{self.base + 0x3000:X}'])
        self.assertEqual(page['rows'][0]['value'], '20', 'shows the decoded value')
        e.edit(f'0x{self.base + 0x3000:X}', '9999', 3)
        self.assertEqual(int(self.cmd('r 3000')), 9999 ^ key, 'written in the game\'s own encoding')

    def test_adapter_routes_auto_and_xor_only(self):
        calls = []

        class Memscan:
            def __getattr__(self, name):
                def f(*a):
                    calls.append(name)
                    return {'Count': 0, 'List': []}
                return f

        async def sel(action, args):
            return {'ok': True, 'result': {'pid': self.proc.pid, 'starttime': '1'}}
        ad = NativeAdapter(Memscan(), sel, lambda pid: True, lambda pid: '1')
        ad.identity = {'appid': 9, 'pid': self.proc.pid, 'starttime': '1'}
        ad.engine_factory = lambda pid: PcScan(LIB, pid, maps_text=self.maps)
        self.cmd('w 40 77')
        run = lambda a, **k: asyncio.run(ad.request(a, {'appid': 9, **k}))
        r = run('first', type=7, mode='exact', value='77')
        self.assertTrue(r['ok'], r)
        self.assertTrue(r['result']['pc_engine'])
        self.assertEqual(r['result']['count'], 3)
        self.assertTrue(run('page', page=1)['result']['pc_engine'])
        self.assertTrue(run('edit', address=f'0x{self.base + 0x40:X}', value='5', type=1)['ok'])
        self.assertEqual(int(self.cmd('r 40')) & 0xFF, 5)
        run('first', type=3, mode='exact', value='5')
        self.assertIn('first_scan', calls, 'plain Exact still goes to memscan')
        self.assertIsNone(ad.engine)

    def test_shadps4_scans_never_go_to_memscan(self):
        # 0.9.5-alpha.6 (Bloodborne on shadPS4 stuck at "Working with native..."): memscan pauses the whole process
        # for the scan; every scan of an emulator running the game's own code goes to Malory's engine instead.
        ps4 = os.path.join(self.dir, 'shadps4')
        shutil.copy(self.exe, ps4)
        proc = subprocess.Popen([ps4], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.kill)
        base = int(proc.stdout.readline(), 16)
        proc.stdin.write('w 80 31337\n'); proc.stdin.flush(); proc.stdout.readline()
        calls = []

        class Memscan:
            def __getattr__(self, name):
                def f(*a):
                    calls.append(name)
                    return None
                return f

        async def sel(action, args):
            return {'ok': True, 'result': {'pid': proc.pid, 'starttime': '1'}}
        ad = NativeAdapter(Memscan(), sel, lambda pid: True, lambda pid: '1')
        ad.identity = {'appid': 9, 'pid': proc.pid, 'starttime': '1'}
        run = lambda a, **k: asyncio.run(ad.request(a, {'appid': 9, **k}))
        r = run('first', type=3, mode='exact', value='31337')
        self.assertTrue(r['ok'], r)
        self.assertTrue(r['result']['pc_engine'])
        self.assertIn(f'0x{base + 0x80:X}', [row['address'] for row in r['result']['rows']])
        self.assertNotIn('first_scan', calls, 'memscan (which pauses the game) is never used for shadPS4')
        u = run('first', type=3, mode='unknown', value='')
        self.assertTrue(u['ok'], 'Unknown works on shadPS4 too: ' + str(u))
        self.assertNotIn('fuzzy_first_scan', calls)


if __name__ == '__main__':
    unittest.main()
