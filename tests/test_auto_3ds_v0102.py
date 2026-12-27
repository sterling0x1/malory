"""3DS Auto type: one scan over 8/16/32-bit must find exactly what three single-width scans find.

A fake process holds 1 MiB of small random bytes (lots of matches at every width). Every step compares the Auto
scan's (offset, width) rows with the union of separate u8/u16/u32 scans run on the same memory.
"""
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from malory_azahar import _Native, OPS  # noqa: E402

SIZE = 1 << 20
TYPES = {1: 1, 2: 2, 4: 3}


class AzaharAuto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-az-auto-')
        src = os.path.join(cls.dir, 'ram.c')
        with open(src, 'w') as f:
            f.write(r'''#include <stdio.h>
#include <stdint.h>
#include <sys/mman.h>
static uint64_t x=88172645463325252ull; static uint64_t rnd(void){x^=x<<13;x^=x>>7;x^=x<<17;return x;}
int main(void){ size_t n=1u<<20; uint8_t *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 for(size_t i=0;i<n;i++) m[i]=(uint8_t)(rnd()&3); printf("%p\n",(void*)m); fflush(stdout);
 char l[64]; while(fgets(l,sizeof l,stdin)){unsigned long a,b;
  if(sscanf(l,"r %lu %lu",&a,&b)==2){ x=a?a:1; for(unsigned long k=0;k<b;k++){ size_t o=rnd()%n; m[o]=(uint8_t)(rnd()&3);} }
  else if(sscanf(l,"i %lu",&a)==1){ for(size_t i=0;i<n;i+=a) m[i]++; }
  else if(sscanf(l,"w %lx %lu",&a,&b)==2){ *(uint32_t*)(m+a)=(uint32_t)b; }
  puts("ok"); fflush(stdout);} }''')
        cls.exe = os.path.join(cls.dir, 'ram')
        subprocess.run([cc, '-O1', '-o', cls.exe, src], check=True)

    def setUp(self):
        self.proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.proc.kill)
        self.base = int(self.proc.stdout.readline(), 16)
        self.lib = _Native(os.path.join(ROOT, 'bin', 'azahar-scan.so')).lib
        self.auto = self.lib.az_scan_open_auto(b'/tmp', self.proc.pid, self.base, SIZE, None)
        self.assertTrue(self.auto)
        self.addCleanup(self.lib.az_scan_close, self.auto)
        self.single = {}
        for w, t in TYPES.items():
            h = self.lib.az_scan_open(b'/tmp', self.proc.pid, self.base, SIZE, t, None)
            self.addCleanup(self.lib.az_scan_close, h)
            self.single[w] = h

    def cmd(self, line):
        self.proc.stdin.write(line + '\n')
        self.proc.stdin.flush()
        self.proc.stdout.readline()

    def rows(self, scan, wide):
        n = self.lib.az_scan_count(scan)
        offs, old, cur = (ctypes.c_uint64 * max(n, 1))(), (ctypes.c_uint64 * max(n, 1))(), (ctypes.c_uint64 * max(n, 1))()
        widths = (ctypes.c_uint32 * max(n, 1))()
        got = self.lib.az_scan_page_w(scan, 0, n, offs, old, cur, widths)
        self.assertEqual(got, n)
        return [(offs[i], widths[i], old[i], cur[i]) for i in range(got)] if wide else None

    def truth(self):
        out = []
        for h in self.single.values():
            out += self.rows(h, True)
        return sorted(out, key=lambda r: (r[0], r[1]))

    def step(self, op, value=0, first=False):
        fn = self.lib.az_scan_first if first else self.lib.az_scan_next
        args = (0, value, 0.0, 0.0) if first else (OPS[op], value, 0.0, 0.0)
        a = fn(self.auto, *args)
        total = 0
        for w, h in self.single.items():
            if first or op == 'exact':
                fits = value <= (0xFF if w == 1 else 0xFFFF if w == 2 else 0xFFFFFFFF)
                if not fits:   # a single scan would wrap the value; Auto must not search that width at all
                    self.lib.az_scan_first(h, 0, 0x7FFFFFFFFFFF, 0.0, 0.0) if first else None
                    if not first:
                        self.lib.az_scan_next(h, OPS['exact'], -1, 0.0, 0.0)
                    continue
            total += (fn(h, *args))
        rows = self.rows(self.auto, True)
        self.assertEqual(rows, self.truth(), f'{op} {value}')
        self.assertEqual(a, len(rows))
        return a

    def test_matches_three_single_scans(self):
        self.assertGreater(self.step('exact', 1, first=True), 100000)
        offs = [(r[0], r[1]) for r in self.rows(self.auto, True)]
        self.assertEqual(offs, sorted(offs), 'rows ordered by address, then width')
        self.assertTrue({1, 2, 4} <= {w for _, w in offs})
        self.cmd('r 7 200000')
        self.step('changed')
        self.cmd('r 9 100000')
        self.step('unchanged')
        self.cmd('i 1')
        self.step('increased')
        self.cmd('r 11 300000')
        self.step('decreased')
        self.step('exact', 1)

    def test_value_too_big_for_a_width_is_not_wrapped(self):
        n = self.step('exact', 0x0101, first=True)      # 257: never an 8-bit hit (no wrap to 1)
        self.assertGreater(n, 0)
        self.assertNotIn(1, {r[1] for r in self.rows(self.auto, True)})

    def test_undo_restores_every_width(self):
        L = self.lib
        before = self.step('exact', 2, first=True)
        rows = self.rows(self.auto, True)
        self.assertEqual(L.az_scan_push(self.auto, 600 << 20), 1)
        self.cmd('r 5 400000')
        self.assertLess(L.az_scan_next(self.auto, OPS['unchanged'], 0, 0.0, 0.0), before)
        self.assertEqual(L.az_scan_undo(self.auto), before)
        self.assertEqual([r[:3] for r in self.rows(self.auto, True)], [r[:3] for r in rows],
                         'candidates and previous values of all three widths are back')

    def test_xor_finds_encoded_value_and_exact_first_keeps_snapshot_small(self):
        import struct
        L = self.lib
        h = L.az_scan_open(b'/tmp', self.proc.pid, self.base, SIZE, 3, None)
        self.addCleanup(L.az_scan_close, h)
        keys = {0x1000: 0x5A5A1234, 0x8000: 0x0BADF00D}
        for off, key in keys.items():                      # game shows 100, stores 100 ^ key
            self.cmd(f'w {off:x} {100 ^ key}')
        self.assertEqual(L.az_scan_first(h, 1, 0, 0.0, 0.0), SIZE // 4)     # XOR first = snapshot
        for off, key in keys.items():
            self.cmd(f'w {off:x} {250 ^ key}')                  # shown value 100 -> 250
        n = L.az_scan_next(h, OPS['xor'], 100 ^ 250, 0.0, 0.0)
        self.assertGreaterEqual(n, 2)
        offs = [r[0] for r in self.rows(h, True)]
        self.assertTrue(set(keys) <= set(offs), 'both encoded values survive')
        for off, key in keys.items():
            self.cmd(f'w {off:x} {7 ^ key}')                    # 250 -> 7
        L.az_scan_next(h, OPS['xor'], 250 ^ 7, 0.0, 0.0)
        self.assertEqual(sorted(r[0] for r in self.rows(h, True)), sorted(keys))

    def test_auto_unknown(self):
        probe = ctypes.create_string_buffer(1)
        if self.lib.az_read(self.proc.pid, self.base, probe, 1) in (-1, -13):
            self.skipTest('Host denies reads from the child fixture')
        self.assertEqual(self.lib.az_scan_first(self.auto, 1, 0, 0.0, 0.0), SIZE * 7 // 4)
        self.assertEqual(self.lib.az_scan_next(self.auto, OPS['unchanged'], 0, 0.0, 0.0), SIZE * 7 // 4)


if __name__ == '__main__':
    unittest.main()
