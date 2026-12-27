"""Big-endian (PS3) scans on the shared engine: every type and rule against a direct calculation."""
import ctypes
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from malory_azahar import _Native, OPS  # noqa: E402

SIZE = 1 << 20
FMT = {1: '>B', 2: '>H', 3: '>i', 4: '>q', 5: '>f', 6: '>d'}
WIDTH = {1: 1, 2: 2, 3: 4, 4: 8, 5: 4, 6: 8}
ALIGN = {1: 1, 2: 2, 3: 4, 4: 4, 5: 4, 6: 4}


class BigEndian(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-be-')
        src = os.path.join(cls.dir, 'ram.c')
        with open(src, 'w') as f:
            f.write(r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
int main(void){ size_t n=1u<<20; uint8_t *m=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 memset(m,0,n); printf("%p\n",(void*)m); fflush(stdout);
 char l[4096]; while(fgets(l,sizeof l,stdin)){unsigned long a; char hex[4000];
  if(sscanf(l,"w %lx %3999s",&a,hex)==2){ for(size_t i=0;hex[2*i]&&hex[2*i+1];i++){unsigned v; sscanf(hex+2*i,"%2x",&v); m[a+i]=(uint8_t)v;} }
  puts("ok"); fflush(stdout);} }''')
        cls.exe = os.path.join(cls.dir, 'ram')
        subprocess.run([cc, '-O1', '-o', cls.exe, src], check=True)

    def setUp(self):
        self.lib = _Native(os.path.join(ROOT, 'bin', 'azahar-scan.so')).lib
        self.lib.az_scan_set_be.restype = None
        self.lib.az_scan_set_be.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.start()

    def start(self):
        self.proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.proc.kill)
        self.base = int(self.proc.stdout.readline(), 16)
        self.mem = bytearray(SIZE)

    def write(self, off, data):
        self.mem[off:off + len(data)] = data
        self.proc.stdin.write(f'w {off:x} {bytes(data).hex()}\n')
        self.proc.stdin.flush()
        self.proc.stdout.readline()

    def fill(self, type_id, seed, values):
        rnd = random.Random(seed)
        w, step = WIDTH[type_id], ALIGN[type_id]
        for off in range(0, SIZE - 8, 4096):          # one value per page keeps the reference small
            self.write(off + rnd.randrange(0, 4096 - 8, step), struct.pack(FMT[type_id], rnd.choice(values)))

    def rows(self, h):
        n = self.lib.az_scan_count(h)
        if not n:
            return []
        offs, old, cur = (ctypes.c_uint64 * n)(), (ctypes.c_uint64 * n)(), (ctypes.c_uint64 * n)()
        widths = (ctypes.c_uint32 * n)()
        got = self.lib.az_scan_page_w(h, 0, n, offs, old, cur, widths)
        return [(offs[i], widths[i], cur[i]) for i in range(got)]

    def truth(self, type_id, keep):
        w, step = WIDTH[type_id], ALIGN[type_id]
        out = []
        for off in range(0, SIZE - w + 1, step):
            v = struct.unpack_from(FMT[type_id], self.mem, off)[0]
            if keep(off, v):
                out.append(off)
        return out

    def test_integer_types_and_rules(self):
        for type_id, values in ((2, [0x1234, 7, 0xFF00]), (3, [999, -5, 0x01020304]), (4, [1 << 40, 42])):
            with self.subTest(type=type_id):
                self.start()
                self.fill(type_id, type_id, values)
                h = self.lib.az_scan_open(b'/tmp', self.proc.pid, self.base, SIZE, type_id, None)
                self.addCleanup(self.lib.az_scan_close, h)
                self.lib.az_scan_set_be(h, 1)
                target = values[0]
                self.lib.az_scan_first(h, 0, target, 0.0, 0.0)
                self.assertEqual([r[0] for r in self.rows(h)], self.truth(type_id, lambda o, v: v == target))
                rows = self.rows(h)
                self.assertTrue(all(r[2] == (target & ((1 << (8 * WIDTH[type_id])) - 1)) for r in rows),
                                'values come back in guest (big-endian) order')
                before = bytes(self.mem)
                for off, *_ in rows[::2]:                         # raise half of them by 3
                    v = struct.unpack_from(FMT[type_id], self.mem, off)[0]
                    self.write(off, struct.pack(FMT[type_id], v + 3))
                kept = {r[0] for r in rows}
                self.lib.az_scan_next(h, OPS['increased'], 0, 0.0, 0.0)
                self.assertEqual([r[0] for r in self.rows(h)], self.truth(
                    type_id, lambda o, v: o in kept and v > struct.unpack_from(FMT[type_id], before, o)[0]))
                kept = {r[0] for r in self.rows(h)}
                for off in kept:
                    v = struct.unpack_from(FMT[type_id], self.mem, off)[0]
                    self.write(off, struct.pack(FMT[type_id], v + 3))
                self.lib.az_scan_next(h, OPS['increased-by'], 3, 0.0, 0.0)
                self.assertEqual(len(self.rows(h)), len(kept))
                self.lib.az_scan_next(h, OPS['greater'], target, 0.0, 0.0)
                self.assertEqual(len(self.rows(h)), len(kept), 'ordered compares use the swapped value')

    def test_float_be(self):
        self.fill(5, 9, [1.5, 100.25, -3.0])
        h = self.lib.az_scan_open(b'/tmp', self.proc.pid, self.base, SIZE, 5, None)
        self.addCleanup(self.lib.az_scan_close, h)
        self.lib.az_scan_set_be(h, 1)
        self.lib.az_scan_first(h, 0, 0, 100.25, 0.001)
        self.assertEqual([r[0] for r in self.rows(h)], self.truth(5, lambda o, v: abs(v - 100.25) <= 0.001))

    def test_auto_be(self):
        self.write(0x100, struct.pack('>I', 300))
        self.write(0x200, struct.pack('>H', 300))
        self.write(0x300, bytes([44]))
        h = self.lib.az_scan_open_auto(b'/tmp', self.proc.pid, self.base, SIZE, None)
        self.addCleanup(self.lib.az_scan_close, h)
        self.lib.az_scan_set_be(h, 1)
        self.lib.az_scan_first(h, 0, 300, 0.0, 0.0)
        rows = [(o, w) for o, w, _ in self.rows(h)]
        self.assertIn((0x100, 4), rows, 'BE 32-bit 300')
        self.assertIn((0x200, 2), rows, 'BE 16-bit 300')
        self.assertIn((0x102, 2), rows, 'the low half of a BE 32-bit 300 is also a 16-bit 300')
        self.assertNotIn((0x300, 1), rows, '300 is never an 8-bit hit')

    def test_little_endian_unchanged(self):
        self.write(0x40, struct.pack('<I', 777))
        h = self.lib.az_scan_open(b'/tmp', self.proc.pid, self.base, SIZE, 3, None)
        self.addCleanup(self.lib.az_scan_close, h)
        self.lib.az_scan_first(h, 0, 777, 0.0, 0.0)
        self.assertEqual([r[0] for r in self.rows(h)], [0x40])


if __name__ == '__main__':
    unittest.main()
