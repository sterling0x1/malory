import ctypes
import os
from pathlib import Path
import random
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

import malory_autoscan as auto
from malory_melonds import MelonDS
from malory_pc_scan import PcScan
from malory_target_core import AUTO_KEYS, TargetRegistry


class UnknownAuto(unittest.TestCase):
    def test_routes(self):
        reg = TargetRegistry()
        for key in AUTO_KEYS:
            action, args = reg._translate_scan(key, 'first', {'mode':'unknown','value_type':'auto'})
            self.assertEqual(action, 'numeric-first' if key == 'eden' else 'first')
            self.assertEqual(args.get('kind',args.get('mode')), 'unknown')
            self.assertIn(args.get('type', args.get('bits')), (7, 'auto', 0))

    def test_offset_and_width(self):
        for width in (1,2,4):
            address = (127 << 20) + 8
            self.assertEqual(auto.unpack(auto.pack(address, width)), (address,width))

    def test_compact_masks(self):
        rng = random.Random(88)
        old = rng.randbytes(4096)
        current = old[:1024] + rng.randbytes(3072)
        initial = auto.MultiWidthMask(len(old))
        keys = initial[:]
        self.assertEqual(len(keys), 7168)
        for mode in auto.NEXT_MODES:
            result = initial.refine(old, current, mode, 5)
            expected = auto.refine(keys, old, current, mode, 5)
            self.assertEqual(result[:], list(expected))
            self.assertEqual(result[9:17], list(expected[9:17]))
            self.assertEqual(result.refine(current,old,'increased',0)[:],
                             list(auto.refine(expected,current,old,'increased',0)))
        self.assertEqual(len(initial),7168)

    def test_shared_guest_scan(self):
        ds = MelonDS()
        inst = SimpleNamespace(index_to_address=lambda i: 4096+i)
        ram = bytearray(4096)
        bridge = SimpleNamespace(snapshot=lambda:bytes(ram))
        def run(action,mode):
            return ds._scan_auto(bridge,inst,('code','game'),True,action,{'mode':mode})
        self.assertEqual(run('first','unknown')['count'],7168)
        ram[16]=2
        self.assertEqual([r['bits'] for r in run('next','increased')['rows']],[8,16,32])
        ram[17]=1
        self.assertEqual(run('next','changed')['count'],2)
        self.assertEqual(len(ds._undo_session().candidates),3)

    def test_both_gba_targets(self):
        from malory_mgba import MGBA
        for name in ('mgba', 'vbam'):
            gba = MGBA(name)
            ram = bytearray(288 << 10)
            bridge = SimpleNamespace(snapshot=lambda:bytes(ram))
            def run(action, mode):
                return gba._scan_auto(bridge, ('pid', 'game'), action, {'mode':mode})
            self.assertEqual(run('first','unknown')['count'], len(ram)*7//4)
            ram[256 << 10] = 4
            rows = run('next','changed')['rows']
            self.assertEqual([r['bits'] for r in rows], [8,16,32])
            self.assertTrue(all(r['address']=='0x03000000' for r in rows))

    def test_native_fixture(self):
        # Replace only the I/O boundary for this test library. Reads come from
        # the test's local byte array, with no other process involved.
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'fixture.c'
            src.write_text("""
#include <sys/uio.h>
#include <string.h>
ssize_t __wrap_process_vm_readv(pid_t pid, const struct iovec *dst, unsigned long n,
        const struct iovec *src, unsigned long m, unsigned long flags) {
    if (n != m) return -1;
    size_t total = 0;
    for (unsigned long i=0; i<n; i++) {
        if (dst[i].iov_len != src[i].iov_len) return -1;
        memcpy(dst[i].iov_base,src[i].iov_base,src[i].iov_len);
        total += src[i].iov_len;
    }
    return total;
}
""")
            lib = str(Path(tmp)/'fixture.so')
            subprocess.run(['cc','-shared','-fPIC','-Wl,--wrap=process_vm_readv',
                            str(Path(__file__).resolve().parents[1]/'native/azahar_scan.c'),str(src),'-lm','-o',lib],check=True)
            for be in (False,True):
                ram = ctypes.create_string_buffer(8192)
                base = ctypes.addressof(ram)
                scan = PcScan(lib,os.getpid(),regions=[(base,base+8192)],big_endian=be,address_base=base)
                try:
                    self.assertEqual(scan.first(7,'unknown','')['count'],8192*7//4)
                    ram[16] = 2
                    rows = scan.next('increased','')['rows']
                    self.assertEqual([r['bits'] for r in rows],[8,16,32])
                    self.assertEqual([int(r['value']) for r in rows],[2,512,33554432] if be else [2]*3)
                    ram[17] = 3
                    self.assertEqual(scan.next('changed','')['count'],2)
                    self.assertEqual(scan.undo()['count'],3)
                finally:
                    scan.close()
