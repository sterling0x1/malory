"""Native Find -> Known -> Auto. All memory reads use an in-process synthetic fixture."""
import asyncio, ctypes, mmap, os, struct, subprocess, tempfile, unittest
from pathlib import Path
from malory_native_adapter import NativeAdapter
from malory_pc_scan import PcScan

ROOT = Path(__file__).resolve().parents[1]
class PcKnownAuto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = str(Path(cls.tmp.name) / 'fixture.so')
        subprocess.run(['cc', '-O3', '-fPIC', '-shared', '-Wl,--wrap=process_vm_readv',
                        str(ROOT/'native/azahar_scan.c'), str(ROOT/'tests/fixtures/pc_exact_local.c'),
                        '-o', cls.path, '-lm'], check=True)
        cls.lib = ctypes.CDLL(cls.path)

    def setUp(self):
        self.data = mmap.mmap(-1, 3*4096); self.addCleanup(self.data.close)
        self.base = ctypes.addressof(ctypes.c_ubyte.from_buffer(self.data))
        for name, v in [('fixture_base', self.base), ('fixture_size', len(self.data)), ('fixture_hole', 0)]:
            ctypes.c_size_t.in_dll(self.lib, name).value = v
        self.pid = os.getpid()
        async def selected(*_): return {'ok': True, 'result': {'pid': self.pid, 'starttime': '1'}}
        class Stub:
            def reset_scan(self): pass
        self.ad = NativeAdapter(Stub(), selected, lambda _: True, lambda _: '1')
        self.ad.identity = dict(pid=self.pid, appid=1, starttime='1')
        self.ad.engine_factory = lambda pid: PcScan(self.path, pid,
             regions=[(self.base, self.base+len(self.data))], address_base=self.base, compact_exact=True)
        self.addCleanup(self.ad._drop_engine)
    def reply(self, action, **kw):
        return asyncio.run(self.ad.request(action, dict(appid=1, **kw)))
    def run_ok(self, action, **kw):
        r=self.reply(action, **kw); self.assertTrue(r['ok'], r)
        return r['result']
    def first(self, v=8): return self.run_ok('first', type=7, mode='exact', value=str(v))
    def refine(self, m, v=''): return self.run_ok('next', mode=m, value=str(v))
    def values(self, page):
        return {(int(r['address'],16),r['bits']):(r['previous'],r['value']) for r in page['rows']}
    def test_exact_chain_overlapping_widths_and_undo(self):
        self.data[0:4]=struct.pack('<I',8); self.data[4092:4096]=struct.pack('<I',8)
        self.data[9]=8; self.data[10:12]=b'\x08\0'
        p=self.first()
        keys={(0,8),(0,16),(0,32),(9,8),(10,8),(10,16),(4092,8),(4092,16),(4092,32)}
        self.assertEqual(self.values(p),dict.fromkeys(keys,('8','8')))
        self.data[0]=7
        self.assertEqual(self.values(self.refine('exact',7)),dict.fromkeys([(0,w) for w in (8,16,32)],('7','7')))
        self.assertEqual(self.values(self.run_ok('undo'))[(0,32)],('8','7'))
        self.data[0:4]=struct.pack('<I',65544)  # ==8 at 8/16-bit, differs at 32
        p=self.refine('increased')
        self.assertEqual(self.values(p),{(0,32):('65544','65544')})
        self.data[0]=7
        self.assertEqual(self.values(self.refine('decreased')),{(0,32):('65543','65543')})
        self.run_ok('undo'); self.run_ok('undo') # back to scalar baseline, game still mutated
        self.assertEqual(self.values(self.run_ok('page'))[(0,32)],('8','65543'))
        self.assertEqual(set(self.values(self.refine('changed'))),{(0,8),(0,16),(0,32)})
        self.run_ok('undo')
        self.assertEqual(set(self.values(self.refine('unchanged'))),keys-{(0,8),(0,16),(0,32)})
        self.assertEqual(self.refine('exact',9)['count'],0)
    def test_exact_after_variable_baseline_undo_and_signed32(self):
        self.data[0:4]=struct.pack('<I',0xffffffff)
        self.assertEqual(self.first(0xffffffff)['count'],1)
        self.data[0:4]=struct.pack('<I',1)
        # T_I32 ordered comparisons are signed, -1 -> 1 is an increase
        self.assertEqual(self.refine('increased')['count'],1)
        self.data[0:4]=struct.pack('<I',7)
        self.assertEqual(self.values(self.refine('exact',7)),{(0,32):('7','7')})
        self.assertEqual(self.values(self.run_ok('undo')),{(0,32):('1','7')})
    def test_zero_is_not_skipped_and_no_truncation_of_wider_operands(self):
        self.assertEqual(self.first(0)['count'],len(self.data)*7//4)
        self.data[0:4]=struct.pack('<I',264)
        p=self.refine('exact',264)
        self.assertEqual(set(self.values(p)),{(0,16),(0,32)})
    def test_interior_unreadable_page_and_wholly_unreadable(self):
        for i in (0,4096,8192): self.data[i]=8
        ctypes.c_size_t.in_dll(self.lib,'fixture_hole').value=self.base+4096
        p=self.first()
        self.assertEqual(set(self.values(p)),{(a,b) for a in (0,8192) for b in (8,16,32)})
        self.assertEqual(self.ad.engine.coverage['unreadable_bytes'],4096)
        self.ad.engine_factory=lambda pid: PcScan(self.path,pid,regions=[(self.base+4096,self.base+8192)],compact_exact=True)
        self.assertFalse(self.reply('first',type=7,mode='exact',value='8')['ok'])
    def test_compact_undo_fits_budget_without_dropping_matches(self):
        self.data[:]=b'\x08\0\0\0'*(len(self.data)//4)
        p=self.first()
        self.assertEqual(p['count'],9*1024)
        self.assertEqual(self.ad.engine.lib.az_scan_push(self.ad.engine.scans[0][2], len(self.data)//4),1)
        self.data[8192]=7
        self.assertEqual(self.refine('exact',7)['count'],3)
        self.assertEqual(self.run_ok('undo')['count'],p['count'])

    def test_unknown_disk_new_scan_then_known_8_releases_prior_snapshot(self):
        self.ad.engine_factory = lambda pid: PcScan(self.path,pid, regions=[(self.base,self.base+len(self.data))],
            snapshot_dir=self.tmp.name, snapshot_limit=4096, address_base=self.base, compact_exact=True)
        self.run_ok('first', type=7, mode='unknown', value='')
        old=self.ad.engine
        self.assertGreater(old.disk_bytes,0)
        old_maps=[line.split(None,5)[-1] for line in Path('/proc/self/maps').read_text().splitlines()
                  if self.tmp.name in line and '(deleted)' in line]
        self.assertTrue(old_maps)
        self.run_ok('reset')
        self.assertFalse(old.scans); self.assertEqual(old.disk_bytes,0)
        self.assertFalse(any(m in Path('/proc/self/maps').read_text() for m in old_maps))
        self.data[4096]=8
        p=self.first()
        self.assertEqual(set(self.values(p)),{(4096,w) for w in (8,16,32)})
        self.assertEqual(self.ad.engine.disk_bytes,0)
        self.assertFalse(self.ad.engine.history)

    def test_width_oracle_both_sides_of_sparse_cutoff(self):
        for v in (0,8,264,0x8a0808,0xffffffff):
            for positions in ((1,14,32,4092),(0,1,14,32,4092),(7,4094,4095)):
                self.data[:]=b'\xaa'*len(self.data)
                for j,a in enumerate(positions):
                    w=(1,2,4)[j%3];raw=v.to_bytes(4,'little')[:w]
                    self.data[a:a+len(raw)]=raw
                expected={(i,w*8) for w in (1,2,4) for i in range(0,len(self.data),w)
                          if int.from_bytes(self.data[i:i+w],'little')==v}
                p=self.first(v)
                self.assertEqual(p['count'],len(expected))
                result=set()
                for index in range(1,p['pages']+1):
                    result.update(self.values(self.run_ok('page',page=index)))
                self.assertEqual(result,expected)
