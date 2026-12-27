"""Deterministic hit sequences. No emulator or native process required."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from malory_pc_debug import PcDebug
from malory_rpcs3_debug import Rpcs3Debugger
from malory_n64_watch import N64Watch


class PcHits(unittest.IsolatedAsyncioTestCase):
    async def test_same_rip_different_destinations(self):
        calls = []

        async def request(operation, args):
            calls.append(operation)
            row = dict(address='0x1000', size=2, mnemonic='mov dword ptr [rax], ecx')
            return dict(ok=True, result=[row] if args['address'] == '0x1000' else [])

        pc = PcDebug(SimpleNamespace(_host_debug=SimpleNamespace(request=request)))
        pc.watch = dict(lo=0x2000, hi=0x2004, hits=0, mode='write')
        for n in range(500):
            await pc._add_hit(dict(rip='0x1002', registers={'rax': '0x2008' if n % 2 == 0 else '0x2000'}))
        self.assertEqual((pc.watch['hits'], pc.watch['skipped']), (250, 250))
        self.assertTrue(pc.sites['0x1000']['verified'])
        self.assertEqual(len(calls), 17)  # one failed bulk read plus the 16 legacy decoder requests
        pc.watch['mode'] = 'access'
        await pc._add_hit(dict(rip='0x1002', registers={'rax': '0x2000'}))
        self.assertFalse(next(s for s in pc.sites.values() if s['pc'] != '0x1000')['verified'])


class Samples(unittest.TestCase):
    def test_ppu_no_stale_context(self):
        d = Rpcs3Debugger.__new__(Rpcs3Debugger)
        d._sites, d._watch, d._last_value = {}, dict(hits=0), b'X'
        d._record(dict(rip=2, value=b'A', context=b'earlier'))
        d._record(dict(rip=3, value=b'B'))
        d._record(dict(rip=2, value=b'B'))
        s = d._sites[2, None]
        self.assertNotIn('context', s)
        self.assertEqual((s['before'], s['after'], s['changes']), ('42', '42', 1))
        d._record(dict(rip=2))
        self.assertIsNone(s['after'])

    def test_access_does_not_claim_store(self):
        d = Rpcs3Debugger.__new__(Rpcs3Debugger)
        d._inst = lambda: None
        d._code_map = lambda _: SimpleNamespace(function_of=lambda rip: (4, 1))
        self.assertEqual(d._attribute(2, None, 4, 'access')['candidates'], [])

    def test_n64_latest_pair(self):
        d = N64Watch.__new__(N64Watch)
        d.state = dict(windows=[(8, 1)], seen=0, span_lo=0, offset=0, width=1, order='big',
                       kind='exact', sites={}, last=0, order_seen=[], hits=0)
        d._exact = lambda _: None
        d._take([dict(address='0x8', kind='watchpoint', sequence=i, rip=r, captures=[f'{i:02X}'])
                 for i, r in enumerate(['A','B','A'],1)])
        s = d.state['sites']['A']
        self.assertEqual((s['before'], s['after']), (2,3))

    def test_n64_decode_cache(self):
        d = N64Watch.__new__(N64Watch)
        site = dict(pc=8, word=0)
        with patch('malory_n64_watch.decode_mips', return_value=[dict(text='test')]) as decode:
            for _ in range(100):
                d._instruction(site)
            self.assertEqual(decode.call_count, 1)
            site['word'] = 1
            d._instruction(site)
            self.assertEqual(decode.call_count, 2)

    def test_psp_log_overlap_and_mode(self):
        import threading
        from malory_ppsspp_debug import PspDebugger
        d = PspDebugger.__new__(PspDebugger)
        d._watch_lock = threading.Lock()
        watch = dict(stop=threading.Event(), method='log', mode='write', address=0x1000,
                     length=4, hits=0, sites={})
        for op, at in [('Read32',0x1000), ('Write8',0xfff), ('Write32',0x1004), ('Write32',0xffe)]:
            d._on_event(watch, dict(event='log',message=f'CHK {op}(00) at {at:08X} PC=00000018'))
        self.assertEqual(watch['hits'], 1)

    def test_console_samples_and_ambiguous_matches(self):
        from malory_ps2_debug import Ps2Debug
        from malory_cemu_debug import CemuDebug
        from malory_dolphin_debug import DolphinDebug
        for cls in (Ps2Debug, CemuDebug, DolphinDebug):
            with self.subTest(cpu=cls.__name__):
                d = cls.__new__(cls)
                d.state = dict(hosts=[8], host=8, main=8, base=8, guest=8, width=2, mode='write',
                               hits=0, running=True, armed_at=0, ended='', last='0000', before='0000',
                               order=[], sites={}, seen=0)
                d._writer = lambda *args: dict(kind='compiled', verified=[(4,'one'), (8,'two')])
                d._take([dict(address='0x8',kind='watchpoint',sequence=i,captures=[value],
                              registers=dict(rip='0x10', rbx='0x8', r13='0x8'))
                         for i,value in enumerate(('1234','6789'),1)])
                site=d._view()['watch']['sites'][0]
                self.assertFalse(site['verified'])
                self.assertEqual(len(site['candidates']),2)
                self.assertEqual((site['sample_hit'],site['count']), (1,2))
                self.assertEqual(site['after'], '3412' if cls is Ps2Debug else '1234')
