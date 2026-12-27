"""Synthetic game events through both PC/shadPS4 capture paths, with the shipped x86 decoder."""
import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from malory_pc_debug import PcDebug


class Access(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.code='8b03'
        self.calls=[]
        self.events=[]
        async def request(op,args):
            self.calls.append(op)
            if op == 'debug_events':
                return dict(ok=True,result=self.events)
            if op == 'debug_state':
                return dict(ok=True,result={})
            raw=bytes.fromhex(self.code).rjust(15,b'\x90')+b'\x90'*15
            return dict(ok=True,result=[dict(address=hex(0x1001+i),bytes=f'{b:02X}',size=1)
                                        for i,b in enumerate(raw)])
        self.pc=PcDebug(SimpleNamespace(_host_debug=SimpleNamespace(request=request),
                          _native_target=SimpleNamespace(bridge_bound=AsyncMock()),
                          _host_watch=SimpleNamespace(lock=asyncio.Lock(),check=AsyncMock())))
        self.pc.watch=dict(address='0x2000',length=4,lo=0x2000,hi=0x2004,hits=0,mode='access',
                           running=True,started=time.monotonic(),ended='',slots=[0],windows=[0x2000])
        self.hit=dict(rip='0x1010',tid=7,registers={'rbx':'0x2000','rax':'0x1234'},kind='watchpoint',
                      sequence=1,address='0x2000')

    async def test_float_stores(self):
        for code, width in [('c5fa1103',4),('c5fb1103',8),('f30f1103',4),('f20f1103',8),('0f1103',16)]:
            self.setUp()
            self.code = code
            self.pc.watch['mode'] = 'write'
            start = 0x1010 - len(bytes.fromhex(code))
            with patch('malory_pc_access._proven_start',new=AsyncMock(return_value=start)):
                await self.pc._add_hit(self.hit)
            site = self.pc._watch_view()['sites'][0]
            self.assertTrue(site['verified'], code)
            self.assertEqual((site['access'],site['width'],site['pc']), ('Write',width,hex(start).upper().replace('X','x')))

    async def test_float_store_without_boundary_is_not_adc(self):
        self.code = 'c5fa1103'
        self.pc.watch['mode'] = 'write'
        await self.pc._add_hit(self.hit)
        site = self.pc._watch_view()['sites'][0]
        self.assertFalse(site['verified'])
        c = site['candidates'][0]
        self.assertEqual((c['address'],c['width'],c['access'],c['effective']),('0x100C',4,'Write','0x2000'))
        self.assertTrue(c['mnemonic'].startswith('vmovss'))

    async def test_float_load_remains_read(self):
        self.code = 'c5fa1003'
        with patch('malory_pc_access._proven_start',new=AsyncMock(return_value=0x100C)):
            await self.pc._add_hit(self.hit)
        self.assertEqual(self.pc.sites['0x100C']['access'],'Read')

    async def test_kernel_read(self):
        self.pc.watch['engine']='kernel'
        self.pc._perf_pending=[dict(self.hit,time=12000)]
        site=(await self.pc._do_watch_hits({}))['watch']['sites'][0]
        self.assertEqual((site['access'],site['effective'],site['width'],site['thread']),('Read','0x2000',4,'7'))
        self.assertEqual(site['pc'],'0x100E')
        self.assertTrue(site['verified'])

    async def test_debugger_write_replay_foreign_slot_and_address(self):
        self.code='8903'
        self.events=[self.hit,self.hit,dict(self.hit,sequence=2,watch_slot=1),dict(self.hit,sequence=3,address='0x2010')]
        for _ in range(2):
            w=(await self.pc._do_watch_hits({}))['watch']
            self.assertEqual(w['hits'],1)
            self.assertEqual(w['sites'][0]['access'],'Write')
        self.assertEqual(self.calls.count('disasm'),1)

    async def test_read_modify_write(self):
        self.code='0103'
        await self.pc._add_hit(self.hit)
        self.assertEqual(self.pc.sites['0x100E']['access'],'Read + write')

    async def test_index_and_overlap(self):
        self.code='89148b'
        for rcx in [0,1]:
            await self.pc._add_hit(dict(self.hit,registers=dict(rbx='0x1ffe',rcx=rcx)))
        self.assertEqual(self.pc.watch['hits'],2)
        self.assertEqual(self.pc.sites['0x100D']['effective'],'0x2002')

    async def test_address_register_overwritten(self):
        self.code='8b00'
        await self.pc._add_hit(dict(self.hit,registers=dict(rax='0x2000')))
        self.assertFalse(self.pc._watch_view()['sites'][0]['verified'])

    async def test_ambiguous_and_proven(self):
        self.code='488903'
        await self.pc._add_hit(self.hit)
        s=self.pc._watch_view()['sites'][0]
        self.assertFalse(s['verified'])
        self.assertEqual(len(s['candidates']),2)
        self.pc.decodes.clear()
        with patch('malory_pc_access._proven_start',new=AsyncMock(return_value=0x100D)):
            await self.pc._add_hit(self.hit)
        self.assertEqual(self.pc.sites['0x100D']['width'],8)

    async def test_unaligned_fallback(self):
        self.assertIsNone(await self.pc._perf_watch_start(0x2007,4,'write'))
        self.assertIn('two slots',self.pc.perf_note)

    async def test_lost_and_throttled(self):
        self.pc.watch['engine']='kernel'
        self.pc.perf_stats=dict(lost=9,throttled=3)
        w=(await self.pc._do_watch_hits({}))['watch']
        self.assertIn('9 samples lost',w['note'])
        self.assertIn('throttled 3',w['note'])

    async def test_500_hits_one_bulk_request(self):
        self.code='8903'
        self.pc.watch['mode']='write'
        for i in range(500):
            await self.pc._add_hit(dict(self.hit,registers={'rbx':hex(0x2000+8*(i%2))}))
        self.assertEqual((self.pc.watch['hits'],self.pc.watch['skipped']),(250,250))
        self.assertEqual(self.calls,['disasm'])

    async def test_debugger_stop_drains_final_hits(self):
        self.events=[self.hit]
        self.pc.main._host_watch_request=AsyncMock(return_value={'ok': True})
        self.pc._detach_if_idle=AsyncMock()
        w=(await self.pc._do_watch_stop({}))['watch']
        self.assertEqual(w['hits'],1)
        self.assertFalse(w['running'])
        self.pc._detach_if_idle.assert_awaited_once()

    async def test_actual_engine_on_fallback(self):
        pc=self.pc
        pc.watch=None
        pc._state=AsyncMock(return_value={'pid':7})
        pc._call=AsyncMock(return_value=[])
        pc.main._host_watch_request=AsyncMock(return_value={'ok':True,'slots':[0,1]})
        w=(await pc._do_watch_start(dict(address='0x2007',length=4,engine='kernel')))['watch']
        self.assertEqual(w['engine'],'debugger')
        self.assertIn('two slots',w['note'])
        self.assertEqual(pc.watch['windows'],[0x2000,0x2008])
