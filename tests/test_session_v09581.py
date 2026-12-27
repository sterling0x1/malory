import unittest
from types import SimpleNamespace
from unittest.mock import Mock
import struct

from malory_target_core import TargetRegistry
from malory_pcsx2 import Pcsx2
from malory_xemu import Xemu
from malory_gba_debug import GbaDebugger
from test_gba_debug_fake import Base, EWRAM, wait_for


class GuestStops(Base):
    def test_profile_and_guard(self):
        self.connect()
        self.set_hit_registers()
        r = self.ok('profile_steps', limit=4)
        self.assertEqual(r['profile']['steps'],4)
        self.assertEqual(r['profile']['rows'][0]['count'],4)
        self.assertEqual(r['state'],'stopped')
        r = self.ok('profile_steps', limit=8, register='r2', operator='eq', value='0x1388')
        self.assertEqual(r['profile']['steps'],0)
        self.assertEqual(r['profile']['reason'],'Condition met')
        self.err('profile_steps',limit=65)
        self.err('profile_steps',register='bad',value='2')
        self.err('profile_steps',register='r0',value='-1')
        self.ok('continue')
        self.err('profile_steps')

    def test_third_hit(self):
        self.connect()
        self.set_hit_registers()
        self.err('trace_start',address='0x02000100',pause_at=501)
        self.ok('trace_start',address='0x02000100',pause_at=3)
        for n in (1,2,3):
            self.assertTrue(wait_for(lambda:self.stub.fire('watch',EWRAM+0x100)))
            self.assertTrue(wait_for(lambda:self.ok('status')['trace'].get('total') == n))
        s=self.ok('status')
        self.assertEqual(s['trace']['by_pc'][0]['count'],3)
        self.assertEqual(s['state'],'stopped')
        self.assertEqual(self.stub.watches,[])


class Pair(unittest.TestCase):
    def test_two_scans(self):
        for cls in (Pcsx2,Xemu):
            s=cls()
            ident=('GAME','Demo',42,20,0,16)
            data=struct.pack('<ffff', 100,100,35,0)
            b=SimpleNamespace(snapshot=lambda:data,instance=SimpleNamespace(ram_size=16),identity=lambda:ident)
            args=dict(A='100',B='35',kind='f32')
            self.assertEqual(s._pair_scan(args,b,ident)['counts'],[2,1])
            self.assertEqual(list(s._slots['B'].candidates),[8])
            self.assertTrue(s._slots['A'].floating)
            self.assertIs(s._slots['A'].previous,s._slots['B'].previous)
            old=s._slots
            s.compare.find=Mock(side_effect=ValueError('failed'))
            with self.assertRaises(ValueError): s._pair_scan(args,b,ident)
            self.assertIs(old,s._slots)


class Resume(unittest.IsolatedAsyncioTestCase):
    async def test_check_code_before_token(self):
        reg=TargetRegistry(start_probe=lambda pid:'123')
        async def scan(action, args):
            return dict(ok=True,result=dict(selected=42,game='Demo',code='ABC'))
        reg.register('pcsx2',scan=scan)
        for expected in ('','DEF'):
            self.assertFalse((await reg.bind('pcsx2',42,dict(expected_code=expected)))['ok'])
            self.assertNotIn('pcsx2', reg._sessions)
        self.assertTrue((await reg.bind('pcsx2',42,dict(expected_code='ABC')))['ok'])
