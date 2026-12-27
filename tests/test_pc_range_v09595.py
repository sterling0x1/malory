"""Use the packaged decoder against a private byte buffer. No game or debugger attachment."""
import ctypes
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from malory_bridge import MaloryBridge
from malory_pc_debug import PcDebug
from malory_pc_patch_library import PcPatchLibrary

ROOT = Path(__file__).resolve().parents[1]
PAIR = '48894310'+'488B4B14'
PATCH = 'C743102A000000'


class Range(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bridge = MaloryBridge(str(ROOT/'bin/reglatch'), folder.name)
        self.addAsyncCleanup(self.bridge.close)
        library = PcPatchLibrary(folder.name)
        self.buf = ctypes.create_string_buffer(128)
        self.base = ctypes.addressof(self.buf)
        self.set_bytes(PAIR)
        target = SimpleNamespace(identity={'pid':os.getpid(),'starttime':'sample','appid':42})
        async def bind():
            pass
        target.bridge_bound = bind
        async def call(action, args):
            if action.startswith('pc_patch_'):
                return library.request(action[9:],args)
            if action == 'debug_state':
                return {'ok': True, 'result': {}}
            self.assertEqual(action,'disasm')
            offset = int(args['address'],16)-self.base
            return await self.bridge.request('disasm_bytes', dict(args,hex=self.buf.raw[offset:offset+46].hex()))
        self.pc = PcDebug(SimpleNamespace(_native_target=target,malory_request=call))
        self.address = hex(self.base)

    def set_bytes(self, raw):
        self.buf.raw = bytes.fromhex(raw+'C3')

    async def ok(self, action, **args):
        r = await self.pc.request(action,dict({'address': self.address},**args))
        self.assertTrue(r['ok'],r)
        return r['result']

    async def plan(self,**args):
        return await self.ok('plan',**dict({'kind':'hex','hex':PATCH,'expected':PAIR[:8]},**args))

    async def test_seven_into_eight_and_undo(self):
        p = await self.plan(kind='assembly',text='mov dword ptr [rbx + 0x10], 42')
        self.assertEqual((p['used'],p['padding'],p['size'],len(p['removed'])),(7,1,8,2))
        self.assertEqual(p['hex'],PATCH+'90')
        self.assertEqual(self.buf.raw[:8].hex().upper(),PAIR)
        await self.ok('live_apply',planId=p['planId'])
        self.assertEqual(self.buf.raw[:9].hex().upper(),PATCH+'90C3')
        with self.assertRaisesRegex(AssertionError,'Overlaps'):
            await self.plan(address=hex(self.base+7),expected='90',kind='nop')
        await self.ok('live_undo')
        self.assertEqual(self.buf.raw[:9].hex().upper(),PAIR+'C3')

    async def test_exact_three_plus_four(self):
        self.set_bytes('894310488B4B14')
        p = await self.plan(expected='894310')
        self.assertEqual((p['size'],p['padding'],p['hex']),(7,0,PATCH))

    async def test_manual_and_library(self):
        p = await self.plan(kind='nop',count=2)
        self.assertEqual(p['hex'],'90'*8)
        saved = await self.ok('patch_save',planId=p['planId'],name='test')
        key = saved['patches'][0]['id']
        await self.ok('patch_toggle',id=key)
        self.assertEqual(self.buf.raw[:8],b'\x90'*8)
        await self.ok('patch_toggle',id=key)
        self.assertEqual(self.buf.raw[:8].hex().upper(),PAIR)

    async def test_stale_second_row_and_identity(self):
        p = await self.plan()
        self.buf[7]=b'\x12'
        with self.assertRaisesRegex(AssertionError,'changed'):
            await self.ok('live_apply',planId=p['planId'])
        self.assertEqual(self.buf[7],b'\x12')
        p = await self.plan()
        self.pc.main._native_target.identity['starttime']='different'
        with self.assertRaisesRegex(AssertionError,'expired'):
            await self.ok('live_apply',planId=p['planId'])

    async def test_limits_and_incomplete_hex(self):
        for args in [dict(count=1),dict(count=9),dict(hex='0F'),dict(hex='90'*33),dict(expected='FF')]:
            with self.assertRaises(AssertionError):
                await self.plan(**args)
        self.set_bytes(PAIR[:8]+'EB02')
        with self.assertRaisesRegex(AssertionError,'Range reaches'):
            await self.plan()

    async def test_32_bit_decode(self):
        self.base=0x1200
        self.address=hex(self.base)
        self.set_bytes('408943108B4B14')
        p=await self.plan(bits=32,expected='40')
        self.assertEqual([row['size'] for row in p['removed']],[1,3,3])
        with self.assertRaisesRegex(AssertionError,'require x86-64'):
            await self.plan(bits=32,kind='cave',expected='40')

    async def test_cave_preview_only(self):
        p=await self.plan(kind='cave')
        self.assertEqual(p['before'],PAIR)
        self.assertEqual(self.buf.raw[:8].hex().upper(),PAIR)
        with self.assertRaisesRegex(AssertionError,'expired'):
            await self.ok('live_apply',planId=p['planId'])
        self.set_bytes('488B0500000000')
        with self.assertRaisesRegex(AssertionError,'cannot move'):
            await self.plan(kind='cave',expected='488B0500000000')

    async def test_retry_undo(self):
        p=await self.plan()
        await self.ok('live_apply',planId=p['planId'])
        with patch('malory_code_store.mem_write',side_effect=OSError('simulated failure')):
            result=await self.pc.request('live_undo',dict(address=self.address))
            self.assertFalse(result['ok'])
        await self.ok('live_undo')
        self.assertEqual(self.buf.raw[:8].hex().upper(),PAIR)

    async def test_nearby_branch_into_second_row(self):
        self.set_bytes(PAIR+'EBFA')
        with self.assertRaisesRegex(AssertionError,'branch'):
            await self.plan()

    async def test_undo_leaves_external_changes_intact(self):
        p = await self.plan()
        await self.ok('live_apply',planId=p['planId'])
        self.buf[7]=b'\x91'
        result = await self.pc.request('live_undo',dict(address=self.address))
        self.assertFalse(result['ok'])
        self.assertEqual(self.buf[7],b'\x91')
        self.buf[7]=b'\x90'
        await self.ok('live_undo')
