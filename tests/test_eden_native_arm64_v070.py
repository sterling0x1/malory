"""Synthetic GDB-free ARM64 fastmem and bounded x86 host trace tests."""
import asyncio
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, FASTMEM_BYTES, parse_maps
from malory_eden_native_arm64 import NativeArm64Engine, _instruction_word
from malory_eden_native_trace import NativeHostTrace
from malory_eden_guest import _decode_arm64


class NativeArm64Tests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.backing = 0x600000000000
        self.stamp = 'first'
        self.data = bytearray(0x4000)
        self.data[0x2000:0x200c] = bytes.fromhex('1f2003d5c0035fd61f2003d5')
        self.regions = parse_maps('\n'.join([
            f'{self.backing:x}-{self.backing+0x4000:x} rw-s 00000000 00:01 351 /memfd:HostMemory (deleted)',
            f'{self.base:x}-{self.base+0x1000:x} ---p 00000000 00:00 0',
            f'{self.base+0x1000:x}-{self.base+0x3000:x} rw-s 00002000 00:01 351 /memfd:HostMemory (deleted)',
            f'{self.base+0x3000:x}-{self.base+FASTMEM_BYTES:x} ---p 00000000 00:00 0',
        ]))

        def read(pid, addr, length):
            self.assertEqual(pid, 330)
            if self.base+0x1000 <= addr and addr+length <= self.base+0x3000:
                offset = 0x2000 + addr - (self.base+0x1000)
            elif self.backing <= addr and addr+length <= self.backing+len(self.data):
                offset = addr-self.backing
            else:
                raise RuntimeError('Unmapped synthetic read')
            return bytes(self.data[offset:offset+length])

        self.service = EdenService(read_fn=read, maps_fn=lambda pid: self.regions,
                                   processes_fn=lambda: [(330,self.stamp)],
                                   start_fn=lambda pid: self.stamp)
        self.native = NativeArm64Engine(self.service)

    def request(self, action, **kwargs):
        return self.native.request(action, kwargs)

    def test_gdb_free_status_resolve_and_decode(self):
        state = self.request('status')
        self.assertTrue(state['ok'], state)
        self.assertFalse(state['result']['gdb_required'])
        reply = self.request('resolve', backing_offset='+0x2000', live_raw_hex='1f2003d5')
        self.assertEqual(reply['result']['addresses'], ['0x1000'])
        rows = self.request('disassemble', address='0x1000', count=3)
        self.assertTrue(rows['ok'], rows)
        self.assertEqual([r['mnemonic'] for r in rows['result']['instructions']], ['nop','ret','nop'])
        self.assertTrue(rows['result']['read_only'])

    def test_bundled_capstone_decodes_real_arm64_and_branch_targets(self):
        # NOP, RET, B +8, MOV x0,x0 (data op previously shown as .word).
        data = bytes.fromhex('1f2003d5c0035fd602000014e00300aa')
        rows, engine = _decode_arm64(data, 0x1000)
        self.assertIn('Capstone', engine)
        self.assertIn('bundled', engine)
        self.assertEqual([row['address'] for row in rows],
                         ['0x1000', '0x1004', '0x1008', '0x100C'])
        self.assertEqual(rows[0]['mnemonic'], 'nop')
        self.assertEqual(rows[1]['mnemonic'], 'ret')
        self.assertTrue(rows[2]['mnemonic'].startswith('b '))
        self.assertEqual(rows[2]['target'], '0x1010')
        self.assertEqual(rows[3]['mnemonic'], 'mov x0, x0')
        undecodable, _ = _decode_arm64(b'\xff\xff\xff\xff', 0x2000)
        self.assertTrue(undecodable[0]['mnemonic'].startswith('.word '),
                        'invalid instructions must remain raw data, not fabricated ARM64')

    def test_alias_and_stale_process_rejected(self):
        self.assertFalse(self.request('resolve', backing_offset='+0x2000', live_raw_hex='deadbeef')['ok'])
        changed = self.request('resolve', backing_offset='+0x2000', live_raw_hex='deadbeef')
        self.assertIn('selected value changed', changed['error'])
        self.assertFalse(self.request('disassemble', address='0x5000', count=1)['ok'])
        self.assertFalse(self.request('disassemble', address='0x1001', count=1)['ok'])
        self.assertFalse(self.request('disassemble', address='0x1000', count=65)['ok'])
        self.stamp = 'restarted'
        self.service.selected, self.service.selected_start = 330, 'first'
        self.assertFalse(self.request('status')['ok'])

    def test_guest_alias_mismatch_is_not_a_success(self):
        original_reader = self.service.read_fn

        def wrong_alias(pid, address, amount):
            if self.base+0x1000 <= address < self.base+0x3000:
                return b'\x00' * amount
            return original_reader(pid, address, amount)

        self.service.read_fn = wrong_alias
        result = self.request('resolve', backing_offset='+0x2000', live_raw_hex='1f2003d5')
        self.assertFalse(result['ok'])
        self.assertIn('Guest alias bytes differ', result['error'])

    def test_guest_read_rejects_alias_remapped_to_other_physical_pages(self):
        original_reader = self.service.read_fn
        altered = parse_maps('\n'.join([
            f'{self.backing:x}-{self.backing+0x4000:x} rw-s 00000000 00:01 351 /memfd:HostMemory (deleted)',
            f'{self.base:x}-{self.base+0x1000:x} ---p 00000000 00:00 0',
            f'{self.base+0x1000:x}-{self.base+0x3000:x} rw-s 00003000 00:01 351 /memfd:HostMemory (deleted)',
            f'{self.base+0x3000:x}-{self.base+FASTMEM_BYTES:x} ---p 00000000 00:00 0',
        ]))

        def read_then_remap(pid, address, amount):
            result = original_reader(pid, address, amount)
            self.service.maps_fn = lambda selected: altered
            return result

        self.service.read_fn = read_then_remap
        result = self.request('disassemble', address='0x1000', count=1)
        self.assertFalse(result['ok'])
        self.assertIn('memory changed', result['error'])

    def test_patch_recipe_is_preview_only_and_verified(self):
        recipe = self.request('patch_recipe', address='0x1000', main_base='0x1000',
                              expected='1F2003D5', new_instruction='ret')
        self.assertTrue(recipe['ok'], recipe)
        self.assertIn('04000000 00000000 D65F03C0', recipe['result']['cheat'])
        self.assertFalse(recipe['result']['applied'])
        self.assertEqual(self.data[0x2000:0x2004], bytes.fromhex('1f2003d5'))
        self.assertFalse(self.request('patch_recipe', address='0x1000', main_base='0x1000',
                                      expected='DEADBEEF', new_instruction='nop')['ok'])
        self.assertFalse(self.request('patch_recipe', address='0x1000', main_base='0x1002',
                                      expected='1F2003D5', new_instruction='nop')['ok'])
        self.assertEqual(_instruction_word('b 0x1008',0x1000),0x14000002)
        self.assertFalse(self.request('patch_recipe', address='0x1000', main_base='0x1000',
                                      expected='1F2003D5', new_instruction='invalid')['ok'])


class FakeBridge:
    def __init__(self):
        self.calls=[]
        self.pid=0
        self.events=[]
        self.watch=None

    async def request(self, action, args=None):
        args=args or {}
        self.calls.append(action)
        if action=='debug_state': return {'ok':True,'result':{'pid':self.pid}}
        if action=='select': return {'ok':True,'result':True}
        if action=='debug_attach': self.pid=330
        if action=='watch_set': self.watch=args['address']
        if action=='debug_detach': self.pid=0
        if action=='debug_events': return {'ok':True,'result':list(self.events)}
        return {'ok':True,'result':True}


class FakeEden:
    def request(self, action, args):
        if action!='numeric-target':return {'ok':False,'error':'wrong action'}
        return {'ok':True,'result':{'target':{
            'pid':330,'starttime':'original','width':4,'backing_offset':'+0x2000',
            'watch_addresses':['0x710000001000'], 'guest_watch_addresses':['0x1000']}}}


class FakeBrowserEden(FakeEden):
    def __init__(self):
        self.last = None

    def request(self, action, args):
        self.last = action, args
        if action != 'browser-watch-target':
            return {'ok':False,'error':'Browser watchpoint must not use scan candidates'}
        if args != {'address': '+0x2000', 'expected_hex': '01 02 03 04',
                    'starttime': 'verified-page'}:
            return {'ok':False,'error':'Stale/incorrect browser selection'}
        return {'ok':True,'result':{'target':{
            'pid':330,'starttime':'original','width':4,'backing_offset':'+0x2000',
            'watch_addresses':['0x710000001000'], 'guest_watch_addresses':[]}}}


async def immediate_offload(function, *args):
    """Exercise the async trace lifecycle without environment-specific threadpool joins."""
    return function(*args)


class NativeHostTraceTests(unittest.IsolatedAsyncioTestCase):
    async def test_browser_watchpoint_does_not_require_numeric_scan(self):
        bridge=FakeBridge();eden=FakeBrowserEden()
        watcher=NativeHostTrace(eden,bridge,immediate_offload)
        result=await watcher.request('start',{'backing_offset':'+0x2000',
            'browser_expected_hex':'01 02 03 04','browser_starttime':'verified-page',
            'timeout_seconds':2})
        self.assertTrue(result['ok'],result)
        self.assertEqual(eden.last[0],'browser-watch-target')
        self.assertEqual(bridge.watch,'0x710000001000')
        await watcher.request('stop',{})
        self.assertEqual(bridge.pid,0)
        rejected=await watcher.request('start',{'backing_offset':'+0x2000',
            'browser_expected_hex':'00', 'browser_starttime':'verified-page'})
        self.assertFalse(rejected['ok'])
        self.assertEqual(bridge.pid,0)
        await watcher.close()
    async def test_capture_and_detach_without_guest_pc_claim(self):
        bridge=FakeBridge()
        watcher=NativeHostTrace(FakeEden(),bridge,immediate_offload)
        started=await watcher.request('start',{'backing_offset':'+0x2000','timeout_seconds':2})
        self.assertTrue(started['ok'],started)
        self.assertEqual(bridge.pid,330)
        bridge.events.append({'kind':'watchpoint','address':bridge.watch,'rip':'0xFEED',
                              'tid':335,'sequence':10})
        await asyncio.sleep(.4)
        result=(await watcher.request('status',{}))['result']
        self.assertEqual(result['state'],'hit',result)
        self.assertEqual(result['capture']['rip'],'0xFEED')
        self.assertIsNone(result['capture']['guest_pc'])
        self.assertEqual(bridge.pid,0)
        self.assertIn('debug_detach',bridge.calls)
        await watcher.close()

    async def test_stop_and_timeout_detach(self):
        bridge=FakeBridge()
        watcher=NativeHostTrace(FakeEden(),bridge,immediate_offload)
        await watcher.request('start',{'backing_offset':'+0x2000','timeout_seconds':1})
        await watcher.request('stop',{})
        self.assertEqual(bridge.pid,0)
        self.assertEqual(watcher._state['state'],'canceled')
        await watcher.request('start',{'backing_offset':'+0x2000','timeout_seconds':1})
        await asyncio.sleep(1.3)
        self.assertEqual(watcher._state['state'],'timed_out')
        self.assertEqual(bridge.pid,0)
        await watcher.close()

    async def test_refuses_existing_debugger(self):
        bridge=FakeBridge();bridge.pid=330
        watcher=NativeHostTrace(FakeEden(),bridge,immediate_offload)
        response=await watcher.request('start',{'backing_offset':'+0x2000'})
        self.assertFalse(response['ok'])
        self.assertEqual(bridge.pid,330)
        self.assertNotIn('debug_detach',bridge.calls)


if __name__=='__main__':unittest.main()
