import json
import struct
import tempfile
import unittest
from types import SimpleNamespace
from malory_pcsx2 import Pcsx2
from malory_xemu import Xemu
from malory_values import ValueKeeper


class Numeric(unittest.TestCase):
    def test_round_range_percent_restore(self):
        for cls in (Pcsx2, Xemu):
            s = cls()
            ram = bytearray(struct.pack('<ffff', 99.98, 100.5, 100.4, 0))
            b = SimpleNamespace(snapshot=lambda: bytes(ram))
            i = SimpleNamespace(index_to_address=lambda n:n)
            ident = ('ABC', 'Example', 2, 3, 4, 16)
            s._diagnostics = lambda *_: ''
            def scan(action, comparison, **kw):
                return s._scan(b, i, ident, action, dict(bits=32, float=True, mode='exact', comparison=comparison, **kw))
            def saved(action, slot, game=ident):
                return s._history_action(action, dict(slot=slot), b, i, game)
            self.assertEqual(scan('first','rounded',value=100)['count'],2)
            saved('checkpoint','A')
            ram[:4] = struct.pack('<f',70)
            self.assertEqual(scan('next','percent',percent=-20)['count'],1)
            saved('checkpoint','B')
            s.request('new_scan')
            self.assertEqual(scan('first','range', low=70,high=100.5)['count'],3)
            self.assertEqual(saved('restore','A')['count'],2)
            self.assertEqual(saved('restore','B')['count'],1)
            self.assertEqual(s.undo_depth(),0)
            with self.assertRaises(ValueError):
                scan('first','range',low=5,high=2)
            with self.assertRaises(ValueError):
                saved('restore','A',('XYZ',*ident[1:]))
            s._reset()
            self.assertEqual(s._slots,{})


class Profiles(unittest.IsolatedAsyncioTestCase):
    async def test_import(self):
        with tempfile.TemporaryDirectory() as root:
            v = ValueKeeper(root, None, lambda _:0)
            async def call(action, **kw):
                return await v.request('native',action,dict(game='12',**kw))
            await call('cheat_save', address='0x100',value='99',type=3)
            export = (await call('export_profile'))['result']['text']
            await call('disable_all')
            from pathlib import Path
            self.assertTrue(json.loads(Path(v._path('native')+'.bak').read_text())['12'][0]['enabled'])
            data = json.loads(export)
            data['entries'][0]['value']='77'
            for _ in range(2):
                result = await call('import_profile',text=json.dumps(data))
                self.assertEqual(len(result['result']['cheats']),2)
                self.assertFalse(any(e['enabled'] for e in result['result']['cheats']))
            data['game']='13'
            self.assertFalse((await call('import_profile',text=json.dumps(data)))['ok'])
            data['game']='12'
            data['entries'].append({'address':'bad input'})
            self.assertFalse((await call('import_profile',text=json.dumps(data)))['ok'])
            self.assertEqual(len((await call('cheats'))['result']['cheats']),2)

    async def test_game_change_and_stop(self):
        async def write(*args):
            pass
        with tempfile.TemporaryDirectory() as root:
            v = ValueKeeper(root, write, lambda _:123)
            await v.request('pcsx2','sync',{'game':'ABC'})
            await v.request('pcsx2','freeze',{'address':'0x4000','value':100,'type':3})
            self.assertTrue(v.frozen)
            await v.request('pcsx2','sync',{'game':'XYZ'})
            self.assertFalse(v.frozen)
            v.stop()
            self.assertFalse(v.active)
            self.assertIsNone(v.task)


class Inspect(unittest.TestCase):
    def test_pine_page_guard(self):
        from unittest.mock import patch
        from malory_pcsx2 import inspect_ee
        with patch('malory_pcsx2.PineClient.for_pid') as connect:
            client = connect.return_value
            client.game_id.return_value = 'TEST'
            client.read_bytes.return_value = b'abcd'
            args = dict(address='0x20100000', length=4)
            self.assertEqual(inspect_ee(4, 'TEST', args)['result']['bytes'], [97,98,99,100])
            client.read_bytes.assert_called_once_with(0x100000,4)
            self.assertFalse(inspect_ee(4, 'OTHER', args)['ok'])
            self.assertFalse(inspect_ee(4, 'TEST', dict(address='0x01ffffff', length=4))['ok'])
            self.assertEqual(client.read_bytes.call_count,1)
            self.assertEqual(client.close.call_count,2)
