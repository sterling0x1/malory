"""Preview must encode the requested instruction without applying a live edit."""
import asyncio
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from malory_mesen_debug import MesenDebug
from malory_retroarch_debug import Mesen, RetroDebug


class Preview(unittest.TestCase):
    args = dict(address='0x800E', offset=14, expected='DE 41 00', mode='asm', value='NOP')

    def test_mesen(self):
        binding = SimpleNamespace(layout=SimpleNamespace(prg=(0, 16384)))
        debug = MesenDebug(SimpleNamespace(bound=binding, lock=threading.Lock(), code_edits={}))
        debug.owner, debug.identity = binding, 'test'
        debug._patch = Mock(side_effect=AssertionError('preview wrote code'))
        result = debug.request('preview', self.args)
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result']['hex'], 'EAEAEA')
        self.assertFalse(debug.request('preview', dict(self.args, mode='hex', value='EA'))['ok'])
        self.assertEqual(debug.request('live', {})['result'], [])

    def test_retro(self):
        debug = RetroDebug(None, None, None, '.')
        debug._ready = lambda: Mesen.__new__(Mesen)
        debug._safe_write = Mock(side_effect=AssertionError('preview wrote code'))
        result = asyncio.run(debug._do_preview(self.args))
        self.assertEqual(result['hex'], 'EAEAEA')
        self.assertIn('nop', result['text'].lower())
        self.assertEqual(asyncio.run(debug._do_live({})), [])
        with self.assertRaises(ValueError):
            asyncio.run(debug._do_preview(dict(self.args, mode='hex', value='EA')))
