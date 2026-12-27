"""melonDS through the unified TargetRegistry: catalog, bind, unified scan translation and the debug guard.

Uses the fake DS process image from test_melonds_v093 (no emulator needed)."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import malory_melonds as rm  # noqa: E402
from malory_melonds import MelonDS  # noqa: E402
from malory_melonds_debug import MelonDebugRouter  # noqa: E402
from malory_target_core import TargetRegistry, thread_handler  # noqa: E402
from test_melonds_v093 import FakeDS  # noqa: E402


class MelonRegistry(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fake = FakeDS()
        for target, value in (('running_melonds', lambda extra=(): [(self.fake.pid, '77')]),
                              ('running_melonds_details',
                               lambda extra=(): [{'pid': self.fake.pid, 'start': '77', 'name': 'melonDS'}]),
                              ('_parse_maps', lambda pid: self.fake.maps())):
            patcher = patch.object(rm, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.scanner = MelonDS(read_fn=self.fake.read, write_fn=self.fake.write)
        self.router = MelonDebugRouter(scanner=self.scanner)
        self.registry = TargetRegistry(start_probe=lambda pid: '77' if pid == self.fake.pid else None)

        async def scan(action, args):
            return await thread_handler(self.scanner, action, args)

        async def debug(action, args):
            import asyncio
            return await asyncio.to_thread(self.router.request, action, args)
        self.registry.register('melonds', scan=scan, debug=debug)

    async def test_catalog_lists_melonds(self):
        items = {row['id']: row for row in self.registry.catalog()['targets']}
        self.assertEqual(items['melonds']['system'], 'DS')
        self.assertTrue(items['melonds']['debugger'])
        self.assertEqual(items['melonds']['unified_channels'], ['debug', 'scan'])

    async def test_bind_scan_and_pinned_debug_identity(self):
        bound = await self.registry.bind('melonds', self.fake.pid)
        self.assertTrue(bound['ok'], bound)
        session = bound['result']
        self.assertEqual(session['game_identity'], ('RRPLUSTEST', 'RRPT'))
        self.fake.word(0x02000100, 1234)
        first = await self.registry.call('melonds', 'scan', 'first',
                                         {'value': '1234', 'value_type': 'u32', 'mode': 'exact'},
                                         token=session['token'], unified=True)
        self.assertTrue(first['ok'], first)
        self.assertEqual(first['result']['rows'][0]['address'], '0x02000100')
        self.assertEqual(first['result']['rows'][0]['address_space'], 'guest')
        too_wide = await self.registry.call('melonds', 'scan', 'first', {'value': '1', 'value_type': 'u64'},
                                            token=session['token'], unified=True)
        self.assertFalse(too_wide['ok'])
        status = await self.registry.call('melonds', 'scan', 'status', {}, token=session['token'], unified=True)
        self.assertEqual(status['result']['game']['name'], 'RRPLUSTEST')
        # the debug channel receives the registry-injected binding and refuses a changed game
        ok = await self.registry.call('melonds', 'debug', 'status', {}, token=session['token'], unified=True)
        self.assertTrue(ok['ok'], ok)
        self.fake.set_header(b'OTHER GAME', b'ABCD')
        changed = await self.registry.call('melonds', 'debug', 'connect', {}, token=session['token'], unified=True)
        self.assertFalse(changed['ok'])
        self.assertIn('game changed', changed['error'])


if __name__ == '__main__':
    unittest.main()
