"""GBA title recognition: the unified header must show the real cartridge title, never a process label."""
import asyncio
import unittest
from pathlib import Path
from unittest import mock

import malory_mgba_direct as direct
import malory_vbam as vbam
from malory_mgba_rom import rom_game_info
from malory_target_core import TargetRegistry

ROM = Path(__file__).parent / 'fixtures' / 'gba' / 'rrp_test.gba'


def _rom_header():
    """A valid 0xC0-byte cartridge header built in place (no copyrighted data)."""
    buf = bytearray(0xC0)
    buf[4:20] = direct.__dict__.get('ROM_PREFIX', b'') or __import__('malory_mgba_rom').ROM_PREFIX
    buf[0xA0:0xAC] = b'RRPLUSTEST\0\0'
    buf[0xAC:0xB0] = b'RRPT'
    buf[0xB2] = 0x96
    buf[0xBD] = (-sum(buf[0xA0:0xBD]) - 0x19) & 0xFF
    return bytes(buf)


class RomInfoTests(unittest.TestCase):
    def test_title_and_code_come_from_the_header(self):
        info = rom_game_info(_rom_header())
        self.assertEqual((info['name'], info['product_code']), ('RRPLUSTEST', 'RRPT'))

    def test_garbage_is_not_a_game(self):
        self.assertIsNone(rom_game_info(b'\0' * 0xC0))
        self.assertIsNone(rom_game_info(b''))

    def test_mgba_bridge_reads_the_live_header_or_nothing(self):
        bridge = direct.DirectBridge()
        bridge.pid, bridge.rom_base = 5, 0x7F000000
        with mock.patch.object(direct, 'read_process', return_value=_rom_header()):
            self.assertEqual(bridge.game_info()['name'], 'RRPLUSTEST')
        with mock.patch.object(direct, 'read_process', side_effect=OSError('gone')):
            self.assertIsNone(bridge.game_info())
        bridge.rom_base = None   # legacy pointer-only detection has no ROM address
        self.assertIsNone(bridge.game_info())

    def test_vbam_bridge_reads_the_live_header(self):
        bridge = vbam.VbamBridge()
        bridge.pid, bridge.mapping = 6, mock.Mock(rom=0x7F100000)
        with mock.patch.object(vbam, 'read_process', return_value=_rom_header()):
            self.assertEqual(bridge.game_info()['product_code'], 'RRPT')


class UnifiedStatusTests(unittest.IsolatedAsyncioTestCase):
    async def _status(self, reply):
        registry = TargetRegistry(start_probe=lambda pid: 'test-start' if pid == 72 else None)

        async def scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            return {'ok': True, 'result': reply}
        registry.register('mgba', scan=scan)
        token = (await registry.bind('mgba', 72))['result']['token']
        out = await registry.call('mgba', 'scan', 'status', {}, token=token, require_session=True, unified=True)
        return out['result']['game']

    async def test_real_backend_reply_shows_the_rom_title(self):
        game = await self._status({'game': 'mGBA PID 72 (native RAM)', 'code': 'PID72T9M7F0R1234',
                                   'rom_title': 'RRPLUSTEST', 'rom_code': 'RRPT'})
        self.assertEqual((game['name'], game['product_code']), ('RRPLUSTEST', 'RRPT'))

    async def test_process_label_is_never_shown_as_a_title(self):
        self.assertIsNone(await self._status({'game': 'mGBA PID 72 (native RAM)', 'code': 'PID72T9',
                                              'rom_title': None, 'rom_code': None}))
        self.assertIsNone(await self._status({'game': 'VBA-M PID 72 · ', 'code': 'x'}))

    async def test_debug_binding_retains_internal_rom_identity_not_display_title(self):
        registry = TargetRegistry(start_probe=lambda pid: 'test-start' if pid == 72 else None)
        async def scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            return {'ok': True, 'result': {'game': 'mGBA PID 72 (native RAM)',
                                           'code': 'PID72T9M1000RROMHASH',
                                           'rom_title': 'RRPLUSTEST', 'rom_code': 'RRPT'}}
        registry.register('mgba', scan=scan)
        bound = await registry.bind('mgba', 72)
        self.assertTrue(bound['ok'])
        self.assertEqual(bound['result']['game_identity'],
                         ('mGBA PID 72 (native RAM)', 'PID72T9M1000RROMHASH'))
        visible = await registry.call('mgba', 'scan', 'status', {}, token=bound['result']['token'],
                                      require_session=True, unified=True)
        self.assertEqual(visible['result']['game']['name'], 'RRPLUSTEST')


if __name__ == '__main__':
    unittest.main()
