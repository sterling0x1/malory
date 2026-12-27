"""Azahar re-patch guards without a running emulator or optional ASM libraries."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malory_azahar_gdb import AzaharDebugger  # noqa: E402


class RepatchTest(unittest.TestCase):
    def setUp(self):
        self.debugger = AzaharDebugger()
        self.addr = 0x00100000
        self.memory = bytearray(bytes.fromhex('0100A0E3'))
        self.debugger._require = lambda: None
        self.debugger._pause = lambda: False
        self.debugger._status = lambda: {'state': 'running'}
        self.debugger._gdb_read = lambda address, n: bytes(self.memory[:n])

        def send(command):
            self.assertTrue(command.startswith('M100000,4:'))
            self.memory[:] = bytes.fromhex(command.split(':')[1])
            return 'OK'

        self.debugger._send = send

    def patch(self, hexword, expected='0100A0E3'):
        return self.debugger.request('patch_apply', {
            'address': '0x00100000', 'mode': 'hex', 'text': hexword,
            'thumb': False, 'expected_hex': expected,
        })

    def test_repeated_patch_keeps_original_for_restore(self):
        self.assertTrue(self.patch('E3A00063')['ok'])
        self.assertEqual(self.memory.hex(), '6300a0e3')
        self.assertTrue(self.patch('E3A0002A')['ok'])
        self.assertEqual(self.memory.hex(), '2a00a0e3')
        self.assertEqual(self.debugger._patches[self.addr]['original'].hex(), '0100a0e3')
        result = self.debugger.request('patch_restore', {'address': '0x00100000'})
        self.assertTrue(result['ok'], result)
        self.assertEqual(self.memory.hex(), '0100a0e3')

    def test_never_overwrite_external_code_change(self):
        self.assertTrue(self.patch('E3A00063')['ok'])
        self.memory[:] = bytes.fromhex('FF00A0E3')
        result = self.patch('E3A0002A')
        self.assertFalse(result['ok'])
        self.assertIn('outside Malory', result['error'])
        self.assertEqual(self.memory.hex(), 'ff00a0e3')

    def test_preview_must_still_match_original(self):
        self.assertTrue(self.patch('E3A00063')['ok'])
        result = self.patch('E3A0002A', expected='DEADBEEF')
        self.assertFalse(result['ok'])
        self.assertIn('preview again', result['error'])


if __name__ == '__main__':
    unittest.main()
