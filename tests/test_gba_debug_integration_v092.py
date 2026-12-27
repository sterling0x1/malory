"""Shared GBA debugger adapter safeguards added after Claude alpha.7 import."""
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from gba_fake_stub import FakeStub, ROM  # noqa: E402
from malory_gba_debug import GbaDebugger, gba_stub_owned_by  # noqa: E402


class GbaIntegrationTests(unittest.TestCase):
    def test_debug_listener_belongs_to_selected_process(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertTrue(gba_stub_owned_by(os.getpid(), port))
            self.assertFalse(gba_stub_owned_by(-1, port))

    def test_ips_export_is_a_new_file_under_plugin_settings(self):
        with tempfile.TemporaryDirectory() as temp:
            stub = FakeStub('mgba', bytes(0x1000))
            debugger = GbaDebugger('mgba', port=stub.port, patch_dir=temp)
            self.addCleanup(stub.close)
            self.addCleanup(debugger.close)
            self.assertTrue(debugger.request('connect', {'resume': False})['ok'])
            # Asking for previous instructions at the ROM base must not read
            # the unmapped region before 0x08000000.
            listing = debugger.request('disassemble', {'address': f'0x{ROM:08X}',
                                                       'before': 5, 'count': 8})
            self.assertTrue(listing['ok'], listing)
            applied = debugger.request('patch_apply',
                                       {'address': f'0x{ROM + 0x100:08X}',
                                        'text': 'mov r0, #1'})
            self.assertTrue(applied['ok'], applied)
            exported = debugger.request('patch_export', {'game_code': 'BPEE'})
            self.assertTrue(exported['ok'], exported)
            dest = Path(exported['result']['path'])
            self.assertEqual(dest.parent, Path(temp) / 'mgba')
            self.assertTrue(dest.name.startswith('BPEE-'))
            self.assertEqual(dest.read_bytes()[:5], b'PATCH')
            self.assertEqual(dest.read_bytes()[-3:], b'EOF')
            # Two saves never overwrite a previous export.
            exported_again = debugger.request('patch_export', {'game_code': 'BPEE'})
            self.assertTrue(exported_again['ok'])
            self.assertNotEqual(exported_again['result']['path'], str(dest))


if __name__ == '__main__':
    unittest.main()
