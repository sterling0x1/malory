"""Optional live test with the stock Linux x64 MesenCE release.

Set MALORY_TEST_MESEN to a writable, dedicated copy of the 2.2.1 executable.
The upstream headless test runner is used by the lab only, with no Lua script.
"""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from malory_mesen import MesenNes, _mesen_start, _verify_nes_file, bind_nes, loaded_rom_path, snapshot_nes


def fixture(path, value, nes2=False):
    prg = bytearray(0x4000)
    # Write a known byte at $0040, then keep the test ROM running.
    prg[:11] = bytes((0x78, 0xD8, 0xA9, value, 0x8D, 0x40, 0x00, 0x4C, 0x07, 0x80, 0xEA))
    struct.pack_into('<HHH', prg, 0x3FFA, 0x8000, 0x8000, 0x8000)
    header = bytearray(b'NES\x1a\x01\x01' + bytes(10))
    if nes2:
        header[7] = 0x08
    path.write_bytes(header + prg + bytes(0x2000))


@unittest.skipUnless(os.getenv('MALORY_TEST_MESEN'), 'stock Mesen executable not supplied')
class MesenStockTest(unittest.TestCase):
    def test_stock_core_disambiguates_two_processes_and_guards_exit(self):
        executable = Path(os.environ['MALORY_TEST_MESEN']).resolve()
        with tempfile.TemporaryDirectory() as folder:
            targets = []
            try:
                for value in (73, 134):
                    rom = Path(folder) / f'{value}.nes'
                    fixture(rom, value, nes2=(value == 134))
                    targets.append(subprocess.Popen(
                        [executable, '--testrunner', '--timeout=20', rom],
                        env={**os.environ, 'SDL_AUDIODRIVER': 'dummy'},
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                bindings = []
                for target in targets:
                    limit = time.monotonic() + 6
                    while True:
                        try:
                            binding = bind_nes(target.pid, _mesen_start(target.pid))
                            break
                        except (OSError, ValueError):
                            if time.monotonic() > limit or target.poll() is not None:
                                raise
                            time.sleep(0.05)
                    bindings.append(binding)
                self.assertNotEqual(bindings[0].rom_id, bindings[1].rom_id)
                real_open = Path.open

                def without_launch_args(path, *args, **kwargs):
                    if path == Path(f'/proc/{targets[0].pid}/cmdline'):
                        self.fail('active ROM metadata should resolve without launch arguments')
                    return real_open(path, *args, **kwargs)

                with patch.object(Path, 'open', without_launch_args):
                    self.assertEqual(loaded_rom_path(bindings[0]), Path(folder) / '73.nes')
                nes2_file = Path(folder) / '134.nes'
                self.assertEqual(loaded_rom_path(bindings[1]), nes2_file)
                nes2_file.chmod(0o644)
                _verify_nes_file(nes2_file, bindings[1].layout, bindings[1].rom_id, os.getuid() + 1)
                with self.assertRaisesRegex(ValueError, 'differs from the ROM loaded'):
                    _verify_nes_file(nes2_file, bindings[0].layout, bindings[0].rom_id, os.getuid())


                for binding, value in zip(bindings, (73, 134)):
                    self.assertEqual(snapshot_nes(binding)[0x40], value)
                backend = MesenNes()
                self.assertTrue(backend.request('select-process', {'pid': targets[0].pid})['ok'])
                self.assertEqual(backend.request('status', {})['result']['game']['name'], '73')
                initial = backend.request('first', {'bits': 8, 'mode': 'exact', 'value': '073'})
                self.assertIn('0x0040', [row['address'] for row in initial['result']['rows']])
                second = backend.request('next', {'bits': 8, 'mode': 'exact', 'value': '073'})
                self.assertIn('0x0040', [row['address'] for row in second['result']['rows']])
                invalid = backend.request('edit', {'address': '0x0800', 'value': '027'})
                self.assertFalse(invalid['ok'], invalid)
                edited = backend.request('edit', {'address': '0x0040', 'value': '027'})
                self.assertTrue(edited['ok'], edited)
                self.assertEqual(snapshot_nes(bindings[0])[0x40], 27)
                self.assertEqual(snapshot_nes(bindings[1])[0x40], 134)
                self.assertTrue(backend.request('edit', {'address': '0x0040', 'value': '029'})['ok'])
                self.assertEqual(snapshot_nes(bindings[0])[0x40], 29)
                targets[0].terminate()
                targets[0].wait(timeout=4)
                self.assertFalse(backend.request('page', {})['ok'])
            finally:
                for target in targets:
                    if target.poll() is None:
                        target.terminate()
                        target.wait(timeout=4)
