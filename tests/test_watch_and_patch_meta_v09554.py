"""0.9.5-alpha.54: Eden watch hits name the load/store like the 3DS; saved patches record game name and version."""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_eden_guest as eg  # noqa: E402
import malory_game_identity as gi  # noqa: E402
import malory_library_all as la  # noqa: E402
from malory_arm64_patch_library import Arm64PatchLibrary  # noqa: E402
from malory_mgba_rom import rom_game_info  # noqa: E402
from malory_patch_library import PatchLibrary  # noqa: E402
from malory_pc_patch_library import steam_app_info  # noqa: E402

REGS = {f'X{i}': '0x0' for i in range(31)}
REGS.update(X0='0x10000', X1='0x5', X2='0x3', X19='0x20000', SP='0x7000')


class Arm64Access(unittest.TestCase):
    def test_addresses_of_common_forms(self):
        cases = {'str w1, [x0, #0x10]': ('write', 0x10010, 4), 'strb w1, [x0]': ('write', 0x10000, 1),
                 'strh w1, [x0, #2]': ('write', 0x10002, 2), 'stp x1, x2, [sp, #0x20]': ('write', 0x7020, 16),
                 'str x1, [x19, x2, lsl #3]': ('write', 0x20018, 8), 'str w1, [x0], #4': ('write', 0xFFFC, 4),
                 'str w1, [x0, #8]!': ('write', 0x10000, 4), 'ldr w3, [x19, #0x40]': ('read', 0x20040, 4),
                 'ldrsw x3, [x0]': ('read', 0x10000, 4), 'stur w1, [x0, #-4]': ('write', 0xFFFC, 4),
                 'stxr w5, w1, [x0]': ('write', 0x10000, 4)}
        for text, want in cases.items():
            self.assertEqual(eg.a64_access(text, REGS), want, text)
        self.assertEqual(eg.a64_access('ldr x0, [x0, #8]', REGS), ('read', None, 8))   # base overwritten
        self.assertIsNone(eg.a64_access('add x0, x0, #1', REGS))

    def test_finder_steps_back_and_marks_confidence(self):
        rows = [{'address': hex(0x1000 + 4 * i), 'mnemonic': m} for i, m in enumerate(
            ['mov w1, #5', 'str w1, [x0, #0x10]', 'add x2, x2, #1', 'add x3, x3, #1'])]
        hit = eg.find_a64_access(rows, 0x100C, REGS, 0x10010, 4, 'write')
        self.assertEqual((hit['address'], hit['confirmed'], hit['skid']), ('0x1004', True, 2))
        near = eg.find_a64_access(rows, 0x100C, REGS, 0x50000, 4, 'write')
        self.assertEqual((near['address'], near['confirmed']), ('0x1004', False))
        self.assertIsNone(eg.find_a64_access(rows, 0x100C, REGS, 0x10010, 4, 'read'))


class EdenPatchLabel(unittest.TestCase):
    def label(self, rows, typed='', program_id='0x01006B601380E000', selected=None):
        async def backend(action, args):
            return {'ok': True, 'result': {'processes': rows, 'selected': selected}}
        return asyncio.run(gi.eden_game_label(backend, typed, program_id))

    def test_identified_game_and_version_without_typing(self):
        rows = [{'pid': 7, 'game': {'name': 'BRAVELY DEFAULT II', 'title_id': '01006B601380E000', 'version': '1.0.2'}}]
        self.assertEqual(self.label(rows, 'Switch game'), ('BRAVELY DEFAULT II', '1.0.2'))

    def test_another_games_title_is_not_used(self):
        rows = [{'pid': 7, 'game': {'name': 'Other', 'title_id': '0100000000010000', 'version': '2'}}]
        self.assertEqual(self.label(rows), ('Switch 0x01006B601380E000', ''))
        self.assertEqual(self.label(rows, 'My label'), ('My label', ''))

    def test_record_keeps_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = Arm64PatchLibrary(tmp)
            import hashlib
            context = '00' * 16 + '1F2003D5' + '00' * 16
            snap = {'address': '0x80001000', 'program_id': '0x01006B601380E000',
                    'locator': {'kind': 'module', 'index': 0, 'size': 0x100000, 'offset': 0x1000, 'name': 'main'},
                    'original_bytes': '1F2003D5', 'replacement_bytes': '20008052', 'context_bytes': context,
                    'context_sha256': hashlib.sha256(bytes.fromhex(context)).hexdigest()}
            record = lib.save('Infinite HP', 'BRAVELY DEFAULT II', snap, '1.0.2')
            self.assertEqual(lib.load(record['id'])['game_version'], '1.0.2')


class SharedLibraryVersions(unittest.TestCase):
    def test_patch_library_records_game_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = PatchLibrary(tmp)
            data = lib.save('gba', 'BPEE', 'POKEMON EMER', [{'address': '0x08000100', 'original_hex': '0000A0E1',
                                                          'patched_hex': '0010A0E3'}], 'Rev 1')
            self.assertEqual(data['game_version'], 'Rev 1')
            self.assertEqual((data['patches'][0]['game'], data['patches'][0]['game_version']), ('POKEMON EMER', 'Rev 1'))
            groups = la.overview(lib, Arm64PatchLibrary(tmp), type('C', (), {'titles': lambda s: []})(),
                                 os.path.join(tmp, 'none.json'))['groups']
            self.assertEqual((groups[0]['game'], groups[0]['version']), ('POKEMON EMER', 'Rev 1'))

    def test_versions_from_headers_and_file_names(self):
        header = bytearray(0xC0)
        header[0xA0:0xAC] = b'POKEMON EMER'
        header[0xAC:0xB0] = b'BPEE'
        header[0xB2] = 0x96
        header[0xBC] = 1
        header[4:20] = __import__('malory_mgba_rom').ROM_PREFIX
        header[0xBD] = (-(sum(header[0xA0:0xBD]) + 0x19)) & 0xFF
        self.assertEqual(rom_game_info(bytes(header))['version'], 'Rev 1')
        for name, want in (('Zelda (USA) (Rev 1).sfc', 'Rev 1'), ('Game [v131072].nsp', 'v131072'),
                           ('Metroid (v1.1).gba', 'v1.1'), ('Mario.nes', '')):
            self.assertEqual(gi.version_from_filename(name), want)

    def test_steam_manifest_name_and_build(self):
        with tempfile.TemporaryDirectory() as home:
            apps = Path(home) / '.local/share/Steam/steamapps'
            apps.mkdir(parents=True)
            sd = Path(home) / 'sd/steamapps'
            sd.mkdir(parents=True)
            (apps / 'libraryfolders.vdf').write_text(f'"libraryfolders"\n{{ "1" {{ "path" "{home}/sd" }} }}\n')
            (sd / 'appmanifest_1086940.acf').write_text('"AppState"\n{\n "name" "Baldur\'s Gate 3"\n "buildid" "16052731"\n}\n')
            self.assertEqual(steam_app_info(1086940, home), {'name': "Baldur's Gate 3", 'buildid': '16052731'})
            self.assertEqual(steam_app_info(5, home), {})


if __name__ == '__main__':
    unittest.main()
