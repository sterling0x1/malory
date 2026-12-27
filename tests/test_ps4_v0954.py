"""PS4 through shadPS4 on the PC tools (0.9.5-alpha.4): a shadPS4 process in the PC process list is named after its
game (param.sfo title + CUSA id, or the id from the path), and PC Debug's Memory layout probe describes the game's
memory so PS4 pointer roots can be added once a real layout is known."""
import asyncio
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_process_finder as finder  # noqa: E402
from malory_pc_debug import PcDebug  # noqa: E402


def sfo(title, title_id):
    keys = b'TITLE\0TITLE_ID\0'
    t, i = title.encode() + b'\0', title_id.encode() + b'\0'
    vals = t.ljust(32, b'\0') + i.ljust(16, b'\0')
    header = b'\0PSF' + struct.pack('<I', 0x101) + struct.pack('<III', 0x14 + 32, 0x14 + 32 + len(keys), 2)
    entries = struct.pack('<HHIII', 0, 0x0204, len(t), 32, 0) + struct.pack('<HHIII', 6, 0x0204, len(i), 16, 32)
    return header + entries + keys + vals


class Sfo(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(finder.parse_sfo(sfo('Bloodborne', 'CUSA00900')), {'TITLE': 'Bloodborne', 'TITLE_ID': 'CUSA00900'})
        self.assertEqual(finder.parse_sfo(b'nope'), {})

    def test_game_from_command_line(self):
        folder = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(folder, 'CUSA00900', 'sce_sys'))
            with open(os.path.join(folder, 'CUSA00900', 'sce_sys', 'param.sfo'), 'wb') as f:
                f.write(sfo('Bloodborne', 'CUSA00900'))
            self.assertEqual(finder.ps4_game(['shadps4', '-g', os.path.join(folder, 'CUSA00900', 'eboot.bin')]),
                             {'id': 'CUSA00900', 'title': 'Bloodborne'})
            self.assertEqual(finder.ps4_game(['shadps4', '/missing/CUSA01234/eboot.bin']), {'id': 'CUSA01234', 'title': ''})
            self.assertIsNone(finder.ps4_game(['shadps4', '--fullscreen']))
        finally:
            shutil.rmtree(folder, True)


@unittest.skipUnless(shutil.which('cc'), 'needs cc')
class RealProcess(unittest.TestCase):
    def test_shadps4_is_named_after_its_game_and_layout_probe(self):
        folder = tempfile.mkdtemp()
        game = None
        try:
            src, exe = os.path.join(folder, 'p.c'), os.path.join(folder, 'shadps4')
            with open(src, 'w') as f:
                f.write('#include <unistd.h>\nint main(void){for(;;)pause();}\n')
            subprocess.run(['cc', '-o', exe, src], check=True)
            os.makedirs(os.path.join(folder, 'CUSA00900', 'sce_sys'))
            with open(os.path.join(folder, 'CUSA00900', 'sce_sys', 'param.sfo'), 'wb') as f:
                f.write(sfo('Bloodborne', 'CUSA00900'))
            game = subprocess.Popen([exe, '-g', os.path.join(folder, 'CUSA00900', 'eboot.bin')])
            for _ in range(50):
                rows = [r for r in finder.get_running_executables(1) if r['PID'] == game.pid]
                if rows:
                    break
            self.assertEqual(rows[0].get('Name'), 'PS4 · Bloodborne (CUSA00900)')
            self.assertEqual((rows[0]['Console'], rows[0]['GameId']), ('PS4', 'CUSA00900'))

            pc = PcDebug(types.SimpleNamespace(_native_target=types.SimpleNamespace(
                identity={'appid': 1, 'pid': game.pid, 'starttime': '0'})))
            reply = asyncio.run(pc.request('layout', {}))
            self.assertTrue(reply['ok'], reply)
            text = reply['result']['text']
            self.assertIn('shadps4', text.splitlines()[0])
            for part in ('mappings;', 'largest:', 'by name:', '0x400000:'):
                self.assertIn(part, text)
        finally:
            if game:
                game.kill()
                game.wait()
            shutil.rmtree(folder, True)


if __name__ == '__main__':
    unittest.main()
