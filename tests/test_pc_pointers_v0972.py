"""Library > Pointers on PC (0.9.4-alpha.72): main.malory_pc_pointers over the real bin/reglatch (pointer engine v3)
and the pointer test game (project/RegLatch/engine/testdata/pointer_game.c): a Wine-style Game.exe root and a large
ELF .bss root reach the player's HP through a noisy heap. Scan, read the candidates file, restart the game (new
ASLR), run the restart filter, resolve, save chains. Skipped without a C compiler."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.modules.setdefault('decky', types.SimpleNamespace(DECKY_PLUGIN_SETTINGS_DIR='/tmp'))
sys.modules.setdefault('settings', types.SimpleNamespace(SettingsManager=object))

import main  # noqa: E402
from malory_bridge import MaloryBridge  # noqa: E402
from malory_pointer_library import PointerLibrary  # noqa: E402

REGLATCH = os.path.join(ROOT, 'bin', 'reglatch')
GAME_C = os.path.join(ROOT, 'project', 'RegLatch', 'engine', 'testdata', 'pointer_game.c')


class Target:
    def __init__(self, pid):
        self.identity = {'appid': 777, 'pid': pid, 'starttime': '0'}

    async def bridge_bound(self):
        return None


@unittest.skipUnless(shutil.which('cc') and os.access(REGLATCH, os.X_OK), 'needs cc and bin/reglatch')
class PcPointers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.exe = os.path.join(cls.dir, 'pointer_game')
        subprocess.run(['cc', '-O1', '-fPIE', '-pie', '-o', cls.exe, GAME_C], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, True)

    def start_game(self, noise=16):
        work = tempfile.mkdtemp(dir=self.dir)
        game = subprocess.Popen([self.exe, work, str(noise)], stdout=subprocess.PIPE, text=True)
        fields = dict(x.split('=', 1) for x in game.stdout.readline().split())
        self.addCleanup(lambda: (game.kill(), game.wait(), game.stdout.close()))
        return game, fields

    def test_scan_restart_filter_save(self):
        async def go():
            settings = os.path.join(self.dir, 'settings')
            bridge = MaloryBridge(REGLATCH, self.dir)
            plugin = object.__new__(main.Plugin)
            plugin._pointer_library = PointerLibrary(settings)

            async def request(action, args):
                return await bridge.request(action, args)
            plugin.malory_request = request

            async def bind(game):
                plugin._native_target = Target(game.pid)
                with open(f'/proc/{game.pid}/stat') as f:
                    start = f.read().rsplit(')', 1)[1].split()[19]
                reply = await bridge.request('select', {'pid': game.pid, 'starttime': start})
                self.assertTrue(reply.get('ok'), reply)

            async def call(action, **args):
                with mock.patch.object(main.decky, 'DECKY_PLUGIN_SETTINGS_DIR', settings):
                    reply = await plugin.malory_pc_pointers(action, args)
                self.assertTrue(reply.get('ok'), (action, reply))
                return reply.get('result', reply)

            try:
                game, info = self.start_game()
                await bind(game)
                job = await call('scan', address=info['hp'], max_depth=4, max_offset=0x1000)
                for _ in range(600):
                    if job.get('state') != 'scanning':
                        break
                    await asyncio.sleep(0.1)
                    job = await call('status')
                self.assertEqual(job.get('state'), 'done', job)
                result = job['result']
                self.assertGreaterEqual(result['total'], 2)
                self.assertTrue(os.path.exists(os.path.join(settings, 'pointer_candidates', '777.json')))
                stored = await call('candidates')
                self.assertEqual(stored['total'], result['total'])

                want = {('Game.exe', info['pe_root_off'].upper().replace('0X', '0x')),
                        ('pointer_game', info['elf_root_off'].upper().replace('0X', '0x'))}
                game.kill(); game.wait()
                game, info2 = self.start_game()
                await bind(game)
                self.assertNotEqual(info['hp'], info2['hp'])
                filtered = await call('filter', address=info2['hp'])
                got = {(c['module'], c['module_offset']) for c in filtered['chains'] if c['offsets'] == ['0x30', '0x8', '0x18C']}
                self.assertEqual(got, want, filtered)
                self.assertLessEqual(filtered['kept'], 12)

                checks = await call('verify', chains=filtered['chains'], expect=info2['hp'])
                self.assertTrue(all(c['matches'] for c in checks), checks)
                saved = await call('save', chains=filtered['chains'][:2])
                self.assertEqual(saved['count'], 2)
                again = await call('saved')
                self.assertEqual(len(again['chains']), 2)
                self.assertIn(again['chains'][0]['pointer_size'], (4, 8))
            finally:
                if bridge.proc:
                    bridge.proc.kill()
                    await bridge.proc.wait()
        asyncio.run(go())


if __name__ == '__main__':
    unittest.main()
