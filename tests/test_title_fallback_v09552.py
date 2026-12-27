"""Bound card titles (0.9.5-alpha.52, Steam Deck report: Eden "Switch · title not identified").

The process list and the bound card must agree on the game. Status from a backend that cannot read the game yet
(memory not found, debugger off) or that returns no title falls back to the process list's game for the bound PID.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import malory_game_identity as gi  # noqa: E402
from malory_target_core import TargetRegistry  # noqa: E402


class StatusTitleFallback(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.registry = TargetRegistry(start_probe=lambda pid: '123' if pid == 71 else None)
        self.status = {'ok': True, 'result': {}}
        self.listed = 'Final Fantasy XII'

        async def scan(action, args):
            if action == 'select-process':
                return {'ok': True, 'result': {'selected': args['pid']}}
            if action == 'processes':
                return {'ok': True, 'result': {'processes': [
                    {'pid': 70, 'name': 'Eden PID 70', 'game': {'name': 'Other game'}},
                    {'pid': 71, 'name': 'Eden PID 71', 'game': {'name': self.listed} if self.listed else None}]}}
            if action == 'status':
                return self.status
            return {'ok': True, 'result': {}}

        for key in ('eden', 'azahar', 'rmg', 'rpcs3', 'ppsspp', 'mgba', 'duckstation'):
            self.registry.register(key, scan=scan)

    async def status_of(self, key):
        token = (await self.registry.bind(key, 71))['result']['token']
        return await self.registry.call(key, 'scan', 'status', {}, token=token, unified=True)

    async def test_status_without_a_title_uses_the_listed_game(self):
        for key in ('eden', 'azahar', 'rmg', 'rpcs3', 'ppsspp', 'mgba', 'duckstation'):
            reply = await self.status_of(key)
            self.assertTrue(reply['ok'], (key, reply))
            self.assertEqual(reply['result']['game']['name'], 'Final Fantasy XII', key)
            self.assertEqual(reply['result']['game']['source'], 'process list')

    async def test_status_error_still_names_the_game(self):
        self.status = {'ok': False, 'error': 'Could not find 3DS memory'}
        reply = await self.status_of('azahar')
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(reply['result']['game']['name'], 'Final Fantasy XII')
        self.assertIn('3DS memory', reply['result']['status_error'])

    async def test_session_errors_and_unknown_games_are_not_hidden(self):
        self.status = {'ok': False, 'error': 'Could not find 3DS memory'}
        self.listed = None
        reply = await self.status_of('azahar')
        self.assertFalse(reply['ok'])                      # nothing to name: the real error stays
        self.status = {'ok': True, 'result': {'game': {'name': 'From the backend'}}}
        self.listed = 'Final Fantasy XII'
        reply = await self.status_of('eden')
        self.assertEqual(reply['result']['game']['name'], 'From the backend')   # the backend's own title wins


class LaunchPaths(unittest.TestCase):
    def test_switch_game_from_the_command_line_when_no_file_is_open(self):
        with mock.patch.object(gi, 'open_paths', return_value=['/dev/null', '/home/deck/.local/share/eden/log.txt']), \
                mock.patch.object(gi, 'launch_paths',
                                  return_value=['/run/media/deck/SD/Emulation/roms/switch/Final Fantasy XII.nsp']):
            game = gi.detect_switch_game(4242)
        self.assertEqual(game['name'], 'Final Fantasy XII')

    def test_launch_paths_reads_cmdline_and_maps_of_a_real_process(self):
        with tempfile.NamedTemporaryFile(suffix='.xci') as rom:
            import subprocess
            proc = subprocess.Popen([sys.executable, '-c', 'import sys, time, mmap; f = open(sys.argv[1], "rb"); '
                                     'time.sleep(5)', rom.name])
            try:
                import time
                time.sleep(0.3)
                self.assertIn(rom.name, gi.launch_paths(proc.pid))
                self.assertEqual(gi.switch_game_from_paths(gi.launch_paths(proc.pid))['file'], os.path.basename(rom.name))
            finally:
                proc.kill()
                proc.wait()


if __name__ == '__main__':
    unittest.main()


class EdenLog(unittest.TestCase):
    def test_newest_boot_line_names_the_game(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'eden_log.txt'
            log.write_text('[   1.0] Frontend <Info> main.cpp:BootGame: Booting game: 0100A5B00BDC6000 | Old Game | v1.0\n'
                           '[  90.2] Frontend <Info> main.cpp:BootGame: Booting game: 01006B601380E000 | '
                           'BRAVELY DEFAULT II | 1.0.2\n[  90.3] Render <Info> ready\n')
            with mock.patch.object(gi, '_log_files', return_value=[str(log)]):
                game = gi.switch_game_from_log(1)
        self.assertEqual((game['name'], game['title_id']), ('BRAVELY DEFAULT II', '01006B601380E000'))

    def test_program_id_when_no_boot_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'eden_log.txt'
            log.write_text('[ 2.0] Loader <Info> nsp.cpp: Loading program_id=01006B601380E000\n')
            with mock.patch.object(gi, '_log_files', return_value=[str(log)]):
                self.assertEqual(gi.switch_game_from_log(1)['title_id'], '01006B601380E000')

    def test_open_log_is_found_by_name(self):
        files = gi._log_files(5, ['/home/deck/.local/share/eden/log/eden_log.txt', '/dev/null'])
        self.assertEqual(files, ['/proc/5/root/home/deck/.local/share/eden/log/eden_log.txt'])
