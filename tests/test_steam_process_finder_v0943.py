"""Steam game process finder: launcher descendants + Steam's per-game environment, helpers left out, PID sort."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_process_finder as F  # noqa: E402

SRC = r'''#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libgen.h>
int main(int c, char **v) {
  const char *me = basename(v[0]);
  if (!strcmp(me, "reaper")) {                        /* reaper SteamLaunch AppId=N -- game */
    if (!fork()) execl("./wineserver", "wineserver", NULL);
    if (!fork()) execl("./Game.exe", "Game.exe", NULL);
    pause();
  }
  if (!strcmp(me, "Game.exe")) { char *m = malloc(80 << 20); memset(m, 1, 80 << 20); }
  pause();
  return 0;
}'''


class SteamFinder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-steam-')
        with open(os.path.join(cls.dir, 'p.c'), 'w') as f:
            f.write(SRC)
        exe = os.path.join(cls.dir, 'reaper')
        subprocess.run([cc, '-o', exe, os.path.join(cls.dir, 'p.c')], check=True)
        for name in ('Game.exe', 'wineserver', 'detached', 'shortcut'):
            shutil.copy(exe, os.path.join(cls.dir, name))

    def spawn(self, name, args=(), env=None):
        proc = subprocess.Popen([os.path.join(self.dir, name), *args], cwd=self.dir,
                                env={**os.environ, **(env or {})})
        self.addCleanup(proc.kill)
        return proc

    def wait_for(self, fn):
        for _ in range(100):
            result = fn()
            if result:
                return result
            time.sleep(0.02)
        return fn()

    def test_launcher_children_and_env_tagged_processes(self):
        appid = 914700
        self.spawn('reaper', ['SteamLaunch', f'AppId={appid}', '--', './Game.exe'])
        detached = self.spawn('detached', env={'SteamAppId': str(appid)})     # e.g. re-launched by a launcher
        self.spawn('shortcut', env={'SteamGameId': str(99 << 32 | 0x02000000)})
        found = self.wait_for(lambda: len(F.find_steam_game_processes(appid)) >= 2 and F.find_steam_game_processes(appid))
        names = [e['Comm'] for e in found]
        self.assertEqual(names[0], 'Game.exe', 'the game .exe ranks first')
        self.assertIn('detached', names)
        self.assertNotIn('reaper', names)
        self.assertNotIn('wineserver', names)
        self.assertNotIn(detached.pid, [e['PID'] for e in F.find_steam_game_processes(appid + 1)])
        shortcut = F.find_steam_game_processes(99)
        self.assertEqual([e['Comm'] for e in shortcut], ['shortcut'], 'non-Steam shortcut id matched')

    def test_merge_keeps_memscan_first_and_best_pick(self):
        appid = 914701
        self.spawn('reaper', ['SteamLaunch', f'AppId={appid}', '--', './Game.exe'])
        game = self.wait_for(lambda: [e for e in F.find_steam_game_processes(appid) if e['RSS'] * 4096 > (60 << 20)])
        pid = game[0]['PID']
        merged = F.merge_game_processes(appid, [{'PID': pid, 'Comm': 'from memscan', 'RSS': 1}])
        self.assertEqual([(e['PID'], e['Comm']) for e in merged], [(pid, 'from memscan')], 'no duplicates')
        self.assertGreater(merged[0]['RSS'], 1000, 'memory refreshed in pages for every row')
        self.assertEqual(F.best_game_process(appid)['PID'], pid)
        self.assertIsNone(F.best_game_process(appid + 5))

    def test_executables_newest_first(self):
        pids = [e['PID'] for e in F.get_running_executables(0)]
        self.assertEqual(pids, sorted(pids, reverse=True))


if __name__ == '__main__':
    unittest.main()
