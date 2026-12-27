"""Kernel (perf) hardware watch: hits with registers, game never stopped, a hot value switches itself off.
Skipped where there is no C compiler or perf hardware breakpoints are not allowed."""
import os, shutil, subprocess, sys, tempfile, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_perf_watch import PerfWatch, aligned_window

HOT = r'''
#include <stdio.h>
#include <time.h>
#include <unistd.h>
volatile unsigned v[4];
int main(void) { printf("%p\n", (void*)&v[1]); fflush(stdout); usleep(300000);
  struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);
  for (unsigned i = 0; i < 20000000; i++) v[1] = i;
  clock_gettime(CLOCK_MONOTONIC, &b);
  printf("%.3f\n", (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9); return 0; }
'''


class Units(unittest.TestCase):
    def test_aligned_window(self):
        self.assertEqual(aligned_window(0x1004, 4), (0x1004, 4))
        self.assertEqual(aligned_window(0x1002, 4), (0x1000, 8))
        with self.assertRaises(ValueError):
            aligned_window(0x1006, 4)


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class Live(unittest.TestCase):
    def test_hot_value_watch_does_not_stall(self):
        work = tempfile.mkdtemp()
        subprocess.run(['cc', '-O2', '-x', 'c', '-', '-o', f'{work}/hot'], input=HOT.encode(), check=True)
        game = subprocess.Popen([f'{work}/hot'], stdout=subprocess.PIPE, text=True)
        address = int(game.stdout.readline(), 16)
        try:
            watch = PerfWatch(game.pid, address, 4, 'write', max_hits=500)
        except OSError as exc:
            game.kill()
            self.skipTest(f'perf hardware breakpoints not allowed here: {exc}')
        hits = []
        while game.poll() is None:
            hits += watch.hits()
            time.sleep(0.02)
        hits += watch.hits()
        seconds = float(game.stdout.read().strip())
        watch.close()
        self.assertGreaterEqual(len(hits), 500)
        self.assertLess(seconds, 2.0)                    # 20 M writes; the kernel switched the watch off at 500
        self.assertTrue(all('rax' in h['registers'] and h['rip'].startswith('0x') for h in hits))


if __name__ == '__main__':
    unittest.main()
