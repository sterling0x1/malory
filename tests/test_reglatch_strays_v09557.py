"""0.9.5-alpha.57: a game must be able to quit after Malory's debugger touched it.

RegLatch used to leave threads traced after a detach when the game created threads around it (and when a
release timed out, it continued threads instead of detaching them). Nobody waited on those threads, so when the
game quit they stopped at their exit event and the process never finished exiting: Steam showed the game frozen
on exit. RegLatch now releases such strays right after every detach and on its idle heartbeat (strays.go).
This runs the real helper against a thread-churning process (old helper: 3/3 runs hung)."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
from malory_bridge import MaloryBridge  # noqa: E402
from malory_session import process_start  # noqa: E402


def traced_threads(pid):
    out = []
    for tid in os.listdir(f'/proc/{pid}/task'):
        try:
            status = open(f'/proc/{pid}/task/{tid}/status').read()
        except OSError:
            continue
        tracer = next(line.split()[1] for line in status.splitlines() if line.startswith('TracerPid'))
        if tracer != '0':
            out.append(int(tid))
    return out


@unittest.skipUnless(shutil.which('gcc') and (ROOT / 'bin' / 'reglatch').exists(), 'needs gcc and the helper')
class GameQuitsAfterDebugging(unittest.TestCase):
    def test_no_thread_stays_traced_and_the_process_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, 'churn')
            subprocess.run(['gcc', '-O1', '-pthread', '-o', exe, str(ROOT / 'tests/fixtures/thread_churn.c')],
                           check=True)
            game = subprocess.Popen([exe, '20'], stdout=subprocess.PIPE, text=True)
            address = int(game.stdout.readline().split()[1], 16)

            async def cycles():
                bridge = MaloryBridge(str(ROOT / 'bin' / 'reglatch'), tmp)
                await bridge.request('select', {'pid': game.pid, 'starttime': process_start(game.pid)})
                for n in range(60):
                    attached = await bridge.request('debug_attach', {})
                    if not attached.get('ok'):
                        if n == 0:
                            return attached.get('error')
                        # a re-attach is refused when a thread was left traced by the last detach
                        raise AssertionError(f'attach {n + 1} failed: {attached.get("error")}')
                    await bridge.request('watch_set', {'slot': 0, 'address': f'0x{address:X}', 'length': 4,
                                                       'mode': 'write', 'max_hits': 2, 'seconds': 1})
                    await asyncio.sleep(0.05)
                    await bridge.request('debug_events', {})
                    await bridge.request('debug_detach', {})
                return None
            try:
                problem = asyncio.run(cycles())
                if problem:
                    self.skipTest(f'ptrace not permitted here: {problem}')
                self.assertEqual(traced_threads(game.pid), [])
                start = time.time()
                game.wait(timeout=30)
                self.assertLess(time.time() - start, 30)
            finally:
                if game.poll() is None:
                    game.kill()


if __name__ == '__main__':
    unittest.main()
