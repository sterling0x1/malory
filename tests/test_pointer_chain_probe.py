"""Opt-in black-box check for the shipped Malory pointer scanner.

Run with MALORY_POINTER_PROBE=1; no real game is touched. The test compiles
and launches a process with a deliberately trivial module-rooted pointer.
"""
import json
import os
import select
import subprocess
import tempfile
import unittest


ROOT = os.path.dirname(os.path.dirname(__file__))


@unittest.skipUnless(os.environ.get('MALORY_POINTER_PROBE') == '1',
                     'opt-in black-box test of the shipped Go binary')
class ShippedPointerChainProbe(unittest.TestCase):
    def test_static_global_to_heap_hp_address(self):
        with tempfile.TemporaryDirectory(prefix='reroll-pointer-') as tmp:
            fixture = os.path.join(tmp, 'fixture')
            subprocess.run(['cc', '-O0', '-no-pie', '-o', fixture,
                            os.path.join(ROOT, 'tests', 'fixtures', 'pointer_chain_target.c')],
                           check=True, capture_output=True, text=True)
            target = subprocess.Popen([fixture], stdout=subprocess.PIPE, text=True)
            helper = subprocess.Popen([os.path.join(ROOT, 'bin', 'malory')],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, bufsize=1)
            try:
                value_address, module_slot = target.stdout.readline().strip().split()

                def send(command, args=None, timeout=80):
                    helper.stdin.write(json.dumps({'id': 7, 'action': command,
                                                   'args': args or {}}) + '\n')
                    helper.stdin.flush()
                    ready, _, _ = select.select([helper.stdout], [], [], timeout)
                    self.assertTrue(ready, f'Go helper timed out on {command}')
                    response = json.loads(helper.stdout.readline())
                    self.assertTrue(response['ok'], response)
                    return response.get('result')

                ping = send('ping')
                selected = send('select', {'pid': target.pid})
                direct = send('pointer_scan', {'address': value_address, 'max_offset': 4096,
                                               'limit': 100})
                chains = send('pointer_chain_scan', {'address': value_address,
                                                     'max_depth': 3,
                                                     'max_offset': 4096,
                                                     'budget_mb': 64})
                print('BINARY', ping.get('version'), 'SELECTED_PID', selected.get('pid'), flush=True)
                print('TARGET', value_address, 'MODULE_SLOT', module_slot, flush=True)
                print('ONE_LEVEL', {'hits': len(direct.get('matches', [])),
                                    'bytes_scanned': direct.get('bytes_scanned'),
                                    'truncated': direct.get('truncated')}, flush=True)
                print('CHAINS', {'hits': len(chains.get('chains', [])),
                                 'bytes_scanned': chains.get('bytes_scanned'),
                                 'truncated': chains.get('truncated'),
                                 'reason': chains.get('reason')}, flush=True)
                self.assertTrue(direct.get('matches'), 'shipped 1-level scanner missed trivial static pointer')
                self.assertTrue(chains.get('chains'), 'shipped chain scanner missed trivial static pointer')
            finally:
                helper.terminate()
                target.terminate()
                for proc in (helper, target):
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
                for proc in (helper, target):
                    if proc.stdin:
                        proc.stdin.close()
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()


if __name__ == '__main__':
    unittest.main()
