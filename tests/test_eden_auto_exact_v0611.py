"""Continuous Eden Exact job: real stop, resume, progress and session guards."""
import os
import threading
import time
import unittest
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps


class ContinuousExactTests(unittest.TestCase):
    def setUp(self):
        base = 0x700000000000
        backing_size = 4 * 256 * 1024 * 1024
        maps = parse_maps(f'{base:x}-{base + backing_size:x} rw-s 00000000 00:01 351 '
                          '/memfd:HostMemory (deleted)')
        self.entered = threading.Event()
        self.release = threading.Event()
        self.steps = []
        self.start_stamp = 'start1'
        self.service = EdenService(
            read_fn=lambda _pid, _addr, length: b'\xff' * length,
            maps_fn=lambda _pid: maps,
            processes_fn=lambda: [(123, self.start_stamp)],
            start_fn=lambda _pid: self.start_stamp)

        def fake_scan(pid, backing, session, end):
            self.steps.append((session['cursor'], end))
            if len(self.steps) == 1:
                self.entered.set()
                self.assertTrue(self.release.wait(3), 'synthetic scan gate timed out')
            session['cursor'] = end
            session['engine'] = 'synthetic memscan'
            session['scan_last_mib'] = (end - self.steps[-1][0]) / (1 << 20)

        self.service._scan_exact = fake_scan

    def tearDown(self):
        self.service.request('numeric-auto-stop', {})
        self.release.set()
        job = self.service.auto_exact
        if job:
            deadline = time.monotonic() + 4
            while job['running'] and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertFalse(job['running'], 'worker left running after test')

    def wait_finished(self):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            reply = self.service.request('numeric-auto-status', {})
            self.assertTrue(reply['ok'], reply)
            if not reply['result']['scan_auto_running']:
                return reply['result']
            time.sleep(0.005)
        self.fail('background Exact job did not terminate')

    def test_stop_during_memory_read_and_resume_without_new_first_scan(self):
        started = self.service.request('numeric-auto-start',
                                       {'kind': 'exact', 'width': 4, 'value': '858266'})
        self.assertTrue(started['ok'], started)
        self.assertTrue(started['result']['scan_auto_running'])
        self.assertTrue(self.entered.wait(2))
        # Stop must never wait for the lock held by a busy native reader.
        began = time.perf_counter()
        stopped = self.service.request('numeric-auto-stop', {})
        self.assertLess(time.perf_counter() - began, 0.15)
        self.assertTrue(stopped['result']['scan_auto_stopping'])
        self.release.set()
        state = self.wait_finished()
        self.assertTrue(state['scan_auto_stopped'])
        self.assertEqual(state['scan_cursor_mib'], 256)
        self.assertEqual(len(self.steps), 1)
        resumed = self.service.request('numeric-auto-resume', {})
        self.assertTrue(resumed['ok'], resumed)
        complete = self.wait_finished()
        self.assertFalse(complete['scan_auto_stopped'])
        self.assertEqual(complete['scan_cursor_mib'], 1024)
        self.assertFalse(complete['scan_more'])
        self.assertEqual(len(self.steps), 4)
        self.assertEqual([x[0] for x in self.steps],
                         [0, 256 << 20, 512 << 20, 768 << 20])

    def test_running_job_blocks_conflicting_ui_actions(self):
        reply = self.service.request('numeric-auto-start',
                                     {'kind': 'exact', 'width': 4, 'value': '450'})
        self.assertTrue(reply['ok'], reply)
        self.assertTrue(self.entered.wait(2))
        # These calls wait for the short bounded backend read, so release it
        # before verifying that they cannot corrupt the active session.
        self.release.set()
        while self.service.request('numeric-auto-status', {})['result']['scan_auto_running']:
            time.sleep(0.005)
        self.assertFalse(self.service.request('numeric-auto-resume', {})['ok'])
        self.assertFalse(self.service.request('numeric-auto-start',
                         {'kind': 'xor', 'width': 4, 'value': '5'})['ok'])


if __name__ == '__main__':
    unittest.main()
