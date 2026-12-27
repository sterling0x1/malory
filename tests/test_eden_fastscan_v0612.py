"""Isolated v0.6.12 native Eden scanner: exact matches, stop/resume and sparse RAM."""
import os
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps
from malory_eden_fastscan import EdenFastScan

BIN = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'bin', 'eden-fastscan')
MIB = 1 << 20


@unittest.skipUnless(os.path.isfile(BIN) and os.access(BIN, os.X_OK), 'fast scanner binary unavailable')
class FastScanTests(unittest.TestCase):
    def setUp(self):
        self.fd = os.memfd_create('HostMemory', os.MFD_CLOEXEC)
        self.size = 264 * MIB
        os.ftruncate(self.fd, self.size)
        self.engine = EdenFastScan(BIN)

    def tearDown(self):
        os.close(self.fd)

    def test_sparse_and_parallel_scan_with_two_windows(self):
        # Both sides of an internal 256-MiB progress boundary must be scanned.
        for offset in (16, 4*MIB-4, 256*MIB+8, self.size-4):
            os.pwrite(self.fd, struct.pack('<I', 0x12345678), offset)
        # Same bytes at an unaligned position must NOT become a candidate.
        os.pwrite(self.fd, struct.pack('<I', 0x12345678), 101)
        reports = list(self.engine.scan(self.fd, 0, self.size, 4, 0x12345678,
                                        40000, threading.Event()))
        self.assertEqual(len(reports), 2)
        self.assertEqual([item['processed'] for item in reports], [256*MIB, 8*MIB])
        found = [hit for item in reports for hit in item['offsets']]
        self.assertEqual(found, [16, 4*MIB-4, 256*MIB+8, self.size-4])
        self.assertTrue(reports[0]['skipped_bytes'] > 200*MIB)
        self.assertTrue(all(1 <= item['workers'] <= 4 for item in reports))

    def test_widths_and_zero_holes(self):
        for width, value in ((1, 0x71), (2, 0x7788), (4, 0x12345678),
                             (8, 0x12345678ABCDEF01)):
            with self.subTest(width=width):
                at = 12*MIB + width * 8
                os.pwrite(self.fd, value.to_bytes(width, 'little'), at)
                found = [x for batch in self.engine.scan(self.fd, 8*MIB, 8*MIB, width,
                          value, 40000, threading.Event()) for x in batch['offsets']]
                self.assertIn(at, found)
                # Reset so one type's bytes can't produce accidental matches.
                os.pwrite(self.fd, b'\0' * width, at)
        reports = list(self.engine.scan(self.fd, 128*MIB, 8*MIB, 4, 0, 40000,
                                        threading.Event()))
        self.assertEqual(len(reports[0]['offsets']), 40000)
        self.assertEqual(reports[0]['skipped_bytes'], 0)

    def test_cancel_then_resume_from_completed_boundary(self):
        os.pwrite(self.fd, (13579).to_bytes(4, 'little'), 256*MIB+16)
        stopped = threading.Event()
        received = []
        for item in self.engine.scan(self.fd, 0, self.size, 4, 13579, 40000, stopped):
            received.append(item)
            stopped.set()
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]['processed'], 256*MIB)
        resumed = list(self.engine.scan(self.fd, 256*MIB, 8*MIB, 4, 13579,
                                        40000, threading.Event()))
        self.assertEqual(resumed[0]['offsets'], [256*MIB+16])

    def test_full_eight_gib_sparse_range_and_final_window(self):
        eight_gib = 8 * 1024 * MIB
        os.ftruncate(self.fd, eight_gib)
        targets = [5*1024*MIB+20, eight_gib-4]
        for at in targets:
            os.pwrite(self.fd, (0x9ABCDEFA).to_bytes(4, 'little'), at)
        reports = list(self.engine.scan(self.fd, 0, eight_gib, 4, 0x9ABCDEFA,
                                        40000, threading.Event()))
        self.assertEqual(len(reports), 32)
        self.assertEqual(sum(item['processed'] for item in reports), eight_gib)
        self.assertEqual([hit for item in reports for hit in item['offsets']], targets)

    def test_service_auto_exact_keeps_result_session(self):
        os.pwrite(self.fd, (19751).to_bytes(4, 'little'), 8*MIB + 32)
        os.pwrite(self.fd, (19751).to_bytes(4, 'little'), 260*MIB + 36)
        st = os.fstat(self.fd)
        device = f'{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}'
        fake_base = 0x700000000000
        maps = parse_maps(f'{fake_base:x}-{fake_base+self.size:x} rw-s 00000000 '
                          f'{device} {st.st_ino} /memfd:HostMemory (deleted)')
        service = EdenService(maps_fn=lambda _: maps,
                              processes_fn=lambda: [(os.getpid(), 'start')],
                              start_fn=lambda _: 'start')
        reply = service.request('numeric-auto-start', {'width': 4, 'value': '19751'})
        self.assertTrue(reply['ok'], reply)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = service.request('numeric-auto-status', {})
            self.assertTrue(status['ok'], status)
            if not status['result']['scan_auto_running']:
                break
            time.sleep(.005)
        result = status['result']
        self.assertFalse(result['scan_auto_running'])
        self.assertFalse(result['scan_auto_error'], result)
        self.assertEqual(result['scan_cursor_mib'], 264)
        self.assertEqual(result['scan_count'], 2)
        self.assertTrue(result['scan_engine'].startswith('native fast'), result)
        self.assertEqual(result['scan_native_read_mib'] + result['scan_native_skip_mib'], 264)

    def test_service_status_responsive_during_native_scan_and_stop_resume(self):
        st = os.fstat(self.fd)
        device = f'{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}'
        fake_base = 0x700000000000
        maps = parse_maps(f'{fake_base:x}-{fake_base+self.size:x} rw-s 00000000 '
                          f'{device} {st.st_ino} /memfd:HostMemory (deleted)')
        service = EdenService(maps_fn=lambda _: maps,
                              processes_fn=lambda: [(os.getpid(), 'start')],
                              start_fn=lambda _: 'start')
        paused, resume = threading.Event(), threading.Event()

        class SlowNative:
            available = True

            def scan(self, fd, offset, length, width, value, capacity, stop):
                if offset == 0:
                    yield {'processed': 256*MIB, 'offsets': [8*MIB+32],
                           'elapsed_ms': 10., 'workers': 2, 'avx2': True,
                           'read_bytes': 4*MIB, 'skipped_bytes': 252*MIB}
                    paused.set()
                    resume.wait(3)
                    if stop.is_set():
                        return
                    offset = 256*MIB
                yield {'processed': self_size-offset, 'offsets': [260*MIB+36],
                       'elapsed_ms': 5., 'workers': 2, 'avx2': True,
                       'read_bytes': self_size-offset, 'skipped_bytes': 0}

        self_size = self.size
        service.fast_exact = SlowNative()
        self.assertTrue(service.request('numeric-auto-start',
                        {'width': 4, 'value': '19751'})['ok'])
        self.assertTrue(paused.wait(2))
        start = time.perf_counter()
        state = service.request('numeric-auto-status', {})['result']
        self.assertLess(time.perf_counter()-start, 0.15)
        self.assertEqual(state['scan_cursor_mib'], 256)
        self.assertTrue(service.request('numeric-auto-stop', {})['ok'])
        resume.set()
        deadline = time.monotonic()+3
        while service.auto_exact['running'] and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertFalse(service.auto_exact['running'])
        self.assertEqual(service.numeric['cursor'], 256*MIB)
        self.assertTrue(service.request('numeric-auto-resume', {})['ok'])
        deadline = time.monotonic()+3
        while service.auto_exact['running'] and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertFalse(service.auto_exact['running'])
        self.assertEqual(service.numeric['cursor'], self.size)
        self.assertEqual(len(service.numeric['candidates']), 2)


if __name__ == '__main__':
    unittest.main()
