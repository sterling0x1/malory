"""melonDS Native connect must not wait for the CPU-register memory scan, and must never repeat it."""
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import malory_melonds_native_debug as native  # noqa: E402
from malory_gba_debug import GbaDebugError  # noqa: E402
from malory_melonds_native_debug import MelonNativeDebugger, find_cpu_blocks  # noqa: E402

BASE = 0x100000


def image():
    data = bytearray(0x20000)

    def put(at, num, r15, cpsr):
        struct.pack_into('<Q', data, at - 28 - 8, 0x555500001000 + num * 0x100)     # vtable pointer before Num
        struct.pack_into('<I', data, at - 28, num)
        struct.pack_into('<I', data, at + 4 * 13, 0x02000800)       # SP
        struct.pack_into('<I', data, at + 4 * 15, r15)
        struct.pack_into('<I', data, at + 4 * 16, cpsr)
    put(0x4000, 0, 0x02000100, 0x1F)
    put(0x9000, 1, 0x02000200, 0x1F)
    return data


class Fake:
    def __init__(self, gate=None):
        self.image = image()
        self.reads = 0
        self.gate = gate
        self.rows = [type('M', (), {'start': BASE, 'end': BASE + len(self.image), 'perms': 'rw-p', 'name': '[heap]'})()]

    def read(self, pid, address, length):
        self.reads += 1
        if self.gate is not None:
            self.gate.wait(5)
        return bytes(self.image[address - BASE:address - BASE + length])


def debugger(cpu, fake):
    dbg = MelonNativeDebugger(cpu, read_fn=fake.read)
    return dbg


class Locate(unittest.TestCase):
    def setUp(self):
        native._LOCATED.clear()
        self.patches = [patch.object(native, 'start_time', lambda pid: 7)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for thread in threading.enumerate():          # a search left running by one test must not leak into the next
            if thread.name == 'melonds-locate':
                thread.join(5)
        for p in self.patches:
            p.stop()
        native._LOCATED.clear()

    def connect(self, dbg, fake):
        with patch.object(native, 'maps_for', lambda pid: fake.rows), patch.object(dbg, '_locate_instance', lambda: None):
            return dbg._do_connect({'pid': 4242})

    def test_connect_returns_before_the_scan_finishes_and_reports_progress(self):
        gate = threading.Event()
        fake = Fake(gate)
        dbg = debugger('arm9', fake)
        with patch.object(native, 'maps_for', lambda pid: fake.rows), patch.object(dbg, '_locate_instance', lambda: None):
            started = time.monotonic()
            status = dbg._do_connect({'pid': 4242})
            self.assertLess(time.monotonic() - started, 1.0, 'connect did not wait for the scan')
            self.assertTrue(status['connected'])
            self.assertIn('locating', dbg._status())
            gate.set()
            self.assertTrue(dbg._ready.wait(5))
            self.assertEqual(dbg._native_block(), BASE + 0x4000)
            self.assertNotIn('locating', dbg._status())

    def test_a_request_that_needs_registers_waits_for_the_scan_then_succeeds(self):
        gate = threading.Event()
        fake = Fake(gate)
        dbg = debugger('arm7', fake)
        with patch.object(native, 'maps_for', lambda pid: fake.rows), patch.object(dbg, '_locate_instance', lambda: None):
            dbg._do_connect({'pid': 4242})
            threading.Timer(0.2, gate.set).start()
            self.assertEqual(dbg._native_block(), BASE + 0x9000)

    def test_a_slow_scan_gives_a_clear_retry_message_not_a_hang(self):
        fake = Fake(threading.Event())              # never released during the call
        dbg = debugger('arm9', fake)
        dbg._wait_seconds = 0.1
        with patch.object(native, 'maps_for', lambda pid: fake.rows), patch.object(dbg, '_locate_instance', lambda: None):
            dbg._do_connect({'pid': 4242})
            with self.assertRaises(GbaDebugError) as caught:
                dbg._native_block()
            self.assertIn('Still locating', str(caught.exception))
            fake.gate.set()
            self.assertTrue(dbg._ready.wait(5))

    def test_the_other_cpu_and_a_reconnect_reuse_one_scan(self):
        fake = Fake()
        calls = {'n': 0}
        real = native.find_cpu_blocks

        def counting(*args, **kwargs):
            calls['n'] += 1
            return real(*args, **kwargs)
        nine, seven = debugger('arm9', fake), debugger('arm7', fake)
        with patch.object(native, 'find_cpu_blocks', counting):
            self.connect(nine, fake)
            self.assertTrue(nine._ready.wait(5))
            self.connect(seven, fake)
            self.assertTrue(seven._ready.wait(5))
            nine._do_disconnect({})
            self.connect(nine, fake)
            self.assertTrue(nine._ready.wait(5))
        self.assertEqual(calls['n'], 1, 'one memory scan for both CPUs and for the reconnect')
        self.assertEqual((nine._native_block(), seven._native_block()), (BASE + 0x4000, BASE + 0x9000))

    def test_executable_mappings_are_not_scanned(self):
        fake = Fake()
        fake.rows.append(type('M', (), {'start': 0x900000, 'end': 0x900000 + 0x400000, 'perms': 'rwxp', 'name': ''})())
        seen = []

        def read(pid, address, length):
            seen.append(address)
            return fake.read(pid, address, length)
        with patch.object(native, 'maps_for', lambda pid: fake.rows):
            find_cpu_blocks(1, read)
        self.assertTrue(seen, 'the heap was scanned')
        self.assertFalse(any(a >= 0x900000 for a in seen), 'the JIT code cache (rwx) is skipped')

    def test_disconnect_never_leaves_a_waiter_hanging(self):
        fake = Fake(threading.Event())
        dbg = debugger('arm9', fake)
        with patch.object(native, 'maps_for', lambda pid: fake.rows), patch.object(dbg, '_locate_instance', lambda: None):
            dbg._do_connect({'pid': 4242})
            dbg._do_disconnect({})
            self.assertTrue(dbg._ready.is_set())
            fake.gate.set()
            for thread in threading.enumerate():
                if thread.name == 'melonds-locate':
                    thread.join(5)


if __name__ == '__main__':
    unittest.main()
