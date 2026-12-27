"""VBA-M native debugger: no GDB stub, so a fortified/loader-launched build cannot crash the game.

Real-core tests use the free-running headless driver (tests/fixtures/gba/vbam_headless.cpp, port 0). Point
MALORY_VBAM_FREE at it (default /tmp/malory-test-build/vbam223/vbam_free). They are skipped when the driver or
ptrace is unavailable; they are evidence for the core, NOT for a stock wxGTK build on a Steam Deck.
"""
import os
import socket
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from malory_gba_debug import vbam_build_state  # noqa: E402
from malory_vbam_native_debug import (CPSR_MODES, NativeDebugUnavailable, VbamDebugRouter,  # noqa: E402
                                          VbamNativeDebugger, locate_cpu_state)

ROM = ROOT / 'tests' / 'fixtures' / 'gba' / 'rrp_test.gba'
BUILD = Path('/tmp/malory-test-build/vbam223')
FREE = os.environ.get('MALORY_VBAM_FREE') or str(BUILD / 'vbam_free')
FORTIFIED = os.environ.get('MALORY_VBAM_FORTIFIED') or str(BUILD / 'vbam_fortified3')
HAVE_FREE = os.path.isfile(FREE) and os.access(FREE, os.X_OK)
LOADER = next((p for p in ('/lib64/ld-linux-x86-64.so.2', '/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
               if os.path.exists(p)), None)


def state_of(pid):
    with open(f'/proc/{pid}/stat') as handle:
        return handle.read().rsplit(')', 1)[1].split()[0]


def spawn(*argv):
    proc = subprocess.Popen(list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert 'READY' in proc.stdout.readline()
    time.sleep(0.3)
    return proc


class FakeMemory:
    """A tiny process image: map table neighbour holding a plausible register file plus decoys."""

    def __init__(self, files):
        self.base, self.size = 0x10000, 0x4000
        self.data = bytearray(self.size)
        self.files = files
        for at, words in files.items():
            struct.pack_into('<17I', self.data, at, *words)

    def read(self, _pid, address, length):
        at = address - self.base
        return bytes(self.data[at:at + length])


class SparseMemory:
    """A small synthetic register file inside an otherwise giant writable VBA-M VMA."""

    def __init__(self, address, words):
        self.address = address
        self.data = struct.pack('<17I', *words)
        self.read_sizes = []

    def read(self, _pid, address, length):
        self.read_sizes.append(length)
        result = bytearray(length)
        lo = max(self.address, address)
        hi = min(self.address + len(self.data), address + length)
        if lo < hi:
            result[lo - address:hi - address] = self.data[lo - self.address:hi - self.address]
        return bytes(result)


class Map:
    def __init__(self, start, end):
        self.start, self.end, self.perms, self.name = start, end, 'rw-p', ''
        self.size = end - start


def regs(pc, cpsr=0x5F):
    words = [0] * 17
    words[13], words[14], words[15], words[16] = 0x03007F00, 0x08000114, pc, cpsr
    return words


class LocateTests(unittest.TestCase):
    def test_unique_register_file_is_found(self):
        mem = FakeMemory({0x1000: regs(0x080000F8)})
        found = locate_cpu_state(1, [Map(mem.base, mem.base + mem.size)], mem.base + 0x100, mem.read)
        self.assertEqual(found, mem.base + 0x1000)

    def test_nothing_plausible_is_refused(self):
        mem = FakeMemory({})
        with self.assertRaises(NativeDebugUnavailable):
            locate_cpu_state(1, [Map(mem.base, mem.base + mem.size)], mem.base, mem.read)

    def test_two_static_lookalikes_are_refused_not_guessed(self):
        mem = FakeMemory({0x1000: regs(0x080000F8), 0x2000: regs(0x080000F8)})
        with self.assertRaises(NativeDebugUnavailable):
            locate_cpu_state(1, [Map(mem.base, mem.base + mem.size)], mem.base, mem.read, samples=2)

    def test_modes_are_the_arm7_modes(self):
        self.assertEqual(set(CPSR_MODES), {0x10, 0x11, 0x12, 0x13, 0x17, 0x1B, 0x1F})

    def test_registers_inside_large_writable_vma_are_not_skipped(self):
        table = 0x100000000
        at = table + 0x1000
        mem = SparseMemory(at, regs(0x08000100))
        # Real AppImage .bss / anonymous VMAs can exceed the old 64 MiB VMA limit.
        found = locate_cpu_state(1, [Map(table - 0x4000, table + (80 << 20))], table, mem.read,
                                 samples=2)
        self.assertEqual(found, at)
        self.assertTrue(all(size <= 0x40000 + 64 for size in mem.read_sizes))

    def test_registers_more_than_half_megabyte_from_map_are_found(self):
        table = 0x100000000
        at = table + (3 << 20)
        mem = SparseMemory(at, regs(0x08000100))
        found = locate_cpu_state(1, [Map(table - 0x1000, table + (4 << 20))], table, mem.read,
                                 samples=2)
        self.assertEqual(found, at)

    def test_registers_straddling_first_scan_edge_are_found(self):
        table = 0x100000000
        at = table + 0x80000 - 32
        mem = SparseMemory(at, regs(0x08000100))
        found = locate_cpu_state(1, [Map(table - 0x1000, table + 0x100000)], table, mem.read,
                                 samples=2)
        self.assertEqual(found, at)

    def test_far_register_candidates_remain_ambiguous_and_fail_closed(self):
        table = 0x100000000
        a, b = table + (2 << 20), table + (3 << 20)
        one = SparseMemory(a, regs(0x08000100))
        two = SparseMemory(b, regs(0x08000100))

        def read(pid, addr, size):
            x, y = bytearray(one.read(pid, addr, size)), two.read(pid, addr, size)
            for i, value in enumerate(y):
                if value:
                    x[i] = value
            return bytes(x)

        with self.assertRaises(NativeDebugUnavailable):
            locate_cpu_state(1, [Map(table - 0x1000, table + (4 << 20))], table, read, samples=2)

    def test_failed_connect_discovery_can_retry_without_gdb(self):
        dbg = VbamNativeDebugger()
        dbg.pid, dbg._started = 42, 'original-start'
        dbg.mapping = type('Mapping', (), {'pointer_slot': 0x10000})()
        dbg._state_note = 'No CPU state at initial Connect'
        with patch('malory_vbam_native_debug.start_time', return_value='original-start'), \
             patch('malory_vbam_native_debug.maps_for', return_value=[Map(0x10000, 0x20000)]), \
             patch('malory_vbam_native_debug.locate_cpu_state', return_value=0x18000) as locate:
            dbg._ensure_cpu_state()
        self.assertEqual(dbg.reg_address, 0x18000)
        self.assertEqual(dbg._state_note, '')
        locate.assert_called_once()

    def test_watch_hit_retains_registers_at_trap_time(self):
        dbg = VbamNativeDebugger()
        words = regs(0x08000108)
        words[0], words[8] = 0x02010460, 300
        dbg._trace = {'state': 'armed', 'address': '0x02010460',
                      'mode': 'write', 'length': 4, 'by_pc': {}}
        dbg._events.put({'tid': 123, 'regs': list(words), 'time': 0})
        with patch.object(dbg, '_find_access', return_value={
            'address': '0x08000100', 'text': 'str r8, [r0]', 'confirmed': True}):
            event = dbg._poll()
            record = dbg._hit_record(event)
        captured = dict(record['registers'])
        self.assertEqual(record['pc'], '0x08000104')
        self.assertIn('0x0000012C · 300', captured['r8'])
        self.assertIn('0x02010460', captured['r0'])
        words[8] = 900  # Live CPU state can change after the hardware event.
        self.assertIn('300', dict(record['registers'])['r8'])

    def test_stale_condition_flags_are_hidden_in_snapshot_and_live_format(self):
        dbg = VbamNativeDebugger()
        words = regs(0x08000108, cpsr=0xF000005F)  # deliberately stale NZCV flags
        parsed = dbg._regs_from(words, thumb=False)
        self.assertEqual(parsed['cpsr'] & 0xF0000000, 0)
        from malory_gba_debug import format_registers
        displayed = dict(dbg._flags_unavailable(format_registers(parsed)))
        self.assertIn('flags n/a', displayed['cpsr'])
        self.assertNotIn('NZCV', displayed['cpsr'])
        self.assertIn('ARM SYS', displayed['cpsr'])

        dbg._regs, dbg._stop_pc = parsed, parsed['pc']
        dbg._trace = {'state': 'armed', 'address': '0x02000100', 'mode': 'write', 'length': 4,
                      'by_pc': {}}
        with patch.object(dbg, '_find_access', return_value=None):
            hit = dbg._hit_record({'mode': 'write', 'address': 0x02000100})
        self.assertIn('flags n/a', dict(hit['registers'])['cpsr'])


@unittest.skipUnless(HAVE_FREE, 'free-running headless VBA-M not built')
class RealCoreTests(unittest.TestCase):
    def setUp(self):
        self.proc = spawn(FREE, str(ROM), '0')
        self.addCleanup(self._stop)
        self.dbg = VbamNativeDebugger()
        self.addCleanup(self.dbg.close)
        self.pid = self.proc.pid

    def _stop(self):
        self.proc.kill()
        self.proc.wait(5)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()

    def ok(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def connect(self):
        return self.ok('connect', pid=self.pid)

    def money(self):
        return int.from_bytes(bytes(self.ok('memory_read', address='0x02000100', length=4)['bytes']), 'little')

    def test_connect_reads_registers_code_and_memory_of_the_running_game(self):
        status = self.connect()
        self.assertTrue(status['capabilities']['native'])
        self.assertFalse(status['capabilities']['breakpoints'])
        regs_now = self.ok('registers')
        self.assertTrue(regs_now['pc'].startswith(('0x08', '0x03')))
        rows = self.ok('disassemble', address='0x080000E8', count=3)['rows']
        self.assertEqual([r['text'] for r in rows], ['ldr r2, [r0]', 'sub r2, r2, #0xa', 'str r2, [r0]'])
        self.assertNotEqual(state_of(self.pid), 'T')

    def test_live_registers_do_not_claim_to_know_condition_flags(self):
        self.connect()
        for _ in range(20):
            rows = dict(self.ok('registers')['registers'])
            self.assertIn('flags n/a', rows['cpsr'])
            self.assertNotRegex(rows['cpsr'], r'[NZCV-]{4} (?:Thumb|ARM)')

    def test_write_watch_attributes_the_guest_instruction_and_never_freezes_the_game(self):
        self.connect()
        self.ok('trace_start', address='0x02000100', length=4, mode='write', seconds=5, after_hit='continue')
        end = time.monotonic() + 3
        total = 0
        while time.monotonic() < end and total < 5:
            time.sleep(0.1)
            total = self.ok('status')['trace'].get('total', 0)
        trace = self.ok('status')['trace']
        self.assertGreaterEqual(trace['total'], 5, trace)
        entry = trace['by_pc'][0]
        self.assertEqual(entry['pc'], '0x080000F4')                 # guest PC, never a host RIP
        self.assertFalse(entry['thumb'])
        self.assertEqual(entry['access']['address'], '0x080000F0')
        self.assertEqual(entry['access']['text'], 'str r2, [r0]')
        self.assertTrue(entry['access']['confirmed'])
        self.assertIn('flags n/a', dict(entry['last']['registers'])['cpsr'])
        self.ok('trace_stop')
        self.assertEqual(self.ok('status')['trace']['state'], 'stopped')
        # Released cleanly: not left in a ptrace/group stop and the game still runs.
        time.sleep(0.2)
        self.assertNotEqual(state_of(self.pid), 'T')
        before = self.money()
        time.sleep(0.3)
        self.assertNotEqual(self.money(), before)
        self.assertIsNone(self.proc.poll())

    def tracer(self):
        with open(f'/proc/{self.pid}/status') as handle:
            return int(next(l for l in handle if l.startswith('TracerPid:')).split()[1])

    def test_repeated_arm_and_disarm_leaves_nothing_attached(self):
        self.connect()
        for round_ in range(25):
            self.ok('trace_start', address='0x02000100', length=4, mode='access' if round_ % 2 else 'write',
                    seconds=5, after_hit='continue')
            time.sleep(0.05)
            self.ok('trace_stop')
            self.assertEqual(self.tracer(), 0, round_)
            self.assertNotEqual(state_of(self.pid), 'T')
        before = self.money()
        time.sleep(0.3)
        self.assertNotEqual(self.money(), before)

    def test_disconnect_during_an_armed_watch_releases_the_process(self):
        self.connect()
        self.ok('trace_start', address='0x02000100', length=4, mode='write', seconds=60, after_hit='continue')
        time.sleep(0.2)
        self.ok('disconnect')
        self.assertEqual(self.tracer(), 0)
        self.assertNotEqual(state_of(self.pid), 'T')

    def test_pause_on_hit_keeps_the_first_hit_and_releases_the_game(self):
        self.connect()
        self.ok('trace_start', address='0x02000100', length=4, mode='write', seconds=5, after_hit='pause')
        end = time.monotonic() + 3
        while time.monotonic() < end and self.ok('status')['trace']['state'] == 'armed':
            time.sleep(0.05)
        trace = self.ok('status')['trace']
        self.assertEqual(trace['state'], 'hit')
        self.assertEqual(trace['hit']['pc'], '0x080000F4')
        time.sleep(0.2)
        self.assertNotEqual(state_of(self.pid), 'T')

    def test_patch_a_running_game_and_restore(self):
        self.connect()
        applied = self.ok('patch_apply', address='0x080000F0', nop=True, size=4, text='nop',
                          expected_hex='002080E5')
        self.assertTrue(applied['verified'])
        time.sleep(0.2)
        frozen = self.money()
        time.sleep(0.3)
        self.assertEqual(self.money(), frozen)                       # the store is gone
        self.ok('patch_restore', address='0x080000F0')
        time.sleep(0.2)
        before = self.money()
        time.sleep(0.3)
        self.assertNotEqual(self.money(), before)                    # and back

    def test_unsupported_things_are_refused_clearly_and_change_nothing(self):
        self.connect()
        for action, args in (('pause', {}), ('step', {}), ('break_set', {'address': '0x080000E8'}),
                             ('trace_start', {'address': '0x02000100', 'length': 4, 'mode': 'read'}),
                             ('trace_start', {'address': '0x02000101', 'length': 4, 'mode': 'write'}),
                             ('trace_start', {'address': '0x08000000', 'length': 4, 'mode': 'write'})):
            reply = self.dbg.request(action, args)
            self.assertFalse(reply['ok'], (action, reply))
        self.assertNotEqual(state_of(self.pid), 'T')
        self.assertEqual(self.ok('status')['trace']['state'], 'idle')

    def test_a_restarted_emulator_is_never_driven(self):
        self.connect()
        self.proc.kill()
        self.proc.wait(5)
        reply = self.dbg.request('memory_read', {'address': '0x02000100', 'length': 4})
        self.assertFalse(reply['ok'])


@unittest.skipUnless(HAVE_FREE, 'free-running headless VBA-M not built')
class RouterTests(unittest.TestCase):
    def test_default_is_native_and_gdb_is_never_used_unasked(self):
        proc = spawn(FREE, str(ROM), '0')
        router = VbamDebugRouter()
        try:
            reply = router.request('connect', {'pid': proc.pid, 'port': 55555, 'resume': True})
            self.assertTrue(reply['ok'], reply)
            self.assertEqual(reply['result']['mode'], 'native')
            self.assertEqual(router.request('status', {})['result']['mode'], 'native')
            self.assertFalse(router.request('connect', {'pid': proc.pid, 'mode': 'bogus'})['ok'])
        finally:
            router.close()
            proc.kill()
            proc.wait(5)


@unittest.skipUnless(os.path.isfile(FORTIFIED) and LOADER, 'fortified headless VBA-M or loader missing')
class LoaderLaunchedFortifiedTests(unittest.TestCase):
    """The AppImage/loader case: /proc/PID/exe is ld.so, which hid the fortified build from the old guard."""

    def start(self, via_loader):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        argv = ([LOADER] if via_loader else []) + [FORTIFIED, str(ROM), str(port)]
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.kill)
        self.assertIn('READY', proc.stdout.readline())
        time.sleep(0.3)
        return proc, port

    def test_build_state_sees_through_the_loader(self):
        direct, _ = self.start(False)
        loaded, _ = self.start(True)
        self.assertTrue(os.path.basename(os.readlink(f'/proc/{loaded.pid}/exe')).startswith('ld-'))
        self.assertEqual(vbam_build_state(direct.pid), 'fortified')
        self.assertEqual(vbam_build_state(loaded.pid), 'fortified')

    def test_gdb_mode_refuses_and_the_emulator_survives(self):
        loaded, port = self.start(True)
        router = VbamDebugRouter()
        reply = router.request('connect', {'pid': loaded.pid, 'port': port, 'mode': 'gdb'})
        router.close()
        self.assertFalse(reply['ok'])
        self.assertIn('_FORTIFY_SOURCE', reply['error'])
        time.sleep(0.3)
        self.assertIsNone(loaded.poll())

    def test_unreadable_build_is_unknown_and_refused(self):
        self.assertEqual(vbam_build_state(-1), 'unknown')
        self.assertEqual(vbam_build_state(None), 'unknown')


if __name__ == '__main__':
    unittest.main()
