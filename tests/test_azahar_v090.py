"""Azahar (3DS) search engine + ARM11 debugger, against a process that reproduces
Azahar's host memory layout and a GDB server that replies like Azahar's stub."""
import ctypes
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import malory_azahar as A  # noqa: E402
from malory_azahar_gdb import AzaharDebugger, decode_arm, parse_registers  # noqa: E402
from azahar_fake_stub import FakeAzaharStub  # noqa: E402

CC = shutil.which('cc') or shutil.which('gcc')


def _build(tmp):
    """Build the fixture (named 'azahar' so process discovery finds it) and libraries."""
    fixture = os.path.join(tmp, 'azahar')
    subprocess.run([CC, '-O1', '-o', fixture, os.path.join(ROOT, 'tests/fixtures/azahar_fixture.c')], check=True)
    simd = os.path.join(ROOT, 'bin', 'azahar-scan.so')
    if not os.path.isfile(simd):
        simd = os.path.join(tmp, 'azahar-scan.so')
        subprocess.run([CC, '-O3', '-fPIC', '-shared', '-o', simd, os.path.join(ROOT, 'native/azahar_scan.c'), '-lm'], check=True)
    ref = os.path.join(tmp, 'azahar-scan-ref.so')
    subprocess.run([CC, '-O1', '-DAZ_NO_SIMD', '-fPIC', '-shared', '-o', ref,
                    os.path.join(ROOT, 'native/azahar_scan.c'), '-lm'], check=True)
    return fixture, simd, ref


class Fixture:
    def __init__(self, path):
        self.proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.proc.stdout.readline().strip() == 'ready'
        info = self.cmd('info').split()
        self.fcram, self.table, self.pid = int(info[1], 16), int(info[3], 16), int(info[5])

    def cmd(self, line):
        self.proc.stdin.write(line + '\n')
        self.proc.stdin.flush()
        return self.proc.stdout.readline().strip()

    def set(self, vaddr, width, value):
        return self.cmd(f'set {vaddr:x} {width} {value}')

    def get(self, vaddr, width):
        return int(self.cmd(f'get {vaddr:x} {width}'))

    def close(self):
        try:
            self.cmd('quit')
        except (BrokenPipeError, OSError):
            pass
        self.proc.wait(timeout=5)


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class AzaharEngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='rp-azahar-')
        cls.fixture_path, cls.simd, cls.ref = _build(cls.tmp)
        cls.fx = Fixture(cls.fixture_path)
        cls.svc = A.AzaharService(os.path.join(cls.tmp, 'scratch'), library=cls.simd)
        cls.svc._selected = cls.fx.pid  # other 'azahar' processes may exist on dev machines

    @classmethod
    def tearDownClass(cls):
        cls.svc.close()
        cls.fx.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def ok(self, action, args=None):
        reply = self.svc.request(action, args or {})
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_discovery_matches_layout(self):
        status = self.ok('diagnose')
        self.assertEqual(status['fcram'], f'0x{self.fx.fcram:X}')
        self.assertEqual(status['fcram_method'], 'glibc chunk header')
        self.assertEqual(status['page_table'], f'0x{self.fx.table:X}', 'true table, not the shifted linear-base twin')
        self.assertAlmostEqual(status['mapped_mib'], (0x40 + 0x100 + 0x800) * 4096 / (1 << 20), delta=0.06)
        self.assertLess(status['discovery_ms'], 3000)

    def test_exact_then_refine_with_guest_addresses(self):
        self.fx.set(0x08000100, 4, 1234)
        first = self.ok('first', {'type': 3, 'mode': 'exact', 'value': '1234'})
        self.assertEqual(first['scope'], 'game pages')
        self.assertIn('0x08000100', [r['address'] for r in first['rows']])
        self.fx.set(0x08000100, 4, 1500)
        nxt = self.ok('next', {'op': 'exact', 'value': '1500'})
        self.assertEqual(nxt['count'], 1)
        row = nxt['rows'][0]
        self.assertEqual((row['address'], row['value']), ('0x08000100', '1500'))
        self.assertIn('ms', nxt)

    def test_unknown_increased_decreased(self):
        self.fx.set(0x08000200, 2, 99)
        self.ok('first', {'type': 2, 'mode': 'unknown'})
        self.fx.set(0x08000200, 2, 98)
        self.ok('next', {'op': 'decreased'})
        self.fx.set(0x08000200, 2, 140)
        res = self.ok('next', {'op': 'increased-by', 'value': '42'})
        self.assertEqual([r['address'] for r in res['rows']], ['0x08000200'])
        self.assertEqual(res['rows'][0]['previous'], '140')

    def test_float_tolerance_and_linear_heap_byte(self):
        res = self.ok('first', {'type': 5, 'mode': 'exact', 'value': '12.5'})
        self.assertIn('0x08000300', [r['address'] for r in res['rows']])
        res = self.ok('first', {'type': 1, 'mode': 'exact', 'value': '7'})
        self.assertIn('0x14000010', [r['address'] for r in res['rows']], 'linear-heap mapping resolved')

    def test_edit_freeze_unfreeze(self):
        self.ok('edit', {'address': '0x08000100', 'type': 3, 'value': '777'})
        self.assertEqual(self.fx.get(0x08000100, 4), 777)
        self.ok('freeze', {'address': '0x08000100', 'type': 3, 'value': '999'})
        self.fx.set(0x08000100, 4, 5)
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x08000100, 4), 999)
        self.assertEqual(len(self.ok('freezes')['freezes']), 1)
        self.ok('unfreeze', {'address': '0x08000100'})
        self.fx.set(0x08000100, 4, 5)
        time.sleep(0.25)
        self.assertEqual(self.fx.get(0x08000100, 4), 5)

    def test_browser_reads_across_scattered_pages_and_guarded_write(self):
        # code pages 0x100 and 0x101 live 3 FCRAM pages apart
        self.fx.set(0x00100FFC, 4, 0x11223344)
        self.fx.set(0x00101000, 4, 0x55667788)
        res = self.ok('browser-read', {'address': '0x00100FF8', 'length': 16})
        self.assertEqual(bytes(res['bytes'][4:12]).hex(), '4433221188776655')
        self.assertEqual(res['region'], '3DS code')
        bad = self.svc.request('browser-write', {'address': '0x00101000', 'starttime': res['starttime'],
                                                 'expected_hex': '00000000', 'new_hex': '01020304'})
        self.assertFalse(bad['ok'])
        good = self.ok('browser-write', {'address': '0x00101000', 'starttime': res['starttime'], 'game': res['game'],
                                         'expected_hex': '88776655', 'new_hex': '01020304'})
        self.assertTrue(good['verified'])
        self.assertEqual(self.fx.get(0x00101000, 4), 0x04030201)
        unmapped = self.svc.request('browser-read', {'address': '0x00000000', 'length': 4})
        self.assertFalse(unmapped['ok'])

    def test_gateway_codes(self):
        self.fx.set(0x08000100, 4, 1000)
        code = self.ok('gateway', {'address': '0x08000100', 'type': 3})['code']
        self.assertEqual(code.splitlines()[1:], ['08000100 000003E8'])
        code = self.ok('gateway', {'address': '0x14000010', 'type': 1, 'value': '255'})['code']
        self.assertEqual(code.splitlines()[1:], ['D3000000 10000000', '24000010 000000FF', 'D2000000 00000000'])
        self.assertEqual(A.gateway_code(0x08000000, 4, (5).to_bytes(8, 'little')).splitlines()[1:],
                         ['08000000 00000005', '08000004 00000000'])

    def test_value_parsing(self):
        self.assertEqual(A.parse_value('-1', 3)[0], -1)
        # Steam Deck report: the DigitRoller sends zero-padded values.
        self.assertEqual(A.parse_value('0009953323', 3)[0], 9953323)
        self.assertEqual(A.parse_value('-0005', 3)[0], -5)
        self.assertEqual(A.parse_value('0x1F', 3)[0], 31)
        self.assertEqual(A.parse_value('0012.50', 5)[1], 12.5)
        self.assertEqual(A.encode_value('0000000255', 1), b'\xff')
        self.assertEqual(A.encode_value('-1', 2), b'\xff\xff')
        self.assertEqual(A.format_value(0xFFFF, 2), '65535', '16-bit shown unsigned')
        self.assertEqual(A.format_value(0xFFFFFFFF, 3), '-1', '32-bit shown signed')
        self.assertAlmostEqual(A.parse_value('12.5', 5)[2], 0.05)
        with self.assertRaises(ValueError):
            A.parse_value('300', 1)

    def test_simd_matches_reference_engine(self):
        """Differential fuzz: SIMD kernels must select exactly what the scalar reference does."""
        fast, ref = A._Native(self.simd).lib, A._Native(self.ref).lib
        svc = self.svc
        target = svc._discover()
        rev = svc._reverse_map(target, max_age=0)
        ops = list(A.OPS.values())
        rng = random.Random(1234)
        for type_id in A.TYPES:
            for trial in range(3):
                self.fx.cmd(f'random {rng.randrange(1 << 30)}')
                handles = [lib.az_scan_open(b'/tmp', self.fx.pid, target['fcram'], A.FCRAM_SIZE, type_id, rev[2]) for lib in (fast, ref)]
                unknown = trial != 0
                value = rng.choice([0, 1, 2, 3, 200])
                counts = [lib.az_scan_first(h, 1 if unknown else 0, value, float(value), 0.5) for lib, h in zip((fast, ref), handles)]
                self.assertEqual(counts[0], counts[1], (type_id, 'first'))
                for step in range(4):
                    self.fx.cmd(f'mutate {rng.randrange(1 << 30)}')
                    op = rng.choice(ops)
                    value = rng.choice([0, 1, 2, 3])
                    counts = [lib.az_scan_next(h, op, value, float(value), 0.5) for lib, h in zip((fast, ref), handles)]
                    self.assertEqual(counts[0], counts[1], (type_id, op, step))
                    n = min(counts[0], 64)
                    pages = []
                    for lib, h in zip((fast, ref), handles):
                        offs, old, cur = (ctypes.c_uint64 * 64)(), (ctypes.c_uint64 * 64)(), (ctypes.c_uint64 * 64)()
                        lib.az_scan_page(h, 0, n, offs, old, cur)
                        pages.append(list(offs[:n]))
                    self.assertEqual(pages[0], pages[1], (type_id, op, step))
                for lib, h in zip((fast, ref), handles):
                    lib.az_scan_close(h)

    def test_launchers_and_helpers_do_not_hide_the_emulator(self):
        """Steam Deck report: EmuDeck's azahar.sh / the AppImage runtime were picked instead
        of the emulator. Decoys start after the fixture, so they have newer PIDs."""
        script = os.path.join(self.tmp, 'azahar.sh')
        with open(script, 'w') as handle:
            handle.write('#!/bin/bash\nsleep 30\n')
        os.chmod(script, 0o755)
        appimage = os.path.join(self.tmp, 'azahar.AppImage')
        bare = os.path.join(self.tmp, 'azahar-qt')
        sleeper = shutil.which('sleep')
        shutil.copy(sleeper, appimage)
        shutil.copy(sleeper, bare)
        decoys = [subprocess.Popen([script]), subprocess.Popen([appimage, '30']), subprocess.Popen([bare, '30'])]
        try:
            time.sleep(0.3)
            found = {p['pid']: p for p in A.find_emulators()}
            self.assertEqual(found[decoys[0].pid]['kind'], 'helper', 'launcher script')
            self.assertEqual(found[decoys[1].pid]['kind'], 'helper', 'AppImage runtime')
            self.assertEqual((found[decoys[2].pid]['kind'], found[decoys[2].pid]['has_ram']), ('azahar', False))
            self.assertTrue(found[self.fx.pid]['has_ram'])
            fresh = A.AzaharService(os.path.join(self.tmp, 'scratch2'), library=self.simd)
            try:
                status = fresh.request('status', {'force': True})
                self.assertTrue(status['ok'], status)
                self.assertEqual(status['result']['pid'], self.fx.pid)
                hinted = fresh.request('status', {'force': True, 'hint': self.fx.pid})
                self.assertEqual(hinted['result']['pid'], self.fx.pid)
                fresh.request('select-process', {'pid': decoys[2].pid})
                bad = fresh.request('status', {'force': True})
                self.assertFalse(bad['ok'])
                self.assertIn(f'PID {decoys[2].pid}', bad['error'], 'error names what was checked')
                self.assertIn('azahar.sh', bad['error'])
            finally:
                fresh.close()
        finally:
            for d in decoys:
                d.kill()
                d.wait()

    def test_scan_invalidated_when_emulator_restarts(self):
        self.ok('first', {'type': 3, 'mode': 'exact', 'value': '1'})
        self.svc._scan_info['starttime'] = 'stale'
        reply = self.svc.request('next', {'op': 'changed'})
        self.assertFalse(reply['ok'])
        self.assertIn('restarted', reply['error'])


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class AzaharDebuggerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='rp-azdbg-')
        path, simd, _ = _build(self.tmp)
        self.fx = Fixture(path)
        self.svc = A.AzaharService(os.path.join(self.tmp, 'scratch'), library=simd)
        self.svc._selected = self.fx.pid
        self.stub = FakeAzaharStub()
        code = (0xE3A00001).to_bytes(4, 'little') + (0xE5801000).to_bytes(4, 'little') + (0xE12FFF1E).to_bytes(4, 'little')
        self.stub.write(0x00100000, code)
        self.fx.set(0x00100004, 4, 0xE5801000)   # str r1, [r0]
        self.fx.set(0x00100008, 4, 0xE12FFF1E)   # bx lr
        self.dbg = AzaharDebugger(self.svc, port=self.stub.port)

    def tearDown(self):
        self.dbg.close()
        self.stub.close()
        self.svc.close()
        self.fx.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ok(self, action, args=None):
        reply = self.dbg.request(action, args or {})
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def wait_stub(self, predicate, timeout=2):
        end = time.time() + timeout
        while time.time() < end and not predicate():
            time.sleep(0.01)
        self.assertTrue(predicate(), 'fake stub state not reached')

    def wait_for(self, predicate, timeout=3):
        end = time.time() + timeout
        while time.time() < end:
            status = self.ok('status')
            if predicate(status):
                return status
            time.sleep(0.05)
        self.fail('condition not reached: ' + repr(status))

    def test_connect_selects_app_and_resumes(self):
        status = self.ok('connect')
        self.assertEqual(status['state'], 'running')
        self.assertIn('?', self.stub.log)
        self.wait_stub(lambda: self.stub.running)
        self.assertEqual(self.stub.log[-1], 'c', 'Azahar pauses on attach; Malory resumes the game')

    def test_watch_write_hit_registers_and_disassembly(self):
        self.ok('connect')
        self.stub.regs[0], self.stub.regs[1] = 0x08000100, 42
        status = self.ok('trace_start', {'address': '0x08000100', 'length': 4, 'mode': 'write'})
        self.assertEqual(status['trace']['state'], 'armed')
        self.assertIn('Z2,8000100,4', self.stub.log)
        self.wait_stub(lambda: self.stub.running)
        self.assertTrue(self.stub.fire_watch(0x08000100, pc=0x00100008))
        status = self.wait_for(lambda s: s['trace']['state'] == 'hit')
        hit = status['trace']['hit']
        self.assertEqual((hit['pc'], hit['data_address'], hit['mode']), ('0x00100008', '0x08000100', 'watch'))
        regs = dict(hit['registers'])
        self.assertTrue(regs['r1'].startswith('0x0000002A · 42'))
        self.assertIn('ARM USR', regs['cpsr'])
        self.assertIn('z2,8000100,4', self.stub.log, 'watchpoint removed after the hit')
        code = self.ok('disassemble', {'address': 'PC', 'before': 2, 'count': 3})
        texts = [r['text'] for r in code['rows']]
        self.assertEqual(texts[:3], ['mov r0, #1', 'str r1, [r0]', 'bx lr'])

    def test_keep_playing_resumes_instantly_and_counts_instructions(self):
        self.ok('connect')
        status = self.ok('trace_start', {'address': '0x08000100', 'length': 4, 'mode': 'write', 'after_hit': 'continue'})
        self.assertEqual(status['trace']['after_hit'], 'continue')
        for pc in (0x00100008, 0x00100008, 0x00100020):
            self.wait_stub(lambda: self.stub.running)
            started = time.monotonic()
            self.assertTrue(self.stub.fire_watch(0x08000100, pc=pc))
            # The watcher thread (not a UI poll) must resume the game.
            self.wait_stub(lambda: self.stub.running, timeout=1)
            self.assertLess(time.monotonic() - started, 0.5, 'game resumed without waiting for the UI')
        status = self.wait_for(lambda s: s['trace'].get('total') == 3)
        trace = status['trace']
        self.assertEqual(trace['state'], 'armed', 'watchpoint stays armed in keep-playing mode')
        self.assertEqual([(r['pc'], r['count']) for r in trace['by_pc']], [('0x00100008', 2), ('0x00100020', 1)])
        self.assertIn(('2', 0x08000100, 4), self.stub.watch, 'Z2 still set')
        self.assertEqual(status['state'], 'running')
        stopped = self.ok('trace_stop')
        self.assertEqual((stopped['trace']['state'], stopped['trace']['total']), ('stopped', 3), 'summary kept after Stop')
        self.assertEqual(len(stopped['trace']['by_pc']), 2)
        self.assertNotIn(('2', 0x08000100, 4), self.stub.watch)

    def test_keep_playing_stops_at_hit_limit(self):
        self.ok('connect')
        self.dbg.MAX_CONTINUOUS_HITS = 2
        self.ok('trace_start', {'address': '0x08000100', 'length': 4, 'mode': 'write', 'after_hit': 'continue'})
        for _ in range(2):
            self.wait_stub(lambda: self.stub.running)
            self.stub.fire_watch(0x08000100)
            self.wait_stub(lambda: self.stub.running, timeout=1)
        status = self.wait_for(lambda s: s['trace']['state'] == 'limit')
        self.assertEqual(status['state'], 'running')

    def test_trace_timeout_resumes_game(self):
        self.ok('connect')
        self.ok('trace_start', {'address': '0x08000100', 'length': 2, 'mode': 'read'})
        self.dbg._trace['started'] -= 120
        status = self.ok('status')
        self.assertEqual(status['trace']['state'], 'timed_out')
        self.assertEqual(status['state'], 'running')
        self.assertIn('z3,8000100,2', self.stub.log)

    def test_patch_preview_apply_restore(self):
        self.ok('connect')
        prev = self.ok('patch_preview', {'address': '0x00100000', 'mode': 'asm', 'text': 'mov r0, #99'})
        self.assertEqual((prev['before'], prev['after']), ('mov r0, #1', 'mov r0, #0x63'))
        applied = self.ok('patch_apply', {'address': '0x00100000', 'mode': 'asm', 'text': 'mov r0, #99',
                                          'expected_hex': prev['before_hex']})
        self.assertTrue(applied['verified'])
        self.assertEqual(self.stub.read(0x00100000, 4).hex(), '6300a0e3')
        self.assertEqual(applied['state'], 'running', 'game resumed after patching')
        # Re-preview and replace an already applied patch, retaining the true
        # original bytes for Restore and for guarded saved cheats.
        changed = self.ok('patch_preview', {'address': '0x00100000', 'mode': 'asm', 'text': 'mov r0, #42'})
        self.assertEqual(changed['before_hex'], '0100A0E3')
        again = self.ok('patch_apply', {'address': '0x00100000', 'mode': 'asm', 'text': 'mov r0, #42',
                                        'expected_hex': changed['before_hex']})
        self.assertTrue(again['verified'])
        self.assertEqual(self.stub.read(0x00100000, 4).hex(), '2a00a0e3')
        self.ok('patch_restore', {'address': '0x00100000'})
        self.assertEqual(self.stub.read(0x00100000, 4).hex(), '0100a0e3')
        hexed = self.ok('patch_preview', {'address': '0x00100000', 'mode': 'hex', 'text': 'E1A00000'})
        self.assertEqual(hexed['after'], 'mov r0, r0', 'E1A00000 is the canonical ARM NOP')

    def test_pause_step_registers(self):
        self.ok('connect')
        self.ok('pause')
        self.assertIn('^C', self.stub.log)
        regs = self.ok('registers')
        self.assertEqual(regs['pc'], '0x00100000')
        self.ok('step')
        self.assertEqual(self.ok('registers')['pc'], '0x00100004')
        self.ok('continue')
        self.assertEqual(self.ok('disconnect')['connected'], False)
        self.assertIn('D', self.stub.log)

    def test_breakpoint_pauses_and_continue_steps_off_it(self):
        self.ok('connect')
        status = self.ok('break_set', {'address': '0x00100004'})
        self.assertEqual(status['breakpoints'], ['0x00100004'])
        self.assertIn('Z0,100004,4', self.stub.log)
        self.assertEqual(status['state'], 'running', 'setting a breakpoint does not leave the game paused')
        self.wait_stub(lambda: self.stub.running)
        self.assertTrue(self.stub.fire_break(0x00100004))
        status = self.wait_for(lambda s: s['state'] == 'stopped')
        self.assertEqual((status['pc'], status['break_hit']), ('0x00100004', '0x00100004'))
        self.ok('continue')
        self.wait_stub(lambda: self.stub.running)
        self.assertEqual(self.stub.log[-4:], ['z0,100004,4', 's', 'Z0,100004,4', 'c'],
                         'lift, step, re-arm, continue (else it stops on the same breakpoint)')
        status = self.ok('break_clear', {'address': '0x00100004'})
        self.assertEqual(status['breakpoints'], [])
        self.assertFalse(self.stub.breaks)

    def test_breakpoint_during_a_watch_is_not_a_watch_hit(self):
        self.ok('connect')
        self.ok('break_set', {'address': '0x00100004'})
        self.ok('trace_start', {'address': '0x08000100', 'length': 4, 'mode': 'write', 'after_hit': 'continue'})
        self.wait_stub(lambda: self.stub.running)
        self.stub.fire_break(0x00100004)
        status = self.wait_for(lambda s: s['state'] == 'stopped')
        self.assertEqual(status['trace']['total'], 0)
        self.assertEqual(status['break_hit'], '0x00100004')

    def test_no_stub_gives_actionable_error(self):
        dbg = AzaharDebugger(self.svc, port=1)
        reply = dbg.request('connect', {})
        self.assertFalse(reply['ok'])
        self.assertIn('Enable GDB stub', reply['error'])

    def test_parse_registers_layout(self):
        packet = ''.join(i.to_bytes(4, 'little').hex() for i in range(16)) + (0x30).to_bytes(4, 'little').hex() + '00' * 136
        regs = parse_registers(packet)
        self.assertEqual((regs['r3'], regs['pc'], regs['cpsr']), (3, 15, 0x30))
        self.assertEqual(decode_arm(bytes.fromhex('7047'), 0x100, thumb=True)[0]['text'], 'bx lr')


if __name__ == '__main__':
    unittest.main()
