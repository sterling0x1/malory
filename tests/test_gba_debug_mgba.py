"""GBA debugger backend against a REAL mGBA GDB stub (headless build of mGBA's own core).

Skipped unless the driver exists: set MALORY_MGBA_HEADLESS=/path/to/mgba_headless (build it with
tests/fixtures/gba/build_mgba_headless.sh) or place it at /tmp/malory-test-build/mgba/mgba_headless.
MALORY_REQUIRE_MGBA=1 turns a missing driver into a failure.

What this proves: the client speaks mGBA's actual stub correctly and the GBA test program's real
reads/writes/patches behave as the backend reports. What it does NOT prove: anything about the Qt
frontend, VBA-M, a Steam Deck, or games other than tests/fixtures/gba/rrp_test.gba."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from malory_gba_debug import GbaDebugger, build_ips  # noqa: E402

ROM = ROOT / 'tests' / 'fixtures' / 'gba' / 'rrp_test.gba'
HEADLESS = os.environ.get('MALORY_MGBA_HEADLESS') or '/tmp/malory-test-build/mgba/mgba_headless'
AVAILABLE = os.path.isfile(HEADLESS) and os.access(HEADLESS, os.X_OK)
if not AVAILABLE and os.environ.get('MALORY_REQUIRE_MGBA') == '1':
    raise RuntimeError('MALORY_REQUIRE_MGBA=1 but no headless mGBA driver was found')


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipUnless(AVAILABLE, 'headless mGBA driver not built (see tests/fixtures/gba/build_mgba_headless.sh)')
class RealMgbaTests(unittest.TestCase):
    behavior = 0
    rom_path = ROM

    def setUp(self):
        self.port = free_port()
        self.proc = subprocess.Popen([HEADLESS, str(self.rom_path), str(self.port), str(self.behavior)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self._stop)
        ready = self.proc.stdout.readline()
        self.assertIn('READY', ready, self.proc.stderr.read() if self.proc.poll() is not None else ready)
        self.dbg = GbaDebugger('mgba', port=self.port)
        self.addCleanup(self.dbg.close)

    def _stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()

    def ok(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def wait_trace(self, state, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            trace = self.ok('status')['trace']
            if trace['state'] == state:
                return trace
            time.sleep(0.02)
        self.fail(f"trace never reached {state}: {self.ok('status')['trace']['state']}")

    def money(self):
        data = self.ok('memory_read', address='0x02000100', length=4)['bytes']
        return int.from_bytes(bytes(data), 'little')

    def test_connect_registers_and_disassembly(self):
        self.ok('connect', port=self.port, resume=False)
        self.assertEqual(self.ok('status')['state'], 'stopped')
        rows = self.ok('disassemble', address='0x080000E8', count=3)['rows']
        self.assertEqual([r['text'] for r in rows], ['ldr r2, [r0]', 'sub r2, r2, #0xa', 'str r2, [r0]'])
        self.assertIn('pc', dict(self.ok('registers')['registers']))

    def test_write_watch_finds_the_real_store(self):
        self.ok('connect', port=self.port, resume=False)    # still at reset: the next change is the initial store
        self.ok('trace_start', address='0x02000100', mode='write', length=4, after_hit='pause')
        hit = self.wait_trace('hit')['hit']
        self.assertEqual(hit['mode'], 'watch')
        self.assertEqual(hit['data_address'], '0x02000100')
        # the very first change is the program's initial `str r1,[r0]` of 5000
        self.assertEqual((hit['access']['address'], hit['access']['confirmed']), ('0x080000D0', True))
        self.assertEqual(self.money(), 5000)

    def test_read_watch_counts_the_real_loads(self):
        self.ok('connect', port=self.port)
        self.ok('trace_start', address='0x02000100', mode='read', length=4, after_hit='continue', seconds=30)
        end = time.monotonic() + 5
        while time.monotonic() < end and (self.ok('status')['trace'].get('total') or 0) < 5:
            time.sleep(0.02)
        trace = self.ok('trace_stop')['trace']
        self.assertGreaterEqual(trace['total'], 5)
        pcs = {entry['pc']: entry for entry in trace['by_pc']}
        # the main loop's `ldr r2,[r0]` at 0x080000E8 and the Thumb routine's `ldr r2,[r0]` at 0x08000200
        self.assertIn('0x080000EC', pcs)
        self.assertEqual(pcs['0x080000EC']['access']['text'], 'ldr r2, [r0]')
        self.assertTrue(pcs['0x080000EC']['access']['confirmed'])
        self.assertIn('0x08000202', pcs)
        self.assertTrue(pcs['0x08000202']['thumb'])
        self.assertEqual(pcs['0x08000202']['access']['address'], '0x08000200')

    def test_thumb_write_is_resolved(self):
        self.ok('connect', port=self.port)
        self.ok('trace_start', address='0x02000104', mode='write', length=4, after_hit='pause')
        hit = self.wait_trace('hit')['hit']
        self.assertTrue(hit['thumb'])
        self.assertEqual((hit['pc'], hit['access']['address'], hit['access']['confirmed']),
                         ('0x08000206', '0x08000204', True))
        self.assertEqual(hit['access']['text'], 'str r2, [r0, #4]')

    def test_interrupt_pauses_a_running_game(self):
        self.ok('connect', port=self.port)
        time.sleep(0.2)
        self.assertEqual(self.ok('status')['state'], 'running')
        status = self.ok('pause')
        self.assertEqual((status['state'], status['stop_reason']), ('stopped', 'interrupt'))
        before = self.money()
        self.ok('continue')
        time.sleep(0.2)
        self.ok('pause')
        self.assertLess(self.money(), before)    # the program keeps subtracting

    def test_execution_breakpoint(self):
        self.ok('connect', port=self.port, resume=False)
        self.ok('break_set', address='0x080000E8')
        self.ok('continue')
        end = time.monotonic() + 5
        while time.monotonic() < end and self.ok('status')['state'] != 'stopped':
            time.sleep(0.02)
        status = self.ok('status')
        self.assertEqual((status['state'], status['stop_reason']), ('stopped', 'break'))
        self.assertIn(status['pc'], ('0x080000E8', '0x080000EC'))
        self.ok('break_clear', address='0x080000E8')

    def test_ram_code_patch_changes_what_the_game_does(self):
        self.ok('connect', port=self.port)
        self.ok('pause')
        self.ok('patch_apply', address='0x03000000', text='mov r6, #9')
        self.ok('continue')
        time.sleep(0.2)
        self.ok('pause')
        regs = dict(self.ok('registers')['registers'])
        self.assertTrue(regs['r6'].startswith('0x00000009'), regs['r6'])
        self.ok('patch_restore', address='0x03000000')
        self.ok('continue')
        time.sleep(0.2)
        self.ok('pause')
        self.assertTrue(dict(self.ok('registers')['registers'])['r6'].startswith('0x00000007'))

    def test_rom_patch_changes_what_the_game_does(self):
        self.ok('connect', port=self.port)
        self.ok('pause')
        self.ok('patch_apply', address='0x080000F0', text='mov r0, r0')   # remove the money store
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        first = self.money()
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        self.assertEqual(self.money(), first)
        self.ok('patch_restore', address='0x080000F0')
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        self.assertNotEqual(self.money(), first)

    def test_nop_shortcut_is_safe_in_arm_and_thumb_on_the_real_cpu(self):
        """Thumb `nop` from an assembler is BF00 (not valid on ARMv4T); the shortcut must use mov r8, r8."""
        self.ok('connect', port=self.port)
        self.ok('pause')
        counter = lambda: int.from_bytes(bytes(self.ok('memory_read', address='0x02000104', length=4)['bytes']), 'little')
        self.ok('patch_apply', address='0x08000204', thumb=True, nop=True, size=2, text='nop')   # Thumb: str r2,[r0,#4]
        self.assertEqual(bytes(self.ok('memory_read', address='0x08000204', length=2)['bytes']), bytes.fromhex('c046'))
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        stuck, money = counter(), self.money()
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        self.assertEqual(counter(), stuck)               # the store is gone ...
        self.assertNotEqual(self.money(), money)         # ... and the game is still running (no undefined-instruction crash)
        self.ok('patch_restore', address='0x08000204')
        self.ok('continue')
        time.sleep(0.15)
        self.ok('pause')
        self.assertNotEqual(counter(), stuck)

    def test_exported_ips_is_applied_by_mgba_on_load(self):
        self.ok('connect', port=self.port)
        self.ok('pause')
        self.ok('patch_apply', address='0x080000EC', text='sub r2, r2, #20')
        import base64
        ips = base64.b64decode(self.ok('patch_cheat')['ips'])
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(ROM, Path(tmp) / 'game.gba')
            (Path(tmp) / 'game.ips').write_bytes(ips)
            port = free_port()
            proc = subprocess.Popen([HEADLESS, str(Path(tmp) / 'game.gba'), str(port)], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True)
            try:
                self.assertIn('READY', proc.stdout.readline())
                other = GbaDebugger('mgba', port=port)
                self.assertTrue(other.request('connect', {'port': port, 'resume': False})['ok'])
                data = other.request('memory_read', {'address': '0x080000EC', 'length': 4})['result']['bytes']
                self.assertEqual(bytes(data), bytes(self.dbg._patches[0x080000EC]['patched']))
                other.close()
            finally:
                proc.terminate()
                proc.wait(5)
                proc.stdout.close()


@unittest.skipUnless(AVAILABLE, 'headless mGBA driver not built')
class RealMgbaAnyWriteTests(RealMgbaTests):
    """Same program with 'Break on all writes' (the stub then sends a bare S05 for writes)."""
    behavior = 2

    def test_write_watch_finds_the_real_store(self):
        self.ok('connect', port=self.port, resume=False)
        self.ok('trace_start', address='0x02000100', mode='write', length=4, after_hit='pause')
        hit = self.wait_trace('hit')['hit']
        self.assertEqual(hit['data_address'], '0x02000100')    # taken from the armed watch if the reply has none
        self.assertTrue(hit['access']['confirmed'])

    # the inherited tests above run again in this mode; only the write-watch reply format differs


if __name__ == '__main__':
    unittest.main()
