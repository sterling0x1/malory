"""PS2 / stock PCSX2: PINE, EE RAM + register location, scanning and the self-hosted GDB server (v0.10.0).

Runs against tests/fixtures/ps2/fake_pcsx2.c, a lab model (NOT PCSX2) of the PINE server, the cpuRegs layout and
an EE interpreter that advances pc before fetching, like PCSX2's execI(). Real ptrace and debug registers are used,
so the tests skip where the kernel refuses them.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_pine as pine                       # noqa: E402
import malory_pcsx2 as ps2                       # noqa: E402
from malory_mips import decode_mips, mem_access, effective_address  # noqa: E402
from malory_pcsx2_debug import Ps2Debugger     # noqa: E402
from malory_target_core import GUEST_KEYS, SPECS, TargetRegistry  # noqa: E402

SOURCE = os.path.join(ROOT, 'tests', 'fixtures', 'ps2', 'fake_pcsx2.c')
_BUILD = {}


def build():
    if 'path' in _BUILD:
        return _BUILD['path']
    compiler = shutil.which('cc') or shutil.which('gcc')
    if not compiler:
        _BUILD['path'] = None
        return None
    folder = tempfile.mkdtemp(prefix='rp-ps2-')
    path = os.path.join(folder, 'pcsx2-qt')          # the scanner finds PCSX2 by executable name
    result = subprocess.run([compiler, '-O1', '-pthread', '-o', path, SOURCE], capture_output=True)
    _BUILD['path'] = path if result.returncode == 0 else None
    return _BUILD['path']


def wait_for(check, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def tracer_pid(pid):
    with open(f'/proc/{pid}/status') as stream:
        for line in stream:
            if line.startswith('TracerPid:'):
                return int(line.split()[1])
    return -1


class FakePcsx2:
    def __init__(self, recompiler=False, **flags):
        path = build()
        if not path:
            raise unittest.SkipTest('no C compiler for the PCSX2 lab model')
        self.run_dir = tempfile.mkdtemp(prefix='rp-xdg-')
        env = dict(os.environ, XDG_RUNTIME_DIR=self.run_dir, FAKE_RECOMPILER='1' if recompiler else '0',
                   **{f'FAKE_{k.upper()}': '1' for k, v in flags.items() if v})
        self.proc = subprocess.Popen([path], stdout=subprocess.PIPE, text=True, env=env)
        line = self.proc.stdout.readline().split()
        self.main, self.fast, self.regs = (int(x, 16) for x in line[1:4])
        self.pid = self.proc.pid
        if not wait_for(lambda: pine.listening_sockets(self.pid)):
            self.close()
            raise unittest.SkipTest('lab PCSX2 did not start')

    def word(self, address):
        return struct.unpack('<I', ps2.read_process(self.pid, self.main + address, 4))[0]

    def close(self):
        self.proc.kill()
        self.proc.wait(5)
        shutil.rmtree(self.run_dir, ignore_errors=True)


def ptrace_ok():
    try:
        from malory_vbam_native_debug import HwWatch
    except ImportError:
        return False
    return os.geteuid() == 0 or open('/proc/sys/kernel/yama/ptrace_scope').read().strip() == '0'


class PineAndLocate(unittest.TestCase):
    def setUp(self):
        self.game = FakePcsx2()
        self.addCleanup(self.game.close)

    def test_pine_identity_and_memory(self):
        client = pine.PineClient.for_pid(self.game.pid)
        self.addCleanup(client.close)
        self.assertTrue(client.path.startswith(f'/proc/{self.game.pid}/root/'), 'reached through the mount namespace')
        self.assertEqual(client.game_id(), 'SLUS-99999')
        self.assertEqual(client.title(), 'Fake Game')
        self.assertEqual(client.uuid(), '1a2b3c4d')
        self.assertEqual(client.status(), 'running')
        self.assertEqual(client.read(0x100000, 4), 0x3C040020)
        block = client.read_bytes(0x100003, 21)               # unaligned start and tail use smaller reads
        self.assertEqual(block, ps2.read_process(self.game.pid, self.game.main + 0x100003, 21))
        client.write(0x300000, 4, 0xCAFEBABE)
        self.assertEqual(self.game.word(0x300000), 0xCAFEBABE)
        with self.assertRaises(pine.PineError):
            client.read(0x70000000, 4)                         # outside the lab model's RAM: IPC_FAIL

    def test_pine_off_says_how_to_enable_it(self):
        with self.assertRaises(pine.PineUnavailable) as caught:
            pine.PineClient.for_pid(os.getpid())
        self.assertIn('Settings > Advanced', str(caught.exception))

    def test_ram_found_in_every_mapping_and_registers_by_shape(self):
        inst = ps2.locate_instance(self.game.pid)
        self.assertEqual(inst.bases[0], self.game.main, 'the full contiguous view comes first (whole-RAM reads)')
        self.assertEqual(set(inst.bases), {self.game.main, self.game.fast, self.game.fast + 0x20000000},
                         'page-sized fastmem views and the partial mirror are found through the RAM file')
        ranges = dict(inst.views)[self.game.fast]
        self.assertGreater(len(ranges), 30, 'fastmem view has a hole every MiB')
        self.assertEqual(ps2.view_hosts(inst.views, 0x200000, 4),
                         [self.game.main + 0x200000, self.game.fast + 0x200000, self.game.fast + 0x20200000])
        self.assertEqual(ps2.view_hosts(inst.views, 0x0FF000, 4),
                         [self.game.main + 0x0FF000, self.game.fast + 0x200FF000], 'the fastmem hole is skipped')
        self.assertEqual((inst.serial, inst.title, inst.crc), ('SLUS-99999', 'Fake Game', '1a2b3c4d'))
        self.assertEqual(ps2.locate_regs(self.game.pid), self.game.regs)
        regs = ps2.parse_regs(ps2.read_process(self.game.pid, self.game.regs, ps2.REGS_SIZE))
        self.assertEqual(regs['cp0'][15], 0x2E20)
        self.assertTrue(0x100000 <= regs['pc'] < 0x100020)

    def test_probe_lists_each_check(self):
        steps = {s['step']: s for s in ps2.probe(self.game.pid)}
        self.assertTrue(all(steps[name]['ok'] for name in ('PCSX2 process', 'PINE', 'EE RAM', 'EE registers')))
        self.assertIn('3 host view(s)', steps['EE RAM']['detail'])

    def test_scanner_exact_scan_and_edit_through_pine(self):
        scanner = ps2.Pcsx2()
        listed = scanner.request('processes', {})['result']['processes']
        mine = [p for p in listed if p['pid'] == self.game.pid]
        self.assertEqual(mine[0]['game']['product_code'], 'SLUS-99999')
        self.assertEqual(scanner.request('select-process', {'pid': self.game.pid})['result']['selected'], self.game.pid)
        status = scanner.request('status', {})['result']
        self.assertEqual((status['console'], status['code']), ('PS2', 'SLUS-99999'))
        ps2.read_process  # noqa: B018
        pine.PineClient.for_pid(self.game.pid).write(0x00400000, 4, 0x13572468)
        first = scanner.request('first', {'bits': 32, 'mode': 'exact', 'value': str(0x13572468)})
        self.assertTrue(first['ok'], first)
        self.assertIn('0x00400000', [row['address'] for row in first['result']['rows']])
        edit = scanner.request('edit', {'address': '0x00400000', 'bits': 32, 'value': '99'})
        self.assertTrue(edit['ok'], edit)
        self.assertEqual(self.game.word(0x400000), 99)


@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class InterpreterDebugger(unittest.TestCase):
    def setUp(self):
        self.game = FakePcsx2()
        self.addCleanup(self.game.close)
        self.dbg = Ps2Debugger(patch_dir=tempfile.mkdtemp(prefix='rp-ps2-patches-'))
        self.addCleanup(self.dbg.close)
        r = self.dbg.request('connect', {'pid': self.game.pid})
        self.assertTrue(r['ok'], r)
        self.status = r['result']

    def call(self, action, **args):
        r = self.dbg.request(action, args)
        self.assertTrue(r['ok'], r)
        return r['result']

    def test_connect_detects_interpreter_and_leaves_game_untraced(self):
        self.assertIs(self.status['interpreter'], True)
        self.assertEqual(self.status['state'], 'running')
        self.assertTrue(wait_for(lambda: tracer_pid(self.game.pid) == 0), 'nothing armed: ptrace detached')
        before = self.game.word(0x200000)
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != before), 'game keeps running')

    def test_breakpoint_stops_before_the_instruction_then_step(self):
        self.call('break_set', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['state'] == 'stopped'))
        status = self.call('status')
        self.assertEqual((status['pc'], status['stop_reason']), ('0x0010000C', 'break'))
        regs = dict(self.call('registers')['registers'])
        t0 = int(regs['t0 (r8)'].split()[0], 16)
        self.assertEqual(self.game.word(0x200000) + 1, t0, 'sw t0 has not run yet')
        frozen = self.game.word(0x200000)
        time.sleep(0.15)
        self.assertEqual(self.game.word(0x200000), frozen, 'the EE thread is really held')
        rows = self.call('disassemble', address='PC', before=3, count=4)['rows']
        self.assertEqual([r['text'] for r in rows[:4]], ['lui a0, 0x20', 'lw t0, (a0)', 'addiu t0, t0, 1', 'sw t0, (a0)'])
        self.assertTrue(rows[3].get('breakpoint'))
        stepped = self.call('step')
        self.assertEqual(stepped['pc'], '0x00100010')
        self.assertEqual(self.game.word(0x200000), t0, 'the store ran during the step')
        self.call('break_clear', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != t0))

    def test_write_watch_names_the_exact_store(self):
        self.call('trace_start', address='0x00200000', length=4, mode='write', after_hit='continue', seconds=10)
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('total', 0) >= 5))
        trace = self.call('trace_stop')['trace']
        rows = trace['by_pc']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['pc'], '0x00100010', 'PC of a hit is the NEXT instruction (like DuckStation)')
        self.assertEqual((rows[0]['access']['address'], rows[0]['access']['text']), ('0x0010000C', 'sw t0, (a0)'))
        self.assertTrue(rows[0]['access']['confirmed'])

    def test_read_watch_skips_stores(self):
        self.call('trace_start', address='0x00200010', length=4, mode='read', after_hit='continue', seconds=10)
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('total', 0) >= 3))
        rows = self.call('trace_stop')['trace']['by_pc']
        self.assertEqual([r['access']['text'] for r in rows], ['lw t1, 0x10(a1)'])

    def test_pause_on_hit_holds_then_continue(self):
        self.call('trace_start', address='0x00200000', length=4, mode='write', after_hit='pause', seconds=10)
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('state') == 'hit'))
        self.assertEqual(self.call('status')['state'], 'stopped')
        held = self.game.word(0x200000)
        time.sleep(0.1)
        self.assertEqual(self.game.word(0x200000), held)
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != held))

    def test_pause_button_and_patch_with_pnach_export(self):
        self.call('pause')
        self.assertEqual(self.call('status')['state'], 'stopped')
        self.assertFalse(self.call('status')['soft_stop'])
        applied = self.call('patch_apply', address='0x00100008', nop=True, keep=False)
        self.assertTrue(applied['verified'])
        self.assertEqual(self.game.word(0x100008), 0)
        cheat = self.call('patch_cheat', address='0x00100008')
        self.assertEqual(cheat['code'], 'patch=1,EE,00100008,word,00000000')
        self.assertEqual(cheat['pnach_file'], 'SLUS-99999_1A2B3C4D.pnach')
        exported = self.call('patch_export', address='0x00100008')
        with open(exported['path'], encoding='utf-8') as stream:
            text = stream.read()
        self.assertIn('gametitle=Fake Game', text)
        self.assertIn('patch=1,EE,00100008,word,00000000', text)
        self.call('continue')
        time.sleep(0.05)                     # one increment may already be in t0 if the pause fell before sw
        value = self.game.word(0x200000)
        time.sleep(0.15)
        self.assertEqual(self.game.word(0x200000), value, 'with addiu NOPed the counter stops changing')
        self.call('patch_restore', address='0x00100008')
        self.assertEqual(self.game.word(0x100008), 0x25080001)

    def test_disconnect_detaches_and_game_runs(self):
        self.call('break_set', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['state'] == 'stopped'))
        self.call('disconnect')
        self.assertTrue(wait_for(lambda: tracer_pid(self.game.pid) == 0))
        value = self.game.word(0x200000)
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != value))

    def test_slots_are_limited_to_four(self):
        for address in ('0x00100000', '0x00100004', '0x00100010', '0x00100014'):
            self.call('break_set', address=address)
        r = self.dbg.request('break_set', {'address': '0x00100018'})
        self.assertFalse(r['ok'])
        self.assertIn('slot', r['error'])


PROGRAM = bytes.fromhex('2000043C0000888C010008250000' + '88AC2000053C1000A98C01000408' + '00000000')


@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class RecompilerFullSpeed(unittest.TestCase):
    """The default PCSX2 setting: stops are trap loops written over PINE; nothing runs slower."""

    def setUp(self):
        self.game = FakePcsx2(recompiler=True)
        self.addCleanup(self.game.close)
        self.dbg = Ps2Debugger(patch_dir=tempfile.mkdtemp(prefix='rp-ps2-patches-'))
        self.addCleanup(self.dbg.close)
        r = self.dbg.request('connect', {'pid': self.game.pid})
        self.assertTrue(r['ok'], r)
        self.status = r['result']

    def call(self, action, **args):
        r = self.dbg.request(action, args)
        self.assertTrue(r['ok'], r)
        return r['result']

    def code(self):
        return ps2.read_process(self.game.pid, self.game.main + 0x100000, 32)

    def assert_code_untouched(self):
        wait_for(lambda: self.code() == PROGRAM)       # Continue is asynchronous: give it a moment
        self.assertEqual(self.code(), PROGRAM, 'every word Malory changed is the game\'s own again')

    def test_recompiler_detected_and_loops_proven_at_connect(self):
        self.assertIs(self.status['interpreter'], False)
        caps = self.status['capabilities']
        self.assertEqual(caps['stop_method'], 'trap loop')
        self.assertTrue(caps['loops_confirmed'] and caps['breakpoints'] and caps['step'] and caps['pause'])
        self.assertIn('Full-speed mode', self.status['note'])
        self.assert_code_untouched()
        self.assertTrue(wait_for(lambda: tracer_pid(self.game.pid) == 0), 'no ptrace while nothing is armed')

    def test_breakpoint_has_exact_registers_and_step_runs_the_store(self):
        self.call('break_set', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['state'] == 'stopped'))
        status = self.call('status')
        self.assertEqual((status['pc'], status['stop_reason']), ('0x0010000C', 'break'))
        regs = dict(self.call('registers')['registers'])
        t0 = int(regs['t0 (r8)'].split()[0], 16)
        self.assertEqual(self.game.word(0x200000) + 1, t0, 'registers are the ones stored at the loop: exact')
        rows = self.call('disassemble', address='PC', before=3, count=4)['rows']
        self.assertEqual(rows[3]['text'], 'sw t0, (a0)', 'the loop is never shown, only the game\'s code')
        self.assertEqual(self.call('step')['pc'], '0x00100010')
        self.assertEqual(self.game.word(0x200000), t0)
        self.assertEqual(self.call('step')['pc'], '0x00100014')
        self.call('break_clear', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != t0))
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))

    def test_step_over_a_jump_follows_it(self):
        self.call('break_set', address='0x00100018')            # j 0x100004 (its delay slot is the nop)
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['pc'] == '0x00100018'))
        self.assertEqual(self.call('step')['pc'], '0x00100004')
        self.call('break_clear', address='0x00100018')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))

    def test_breakpoint_in_a_delay_slot_is_refused_plainly(self):
        r = self.dbg.request('break_set', {'address': '0x0010001C'})
        self.assertFalse(r['ok'])
        self.assertIn('delay slot', r['error'])

    def test_many_and_adjacent_breakpoints_and_repeat_hits_keep_code_intact(self):
        for address in ('0x00100004', '0x00100008', '0x0010000C', '0x00100010', '0x00100014'):
            self.call('break_set', address=address)                 # more than four: loops use no CPU slots
        seen = []
        for _ in range(8):
            self.call('continue')
            self.assertTrue(wait_for(lambda: self.call('status')['state'] == 'stopped'))
            seen.append(self.call('status')['pc'])
        self.assertTrue(set(seen) >= {'0x00100004', '0x00100008', '0x0010000C', '0x00100010', '0x00100014'}, seen)
        for address in ('0x00100004', '0x00100008', '0x0010000C', '0x00100010', '0x00100014'):
            self.call('break_clear', address=address)
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))
        value = self.game.word(0x200000)
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != value))

    def test_pause_is_a_real_stop(self):
        self.call('pause')
        status = self.call('status')
        self.assertEqual(status['state'], 'stopped')
        self.assertFalse(status['soft_stop'])
        held = self.game.word(0x200000)
        time.sleep(0.15)
        self.assertEqual(self.game.word(0x200000), held, 'the game is really held')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != held))
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))

    def test_write_watch_is_proven_exact(self):
        self.call('trace_start', address='0x00200000', length=4, mode='write', after_hit='continue', seconds=10)
        def proven():
            rows = self.call('status')['trace'].get('by_pc', [])
            return rows and all((r.get('access') or {}).get('confirmed') for r in rows)
        self.assertTrue(wait_for(proven, 5))
        rows = self.call('trace_stop')['trace']['by_pc']
        self.assertEqual({r['access']['text'] for r in rows}, {'sw t0, (a0)'})
        self.assertEqual({r['access']['address'] for r in rows}, {'0x0010000C'})
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))

    def test_write_watch_proves_a_store_in_a_delay_slot(self):
        # The alpha.68 audit: PS1 (alpha.62-64) showed shared script handlers whose store sits in a jump's delay
        # slot. PCSX2's recompiler confirmation skipped delay-slot candidates (a loop cannot sit there); now the
        # loop goes on the jump, whose registers are the store's.
        self.dbg.close()
        self.game.close()
        self.game = FakePcsx2(recompiler=True, delay_store=True)
        self.addCleanup(self.game.close)
        self.dbg = Ps2Debugger(patch_dir=tempfile.mkdtemp(prefix='rp-ps2-patches-'))
        self.addCleanup(self.dbg.close)
        self.assertTrue(self.dbg.request('connect', {'pid': self.game.pid})['ok'])
        self.call('trace_start', address='0x00200000', length=4, mode='write', after_hit='continue', seconds=10)
        def proven():
            rows = self.call('status')['trace'].get('by_pc', [])
            return rows and all((r.get('access') or {}).get('confirmed') for r in rows)
        self.assertTrue(wait_for(proven, 5))
        rows = self.call('trace_stop')['trace']['by_pc']
        self.assertEqual({r['access']['address'] for r in rows}, {'0x00100018'})
        self.assertIn('delay slot', rows[0]['access']['note'])
        delay = struct.pack('<8I', 0x3C040020, 0x8C880000, 0x25080001, 0x3C050020,
                            0x8CA90010, 0x08040000, 0xAC880000, 0x00000000)      # the game's code, all put back
        self.assertTrue(wait_for(lambda: ps2.read_process(self.game.pid, self.game.main + 0x100000, 32) == delay))

    def test_pause_after_hit_gives_exact_registers(self):
        self.call('trace_start', address='0x00200000', length=4, mode='write', after_hit='pause', seconds=10)
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('state') == 'hit'))
        status = self.call('status')
        self.assertEqual(status['state'], 'stopped')
        self.assertIn('registers are exact', status['trace'].get('note', ''))
        held = self.game.word(0x200000)
        time.sleep(0.1)
        self.assertEqual(self.game.word(0x200000), held)
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != held))

    def test_patch_under_a_breakpoint_lands_when_the_loop_goes(self):
        self.call('break_set', address='0x00100008')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['pc'] == '0x00100008'))
        applied = self.call('patch_apply', address='0x00100008', nop=True, keep=False)
        self.assertTrue(applied['verified'])
        self.call('break_clear', address='0x00100008')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.game.word(0x100008) == 0), 'the NOP replaced addiu once the loop left')
        time.sleep(0.05)
        value = self.game.word(0x200000)
        time.sleep(0.15)
        self.assertEqual(self.game.word(0x200000), value, 'with addiu NOPed the counter stops changing')
        self.call('patch_restore', address='0x00100008')
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))

    def test_disconnect_while_stopped_puts_the_code_back(self):
        self.call('break_set', address='0x0010000C')
        self.call('continue')
        self.assertTrue(wait_for(lambda: self.call('status')['state'] == 'stopped'))
        self.call('disconnect')
        self.assertTrue(wait_for(lambda: self.code() == PROGRAM))
        value = self.game.word(0x200000)
        self.assertTrue(wait_for(lambda: self.game.word(0x200000) != value), 'the game runs again')
        self.assertEqual(tracer_pid(self.game.pid), 0)


@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class WatchSelfTest(unittest.TestCase):
    """What failed on a real PCSX2: big reads, page-sized fastmem views, registers that cannot be found."""

    def setUp(self):
        self.game = FakePcsx2(recompiler=True)
        self.addCleanup(self.game.close)

    def connect(self, **kw):
        dbg = Ps2Debugger()
        self.addCleanup(dbg.close)
        r = dbg.request('connect', {'pid': self.game.pid, **kw})
        self.assertTrue(r['ok'], r)
        return dbg, r['result']

    def test_connect_learns_the_view_the_game_writes_through(self):
        dbg, status = self.connect()
        test = status['self_test']
        self.assertTrue(test['debug_registers'], test)
        self.assertEqual(test['write_views'], [f'0x{self.game.fast:X}'], 'recompiler stores land in the fastmem view')
        self.assertEqual(test['views'], 3)
        steps = {s['step']: s for s in dbg.request('probe', {})['result']['steps']}
        self.assertTrue(steps['CPU debug registers']['ok'] and steps['Watch path']['ok'], steps)

    def test_watch_hits_count_even_without_registers(self):
        import malory_pcsx2_debug as module
        original = module.locate_regs
        module.locate_regs = lambda *a, **k: (_ for _ in ()).throw(ps2.Pcsx2Error('layout differs'))
        try:
            dbg, status = self.connect()
        finally:
            module.locate_regs = original
        self.assertIn('layout differs', status['note'])
        r = dbg.request('trace_start', {'address': '0x00200000', 'length': 4, 'mode': 'write',
                                        'after_hit': 'continue', 'seconds': 10})
        self.assertTrue(r['ok'], r)
        self.assertTrue(wait_for(lambda: dbg.request('status', {})['result']['trace'].get('total', 0) >= 3))
        hit = dbg.request('trace_stop', {})['result']['trace']['hit']
        self.assertIn('registers were not found', hit['registers_note'])


@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class RealWorldBreakpoints(unittest.TestCase):
    """Breakpoints that did not hit on a real PCSX2 (recompiler on)."""

    def run_to(self, game, address='0x0010000C'):
        dbg = Ps2Debugger()
        self.addCleanup(dbg.close)
        r = dbg.request('connect', {'pid': game.pid})
        self.assertTrue(r['ok'], r)
        self.assertEqual(r['result']['cpu_mode'], 'recompiler')
        self.assertTrue(dbg.request('break_set', {'address': address})['ok'])
        self.assertTrue(dbg.request('continue', {})['ok'])
        self.assertTrue(wait_for(lambda: dbg.request('status', {})['result']['state'] == 'stopped'), 'breakpoint hit')
        return dbg

    def test_code_running_through_a_mirror_still_hits(self):
        game = FakePcsx2(recompiler=True, kseg0=True)
        self.addCleanup(game.close)
        dbg = self.run_to(game)
        status = dbg.request('status', {})['result']
        self.assertEqual(status['stop_reason'], 'break')
        self.assertEqual(status['loops'], [{'address': '0x0010000C', 'in_memory': True}])

    def test_pine_without_64_bit_writes_still_works(self):
        game = FakePcsx2(recompiler=True, no_write64=True)
        self.addCleanup(game.close)
        dbg = self.run_to(game)
        self.assertIn('two 32-bit writes', dbg.request('status', {})['result']['note'])
        dbg.request('break_clear', {'address': '0x0010000C'})
        dbg.request('continue', {})
        self.assertTrue(wait_for(lambda: ps2.read_process(game.pid, game.main + 0x100000, 32) == PROGRAM))

    def test_proven_hit_shows_the_registers_at_the_store(self):
        game = FakePcsx2(recompiler=True)
        self.addCleanup(game.close)
        dbg = Ps2Debugger()
        self.addCleanup(dbg.close)
        self.assertTrue(dbg.request('connect', {'pid': game.pid})['ok'])
        dbg.request('trace_start', {'address': '0x00200000', 'length': 4, 'mode': 'write', 'after_hit': 'continue',
                                    'seconds': 10})
        self.assertTrue(wait_for(lambda: dbg.request('status', {})['result']['trace'].get('hit', {}).get('registers_note', '')
                                 .startswith('registers captured at 0x0010000C'), 5))
        hit = dbg.request('trace_stop', {})['result']['trace']['hit']
        regs = dict(hit['registers'])
        stored = int(hit['access']['value'], 16)
        self.assertEqual(int(regs['t0 (r8)'].split()[0], 16), stored, 'the value register holds what was stored')
        self.assertTrue(hit['access']['confirmed'])
        self.assertIn('value_now', hit)


class Pure(unittest.TestCase):
    def test_ee_offset_mirrors(self):
        self.assertEqual(ps2.ee_offset(0x00100000), 0x100000)
        self.assertEqual(ps2.ee_offset(0x20100000), 0x100000)
        self.assertEqual(ps2.ee_offset(0x30100000), 0x100000)
        self.assertEqual(ps2.ee_offset(0x80100000), 0x100000)
        self.assertIsNone(ps2.ee_offset(0x02000000))
        self.assertIsNone(ps2.ee_offset(0x01FFFFFE, 4))
        self.assertIsNone(ps2.ee_offset(0x1FC00000))

    def test_r5900_decode_and_access_widths(self):
        words = [0x7FA20010, 0xFFA20008, 0xDFA20008, 0x0000102D, 0x70001000]
        rows = decode_mips(b''.join(struct.pack('<I', w) for w in words), 0x100000, ee=True)
        self.assertEqual([r['text'] for r in rows], ['sq v0, 16(sp)', 'sd v0, 8(sp)', 'ld v0, 8(sp)', 'move v0, zero',
                                                     'mmi 0x70001000'])
        self.assertEqual((mem_access(0x7FA20010)['width'], mem_access(0x7FA20010)['kind']), (16, 'store'))
        self.assertEqual(effective_address(0x7FA20018, {'r29': 0x1000}), 0x1010, 'sq ignores the low 4 bits')
        self.assertEqual(mem_access(0xDFA20008)['kind'], 'load')

    def test_ps1_decoder_unchanged_for_r3000a(self):
        rows = decode_mips(struct.pack('<I', 0x42000010), 0x80000000)
        self.assertEqual(rows[0]['text'], 'rfe')

    def test_registry_knows_pcsx2(self):
        self.assertIn('pcsx2', GUEST_KEYS)
        spec = [s for s in SPECS if s.key == 'pcsx2'][0]
        self.assertEqual((spec.system, spec.address_spaces), ('PS2', ('ps2',)))
        command, args = TargetRegistry()._translate_scan('pcsx2', 'first', {'value_type': 'u16', 'value': '5'})
        self.assertEqual((command, args['bits']), ('first', 16))

    def test_regs_credible_rejects_wrong_shapes(self):
        raw = bytearray(ps2.REGS_SIZE)
        struct.pack_into('<I', raw, ps2.PRID_OFF, 0x2E20)
        struct.pack_into('<I', raw, ps2.PC_OFF, 0x00100000)
        self.assertTrue(ps2.regs_credible(bytes(raw)))
        bad = bytearray(raw); bad[0] = 1
        self.assertFalse(ps2.regs_credible(bytes(bad)), 'r0 must be zero')
        bad = bytearray(raw); struct.pack_into('<I', bad, ps2.PRID_OFF, 0x0002)
        self.assertFalse(ps2.regs_credible(bytes(bad)), 'PRId must be the R5900 family')
        bad = bytearray(raw); struct.pack_into('<I', bad, ps2.PC_OFF, 0x12345671)
        self.assertFalse(ps2.regs_credible(bytes(bad)), 'pc must be aligned and plausible')


if __name__ == '__main__':
    unittest.main()
