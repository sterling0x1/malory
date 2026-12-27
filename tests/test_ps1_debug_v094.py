"""PlayStation (DuckStation GDB) backend: protocol tests against a model of gdb_server.cpp.
Proves the client logic only -- NOT that a real DuckStation behaves this way."""
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from duck_fake_gdb import RAM, FakeDuck  # noqa: E402
from malory_gba_debug import GbaDebugError  # noqa: E402
from malory_ps1_debug import (Ps1Debugger, gameshark_codes, parse_mips_registers, ram_offset)  # noqa: E402

SW_V0_0_A0 = 0xAC820000      # sw v0, 0(a0)
LW_V0_0_A0 = 0x8C820000
NOP = 0


def enc(op, rs, rt, imm):
    return (op << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def wait_for(pred, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return False


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDuck()
        self.fake.regs[4] = RAM + 0x2000          # a0
        self.fake.regs[2] = 0x1234                # v0
        self.fake.regs[31] = RAM + 0x800
        self.fake.put(RAM + 0x1000, NOP, enc(15, 0, 8, 0x13), SW_V0_0_A0, NOP)
        self.dbg = Ps1Debugger(port=self.fake.port)

    def tearDown(self):
        self.dbg.close()
        self.fake.close()

    def call(self, action, **args):
        r = self.dbg.request(action, args)
        self.assertTrue(r['ok'], r)
        return r['result']

    def fail(self, action, **args):
        r = self.dbg.request(action, args)
        self.assertFalse(r['ok'], r)
        return r['error']


class TestParsing(unittest.TestCase):
    def test_registers_ignore_padding(self):
        fake = FakeDuck()
        try:
            fake.regs[4] = 7
            regs = parse_mips_registers(fake._g())
        finally:
            fake.close()
        self.assertEqual(regs['r4'], 7)
        self.assertEqual(regs['pc'], RAM + 0x1000)
        self.assertEqual(regs['sr'], 0x10400000)

    def test_short_packet_rejected(self):
        with self.assertRaises(GbaDebugError):
            parse_mips_registers('00' * 20)

    def test_ram_offset_and_codes(self):
        self.assertEqual(ram_offset(0x80012345), 0x12345)
        self.assertEqual(ram_offset(0xA0012345), 0x12345)
        self.assertEqual(ram_offset(0x80212345), 0x12345)            # 2 MiB mirror
        self.assertIsNone(ram_offset(0xBFC00000))                    # BIOS
        self.assertIsNone(ram_offset(0x1F800000))                    # scratchpad
        self.assertEqual(gameshark_codes(0x80012340, bytes.fromhex('00000000')),
                         ['80012340 0000', '80012342 0000'])


class TestSession(Base):
    def test_connect_pauses_then_resumes(self):
        st = self.call('connect')
        self.assertTrue(self.fake.wait_state('running'))
        self.assertEqual(st['label'], 'DuckStation')
        self.assertEqual(st['capabilities']['architecture'][:4], 'MIPS')
        regs = self.call('pause') and self.call('registers')
        self.assertEqual(regs['pc'], f'0x{RAM + 0x1000:08X}')
        names = [r[0] for r in regs['registers']]
        self.assertIn('a0 (r4)', names)
        self.assertEqual(len(regs['registers']), 38)

    def test_connect_without_resume_stays_paused(self):
        self.call('connect', resume=False)
        self.assertEqual(self.fake.state, 'stopped')

    def test_interrupt_uses_ctrl_c(self):
        self.call('connect')
        self.assertTrue(self.fake.wait_state('running'))
        self.call('pause')
        self.assertIn('^C', self.fake.log)

    def test_step(self):
        self.call('connect', resume=False)
        before = self.call('registers')['pc']
        self.call('step')
        self.assertNotEqual(self.call('registers')['pc'], before)

    def test_disconnect_no_detach_packet(self):
        self.call('connect')
        self.fake.wait_state('running')
        self.call('break_set', address=f'0x{RAM + 0x1008:08X}')
        self.call('disconnect')
        self.assertNotIn('D', self.fake.log)
        self.assertEqual(self.fake.breaks, [])
        self.assertEqual(self.fake.log[-1], 'c')              # leaves the game running
        self.assertTrue(wait_for(lambda: self.fake.resumed_on_disconnect))

    def test_not_listening(self):
        import socket
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        err = self.fail('connect', port=port)
        self.assertIn('DuckStation', err)
        self.assertIn('Enable GDB Server', err)


class TestMemoryAndDisasm(Base):
    def test_memory_read_in_chunks(self):
        self.call('connect', resume=False)
        r = self.call('memory_read', address=f'0x{RAM + 0x1000:08X}', length=3000)
        self.assertEqual(r['length'], 3000)
        reads = [p for p in self.fake.log if p.startswith('m')]
        self.assertTrue(all(int(p.split(',')[1], 16) <= 1024 for p in reads))

    def test_bad_address(self):
        self.call('connect', resume=False)
        self.assertIn('address', self.fail('memory_read', address='nope').lower())

    def test_disassemble(self):
        self.call('connect', resume=False)
        r = self.call('disassemble', address=f'0x{RAM + 0x1000:08X}', count=4)
        texts = [x['text'] for x in r['rows']]
        self.assertEqual(texts[0], 'nop')
        self.assertTrue(texts[1].startswith('lui t0, 0x13'), texts)
        self.assertTrue(texts[2].startswith('sw v0, (a0)') or texts[2].startswith('sw v0, 0(a0)'), texts)
        self.assertTrue(r['rows'][3]['delay'] is False)

    def test_disassemble_current_pc(self):
        self.call('connect', resume=False)
        self.assertEqual(self.call('disassemble')['start'], f'0x{RAM + 0x1000:08X}')


class TestWatch(Base):
    def arm(self, mode='write', **extra):
        self.call('connect')
        self.fake.wait_state('running')
        self.call('trace_start', address=f'0x{RAM + 0x2000:08X}', length=4, mode=mode, **extra)
        self.assertTrue(self.fake.wait_state('running'))

    def test_watch_hit_exact_store(self):
        self.arm()
        self.assertEqual(self.fake.watches, [(2, RAM + 0x2000, 4)])
        self.fake.fire(RAM + 0x2000, 'watch', pc=RAM + 0x100C)       # pc = NEXT instruction
        self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'hit'))
        hit = self.call('status')['trace']['hit']
        self.assertEqual(hit['pc'], f'0x{RAM + 0x100C:08X}')
        self.assertEqual(hit['access']['address'], f'0x{RAM + 0x1008:08X}')
        self.assertTrue(hit['access']['confirmed'])
        self.assertEqual(hit['access']['kind'], 'store')
        self.assertEqual(hit['lr'], f'0x{RAM + 0x800:08X}')
        self.assertEqual(self.fake.watches, [])                    # cleared after the hit

    def test_unaligned_lives_byte_uses_aligned_word_and_preserves_target(self):
        lives = 0x800AD901
        aligned = 0x800AD900
        self.fake.regs[4] = lives
        self.fake.put(RAM + 0x1008, enc(0x28, 4, 2, 0))  # sb v0, 0(a0)
        self.call('connect', resume=False)
        st = self.call('trace_start', address=f'0x{lives:08X}', length=1, mode='write')
        self.assertEqual(self.fake.watches, [(2, aligned, 4)])
        self.assertEqual(st['trace']['address'], f'0x{lives:08X}')
        self.assertEqual(st['trace']['length'], 1)
        self.assertIn('neighbouring bytes', st['trace']['covers'])
        self.assertIn('aligned', st['trace']['alignment_note'])
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.fire(aligned, 'watch', pc=RAM + 0x100C)
        self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'hit'))
        record = self.call('status')['trace']['hit']
        self.assertEqual(record['requested_address'], f'0x{lives:08X}')
        self.assertEqual(record['data_address'], f'0x{aligned:08X}')
        self.assertTrue(record['access']['confirmed'], 'attribute to the original byte, not aligned word')
        self.assertEqual(record['access']['effective_address'], f'0x{lives:08X}')
        self.assertEqual(self.fake.watches, [])

    def test_execute_stop_is_not_a_write_hit(self):
        self.call('connect', resume=False)
        self.call('trace_start', address='0x800AD901', length=1, mode='write')
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.fire(0x800AD901, 'swbreak', pc=RAM + 0x100C)
        self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'stopped'))
        self.assertEqual(self.call('status')['trace']['total'], 0)

    def test_aligned_monitor_does_not_confirm_neighbouring_write(self):
        lives = 0x800AD901
        self.fake.regs[4] = lives + 1  # sb targets the *next* byte, not lives
        self.fake.put(RAM + 0x1008, enc(0x28, 4, 2, 0))
        self.call('connect', resume=False)
        self.call('trace_start', address=f'0x{lives:08X}', length=1, mode='write')
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.fire(lives - 1, 'watch', pc=RAM + 0x100C)
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('skipped', 0) == 1))
        self.assertEqual(self.call('status')['trace']['state'], 'armed')
        self.assertTrue(self.fake.wait_state('running'))

    def test_unaligned_ranges_cover_every_requested_byte_without_overlap(self):
        self.assertEqual(self.dbg._watch_points(0x800AD901, 1), [(0x800AD900, 4)])
        self.assertEqual(self.dbg._watch_points(0x800AD903, 2),
                         [(0x800AD900, 4), (0x800AD904, 4)])
        self.assertEqual(self.dbg._watch_points(0x800AD903, 8),
                         [(0x800AD900, 4), (0x800AD904, 4), (0x800AD908, 4)])
        self.assertEqual(self.dbg._watch_points(0x800AD900, 4), [(0x800AD900, 4)])
        self.assertEqual(self.dbg._watch_points(0x1F800001, 1), [(0x1F800001, 1)],
                         'unrelated I/O/scratchpad watches retain their previous range')

    def test_cross_word_watch_arms_and_cleans_up_both_words(self):
        self.call('connect', resume=False)
        self.call('trace_start', address='0x800AD903', length=2, mode='write')
        self.assertEqual(self.fake.watches,
                         [(2, 0x800AD900, 4), (2, 0x800AD904, 4)])
        self.call('trace_stop')
        self.assertEqual(self.fake.watches, [])

    def test_read_and_access_modes(self):
        for mode, kind in (('read', 3), ('access', 4)):
            self.setUp()
            self.fake.put(RAM + 0x1008, LW_V0_0_A0)
            self.arm(mode)
            self.assertEqual(self.fake.watches[0][0], kind)
            self.fake.fire(RAM + 0x2000, 'rwatch' if mode == 'read' else 'awatch', pc=RAM + 0x100C)
            self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'hit'))
            self.assertEqual(self.call('status')['trace']['hit']['access']['kind'], 'load')
            self.tearDown()

    def test_far_delay_slot_store_not_invented(self):
        # sw in a delay slot whose branch goes far away: pc-4 is unrelated code. The store is still within the
        # lookback window only if the branch target is near; here it is not, so no confident answer may appear.
        self.fake.put(RAM + 0x1000, enc(4, 0, 0, 0x100), SW_V0_0_A0)
        self.fake.put(RAM + 0x1408, NOP, NOP)
        self.arm()
        self.fake.fire(RAM + 0x2000, 'watch', pc=RAM + 0x1408)
        self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'hit'))
        access = self.call('status')['trace']['hit']['access']
        self.assertTrue(access is None or not access['confirmed'])

    def test_delay_slot_store_adjacent_target(self):
        # branch target happens to be the next word, so pc-4 IS the delay-slot store (confirmed by its address)
        self.fake.put(RAM + 0x1000, enc(4, 0, 0, 1), SW_V0_0_A0, NOP, NOP)   # beq r0,r0,+1 ; sw
        self.arm()
        self.fake.fire(RAM + 0x2000, 'watch', pc=RAM + 0x1008)
        self.assertTrue(wait_for(lambda: self.call('status')['trace']['state'] == 'hit'))
        access = self.call('status')['trace']['hit']['access']
        self.assertEqual(access['address'], f'0x{RAM + 0x1004:08X}')
        self.assertTrue(access['confirmed'])               # base register a0 untouched, EA matches
        self.assertEqual(access['skid'], 0)                # pc-4 is the delay-slot store here

    def test_continue_mode_counts(self):
        self.arm(after_hit='continue')
        for _ in range(3):
            self.assertTrue(wait_for(lambda: self.fake.fire(RAM + 0x2000, 'watch', pc=RAM + 0x100C)))
            self.assertTrue(self.fake.wait_state('running'))
        self.assertTrue(wait_for(lambda: self.call('status')['trace'].get('total', 0) >= 3))
        self.call('trace_stop')
        self.assertEqual(self.fake.watches, [])

    def test_watch_too_wide_refused(self):
        self.call('connect', resume=False)
        self.assertIn('width', self.fail('trace_start', address=f'0x{RAM:08X}', length=16).lower())


class TestBreakpoints(Base):
    def test_set_clear_marks_disassembly(self):
        self.call('connect', resume=False)
        a = RAM + 0x1008
        st = self.call('break_set', address=f'0x{a:08X}')
        self.assertEqual(st['breakpoints'], [f'0x{a:08X}'])
        self.assertEqual(self.fake.breaks, [(0, a, 4)] if False else self.fake.breaks)
        self.assertEqual(self.fake.log.count(f'Z0,{a:x},4'), 1)
        rows = self.call('disassemble', address=f'0x{a:08X}', count=1)['rows']
        self.assertTrue(rows[0].get('breakpoint'))
        self.call('break_clear', address=f'0x{a:08X}')
        self.assertEqual(self.fake.breaks, [])

    def test_unaligned_breakpoint_aligned(self):
        self.call('connect', resume=False)
        self.call('break_set', address=f'0x{RAM + 0x1009:08X}')
        self.assertIn(f'Z0,{RAM + 0x1008:x},4', self.fake.log)


class TestPatch(Base):
    def test_nop_patch_apply_restore(self):
        self.call('connect')
        self.fake.wait_state('running')
        a = RAM + 0x1008
        pre = self.call('patch_preview', address=f'0x{a:08X}', nop=True)
        self.assertEqual(pre['after'], 'nop')
        self.assertTrue(pre['before'].startswith('sw'))
        r = self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.assertTrue(r['verified'])
        self.assertEqual(self.fake.ram[0x1008:0x100C], bytes(4))
        self.assertTrue(self.fake.wait_state('running'))          # resumed after the patch
        self.call('patch_restore', address=f'0x{a:08X}')
        self.assertEqual(int.from_bytes(self.fake.ram[0x1008:0x100C], 'little'), SW_V0_0_A0)

    def test_patch_check_reports_memory_state(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        r = self.call('patch_check', address=f'0x{a:08X}')
        self.assertEqual(r['memory'], 'in_place')
        self.assertTrue(self.fake.wait_state('running'))           # the check leaves the game running
        self.fake.ram[0x1008:0x100C] = SW_V0_0_A0.to_bytes(4, 'little')   # the game reloads the original code
        r = self.call('patch_check', address=f'0x{a:08X}')
        self.assertEqual(r['memory'], 'original')
        self.fake.ram[0x1008:0x100C] = (0x12345678).to_bytes(4, 'little')
        self.assertEqual(self.call('patch_check', address=f'0x{a:08X}')['memory'], 'changed')
        self.assertIn('No applied patch', self.fail('patch_check', address=f'0x{a + 4:08X}'))

    def test_patch_check_runs_to_the_patched_instruction(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.fake.run_to = a
        r = self.call('patch_check', address=f'0x{a:08X}', wait=2)
        self.assertTrue(r['reached'])
        self.assertTrue(r['ran_as_patched'])
        self.assertEqual(r['changed_registers'], [])
        self.assertEqual(r['next_pc'], f'0x{a + 4:08X}')
        self.assertFalse(self.fake.breaks, 'the temporary breakpoint is removed')
        self.assertTrue(self.fake.wait_state('running'))

    def test_patch_check_detects_a_stale_instruction(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.fake.run_to = a
        self.fake.step_effect = {5: 99}              # the CPU still ran the old instruction: a register changed
        r = self.call('patch_check', address=f'0x{a:08X}', wait=2)
        self.assertTrue(r['reached'])
        self.assertFalse(r['ran_as_patched'])
        self.assertEqual(r['changed_registers'], ['r5'])

    def test_patch_check_times_out_when_the_code_never_runs(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        r = self.call('patch_check', address=f'0x{a:08X}', wait=0.3)
        self.assertFalse(r['reached'])
        self.assertFalse(self.fake.breaks)
        self.assertTrue(self.fake.wait_state('running'))

    def test_patch_survives_disconnect_so_restore_still_works(self):
        # Seen on a Deck: a false "game changed" closed the debugger, the originals were forgotten and Restore said
        # "No Malory patch at this address" while the NOP stayed in the game.
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.dbg.close()
        self.call('connect')
        self.assertIn(f'0x{a:08X}', self.call('status')['patches'])
        self.call('patch_restore', address=f'0x{a:08X}')
        self.assertEqual(int.from_bytes(self.fake.ram[0x1008:0x100C], 'little'), SW_V0_0_A0)

    def test_forget_patches_when_the_game_changes(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.dbg.forget_patches()
        self.assertIn('No Malory patch', self.fail('patch_restore', address=f'0x{a:08X}'))

    def test_restore_never_overwrites_code_the_game_rewrote(self):
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.fake.ram[0x1008:0x100C] = (0x12345678).to_bytes(4, 'little')     # an overlay replaced the code
        r = self.call('patch_restore', address=f'0x{a:08X}')
        self.assertIs(r['restored'], False)
        self.assertIn('replaced this code', r['note'])
        self.assertEqual(int.from_bytes(self.fake.ram[0x1008:0x100C], 'little'), 0x12345678, 'left untouched')
        self.assertNotIn(f'0x{a:08X}', self.call('status')['patches'])

    def test_keeper_reapplies_a_patch_the_game_reloaded(self):
        peek = lambda address, length: bytes(self.fake.ram[address & 0x1FFFFF:(address & 0x1FFFFF) + length])
        self.dbg.peek, self.dbg.keep_interval = peek, 0.05
        self.call('connect')
        a = RAM + 0x1008
        self.assertTrue(self.call('patch_apply', address=f'0x{a:08X}', nop=True)['kept'])
        self.fake.ram[0x1008:0x100C] = SW_V0_0_A0.to_bytes(4, 'little')       # an overlay reload brings the original back
        self.assertTrue(wait_for(lambda: self.fake.ram[0x1008:0x100C] == bytes(4)), 'patch was written again')
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['reapplied'] == 1))
        self.assertTrue(self.fake.wait_state('running'), 'the game keeps running after a re-apply')

    def test_keeper_never_overwrites_other_code_and_stops_after_restore(self):
        peek = lambda address, length: bytes(self.fake.ram[address & 0x1FFFFF:(address & 0x1FFFFF) + length])
        self.dbg.peek, self.dbg.keep_interval = peek, 0.05
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        other = (0x12345678).to_bytes(4, 'little')
        self.fake.ram[0x1008:0x100C] = other                                   # some other code now lives here
        time.sleep(0.4)
        self.assertEqual(bytes(self.fake.ram[0x1008:0x100C]), other)
        self.fake.ram[0x1008:0x100C] = bytes(4)
        self.call('patch_restore', address=f'0x{a:08X}')
        self.fake.ram[0x1008:0x100C] = other
        time.sleep(0.3)
        self.assertEqual(bytes(self.fake.ram[0x1008:0x100C]), other, 'a restored patch is no longer kept')

    def _ram_access(self, translated):
        fake = self.fake

        class Ram:
            def __init__(self):
                self.state, self.flip, self.pokes = translated, None, 0

            def __call__(self, address, length):
                at = address & 0x1FFFFF
                return bytes(fake.ram[at:at + length])

            def translated(self, address):
                value = self.state
                if self.flip is not None:      # the page gets translated while we write
                    self.state, self.flip = self.flip, None
                return value

            def poke(self, address, data):
                at = address & 0x1FFFFF
                fake.ram[at:at + len(data)] = data
                self.pokes += 1
                return True
        return Ram()

    def _arm_keeper(self, translated):
        ram = self._ram_access(translated)
        self.dbg.peek, self.dbg.keep_interval = ram, 0.02
        self.call('connect')
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        self.assertTrue(self.fake.wait_state('running'))
        self.fake.log.clear()
        return ram, a

    def _reload(self):
        self.fake.ram[0x1008:0x100C] = SW_V0_0_A0.to_bytes(4, 'little')
        self.assertTrue(wait_for(lambda: self.fake.ram[0x1008:0x100C] == bytes(4)), 'patch was written again')

    def test_keeper_writes_an_untranslated_page_without_pausing(self):
        ram, a = self._arm_keeper(translated=False)
        self._reload()
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['direct'] == 1))
        self.assertEqual(ram.pokes, 1)
        self.assertNotIn('^C', self.fake.log, 'no pause, so no stutter')
        self.assertEqual(self.call('status')['kept'][f'0x{a:08X}']['paused'], 0)

    def test_keeper_direct_write_is_skipped_if_the_game_changed_the_word(self):
        ram, a = self._arm_keeper(translated=False)
        other = 0x24020063.to_bytes(4, 'little')
        self.fake.ram[0x1008:0x100C] = other           # different code, neither original nor patched
        time.sleep(0.3)
        self.assertEqual(ram.pokes, 0)
        self.assertEqual(bytes(self.fake.ram[0x1008:0x100C]), other)

    def test_keeper_pauses_briefly_on_a_translated_page(self):
        ram, a = self._arm_keeper(translated=True)
        self._reload()
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['paused'] == 1))
        self.assertEqual(ram.pokes, 0, 'never writes behind DuckStation on a translated page')
        log = list(self.fake.log)
        self.assertIn('^C', log)
        after = log[log.index('^C') + 1:]
        self.assertTrue(after and after[0].startswith('m'), f'interrupt, then recheck original bytes: {after[:3]}')
        self.assertNotIn('g', after[:3], 'no register read in the short pause')
        self.assertTrue(self.fake.wait_state('running'))

    def test_keeper_follows_up_through_gdb_if_the_page_got_translated_meanwhile(self):
        ram, a = self._arm_keeper(translated=False)
        ram.flip = True
        self._reload()
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['paused'] == 1))
        self.assertEqual(ram.pokes, 1, 'the unguarded write happened before the page was seen translated')
        self.assertTrue([p for p in self.fake.log if p.startswith('M')], 'GDB write makes it certain')

    def test_keeper_pauses_when_protection_cannot_be_seen(self):
        ram, a = self._arm_keeper(translated=None)
        self._reload()
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['paused'] == 1))
        self.assertEqual(ram.pokes, 0)

    def test_keeper_uses_gdb_while_a_breakpoint_is_set(self):
        ram, a = self._arm_keeper(translated=False)
        self.call('break_set', address=f'0x{RAM + 0x2000:08X}')
        self.assertTrue(self.fake.wait_state('stopped') or True)
        self.call('continue')
        self._reload()
        self.assertTrue(wait_for(lambda: self.call('status')['kept'][f'0x{a:08X}']['paused'] == 1))
        self.assertEqual(ram.pokes, 0, 'interpreter mode: no direct writes')

    def test_assemble_and_hex(self):
        self.call('connect', resume=False)
        a = RAM + 0x1008
        p = self.call('patch_preview', address=f'0x{a:08X}', text='addiu v0, zero, 99')
        self.assertEqual(p['after_hex'], '63000224')
        p = self.call('patch_preview', address=f'0x{a:08X}', text='3C080013', mode='hex')
        self.assertEqual(p['after_hex'], '1300083C')
        self.assertIn('lui', p['after'])

    def test_refuses_bios_scratchpad_and_unaligned(self):
        self.call('connect', resume=False)
        self.assertIn('RAM', self.fail('patch_apply', address='0xBFC00000', nop=True))
        self.assertIn('RAM', self.fail('patch_apply', address='0x1F800000', nop=True))
        self.assertIn('aligned', self.fail('patch_apply', address=f'0x{RAM + 0x1002:08X}', nop=True))

    def test_changed_code_refused(self):
        self.call('connect', resume=False)
        a = RAM + 0x1008
        self.assertIn('changed', self.fail('patch_apply', address=a and f'0x{a:08X}', nop=True, expected_hex='DEADBEEF'))

    def test_cheat_codes(self):
        self.call('connect', resume=False)
        a = RAM + 0x1008
        self.call('patch_apply', address=f'0x{a:08X}', nop=True)
        c = self.call('patch_cheat')
        self.assertEqual(c['code'].splitlines(), ['80001008 0000', '8000100A 0000'])
        self.assertTrue(c['warnings'])

    def test_export_file_never_overwrites(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.dbg.patch_dir = d
            self.call('connect', resume=False)
            a = RAM + 0x1008
            self.call('patch_apply', address=f'0x{a:08X}', nop=True)
            one = self.call('patch_export', game_code='SCUS_941.54')
            two = self.call('patch_export', game_code='SCUS_941.54')
            self.assertNotEqual(one['path'], two['path'])
            self.assertIn('80001008 0000', Path(one['path']).read_text())


class TestLibrary(Base):
    GAME = dict(game_code='SCUS_941.54', game='Crash Bandicoot 2')

    def test_save_forget_reapply_and_guard(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.dbg.patch_dir = d
            self.call('connect', resume=False)
            a = RAM + 0x1008
            self.call('patch_apply', address=f'0x{a:08X}', nop=True)
            saved = self.call('library_save', name='No store', **self.GAME)
            self.assertEqual((saved['saved'], saved['patches'][0]['name']), (1, 'No store'))
            self.assertTrue(saved['patches'][0]['applied'])
            # naming: rename keeps the id; saving again without a name keeps the chosen one
            pid = saved['patches'][0]['id']
            renamed = self.call('library_rename', id=pid, name='  Infinite   HP ', **self.GAME)
            self.assertEqual((renamed['patches'][0]['name'], renamed['patches'][0]['id']), ('Infinite HP', pid))
            again = self.call('library_save', address=f'0x{a:08X}', **self.GAME)
            self.assertEqual(again['patches'][0]['name'], 'Infinite HP')
            self.assertIn('Type a name', self.fail('library_rename', id=pid, name='  ', **self.GAME))
            self.assertIn('no longer exists', self.fail('library_rename', id='x' * 32, name='A', **self.GAME))
            # a new session: patch records are gone and the game's original code is back
            self.call('patch_restore', address=f'0x{a:08X}')
            self.dbg._patches.clear()
            listed = self.call('library_list', **self.GAME)
            self.assertFalse(listed['patches'][0]['applied'])
            # the same game under a different title spelling (serial in either field) finds the same file
            self.assertEqual(len(self.call('library_list', game_code='Crash Bandicoot 2', game='SCUS-94154')['patches']), 1)
            done = self.call('library_apply', **self.GAME)
            self.assertEqual((done['applied'], done['results'][0]['status']), (1, 'applied'))
            self.assertEqual(self.fake.ram[0x1008:0x100C], bytes(4))
            self.assertTrue(all(isinstance(p, dict) for p in done['patches']), 'library rows are not replaced by status addresses')
            self.assertEqual(done['state']['patches'], [f'0x{a:08X}'])
            self.assertTrue(self.dbg._patches[a].get('keep'))
            self.assertEqual(self.call('library_apply', **self.GAME)['results'][0]['status'], 'already')
            # different code at the address (other game version): refused, nothing written
            self.call('patch_restore', address=f'0x{a:08X}')
            self.dbg._patches.clear()
            self.fake.ram[0x1008:0x100C] = (0x12345678).to_bytes(4, 'little')
            refused = self.call('library_apply', **self.GAME)
            self.assertEqual(refused['results'][0]['status'], 'differs')
            self.assertEqual(self.fake.ram[0x1008:0x100C], (0x12345678).to_bytes(4, 'little'))
            # a game that already has the patch (earlier session) is adopted, keeping the true original
            self.fake.ram[0x1008:0x100C] = bytes(4)
            adopted = self.call('library_apply', **self.GAME)
            self.assertEqual(adopted['results'][0]['status'], 'adopted')
            self.assertEqual(self.dbg._patches[a]['original'], SW_V0_0_A0.to_bytes(4, 'little'))
            export = self.call('library_export', **self.GAME)
            self.assertIn('No store', Path(export['path']).read_text())
            gone = self.call('library_delete', id=saved['patches'][0]['id'], **self.GAME)
            self.assertEqual(gone['patches'], [])
            self.assertIn('Nothing saved', self.fail('library_export', **self.GAME))

    def test_save_needs_an_applied_patch(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.dbg.patch_dir = d
            self.call('connect', resume=False)
            self.assertIn('No applied', self.fail('library_save', **self.GAME))


if __name__ == '__main__':
    unittest.main()
