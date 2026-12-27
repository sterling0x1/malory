"""GBA debugger backend: protocol tests against a model of the mGBA / VBA-M stubs.

These prove the client logic (parsing, chunking, interrupt rules, deferred stops, mode-locked
breakpoints, console packets, patch/export) -- NOT that the real emulators behave this way.
mGBA is additionally exercised for real in test_gba_debug_mgba.py. The VBA-M model is written from
VBA-M's source and has not been run against a real VBA-M."""
import base64
import sys
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from gba_fake_stub import EWRAM, IWRAM, ROM, FakeStub  # noqa: E402
from malory_azahar_gdb import assemble_arm  # noqa: E402
from malory_gba_debug import (GbaDebugError, GbaDebugger, build_ips, is_console_packet,  # noqa: E402
                                  parse_gba_registers, parse_stop, rom_offset)


def rom_with(*items):
    rom = bytearray(0x1000)
    for address, asm, thumb in items:
        code = assemble_arm(asm, address, thumb)
        rom[address - ROM:address - ROM + len(code)] = code
    return bytes(rom)


def wait_for(predicate, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return False


class Base(unittest.TestCase):
    flavor = 'mgba'

    def setUp(self):
        rom = rom_with((0x080000D0, 'str r2, [r0]', False), (0x080000E8, 'ldr r2, [r0]', False),
                       (0x08000200, 'str r2, [r0, #4]', True))
        self.stub = FakeStub(self.flavor, rom)
        self.dbg = GbaDebugger(self.flavor, port=self.stub.port)
        self.addCleanup(self.stub.close)
        self.addCleanup(self.dbg.close)

    def ok(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def err(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertFalse(reply['ok'], reply)
        return reply['error']

    def connect(self, resume=False):
        return self.ok('connect', port=self.stub.port, resume=resume)

    def set_hit_registers(self, pc=0x080000D4, r0=EWRAM + 0x100, thumb=False):
        self.stub.regs.update({'r0': r0, 'r1': 0x1388, 'r2': 0x1388, 'pc': pc, 'cpsr': 0x1F | (0x20 if thumb else 0)})


class ParseTests(unittest.TestCase):
    def test_registers_both_layouts(self):
        mgba = ''.join(f'{i:02x}000000' for i in range(16)) + '1f000000'
        regs = parse_gba_registers(mgba)
        self.assertEqual((regs['r3'], regs['pc'], regs['cpsr']), (3, 15, 0x1F))
        vbam = ''.join(f'{i:02x}000000' for i in range(16)) + '0' * (8 * 24 + 8) + '20000000'
        regs = parse_gba_registers(vbam)
        self.assertEqual((regs['lr'], regs['pc'], regs['cpsr']), (14, 15, 0x20))
        with self.assertRaises(GbaDebugError):
            parse_gba_registers('00' * 20)

    def test_stop_replies(self):
        self.assertEqual(parse_stop('S02')['reason'], 'interrupt')
        info = parse_stop('T05watch:02000100;')
        self.assertEqual((info['reason'], info['mode'], info['address']), ('watch', 'watch', 0x02000100))
        self.assertEqual(parse_stop('T05hwbreak:;')['reason'], 'break')
        self.assertEqual(parse_stop('S05')['reason'], 'trap')
        self.assertEqual(parse_stop('W00')['kind'], 'exit')
        inline = 'T05' + ''.join(f'{i:02x}:{i:02x}000000;' for i in range(15)) + '0f:d4000008;19:1f000000;'
        info = parse_stop(inline)
        self.assertEqual(info['registers']['pc'], 0x080000D4)
        self.assertEqual(info['registers']['cpsr'], 0x1F)
        self.assertIsNone(info['address'])

    def test_console_packets_are_not_replies(self):
        self.assertTrue(is_console_packet('O' + 'Breakpoint'.encode().hex()))
        self.assertFalse(is_console_packet('OK'))
        self.assertFalse(is_console_packet('00112233'))

    def test_ips_and_rom_offsets(self):
        ips = build_ips([(0xEC, bytes.fromhex('142042E2'))])
        self.assertEqual(ips, b'PATCH' + b'\x00\x00\xec' + b'\x00\x04' + bytes.fromhex('142042E2') + b'EOF')
        self.assertEqual(rom_offset(0x080000EC), 0xEC)
        self.assertEqual(rom_offset(0x0A0000EC), 0xEC)
        self.assertIsNone(rom_offset(0x02000100))
        with self.assertRaises(GbaDebugError):
            build_ips([(0x454F46, b'\x00')])


class MgbaProtocolTests(Base):
    def test_connect_stays_stopped_until_resumed(self):
        status = self.connect(resume=False)
        self.assertEqual((status['state'], status['stop_reason']), ('stopped', 'interrupt'))
        self.assertEqual(self.ok('continue')['state'], 'running')
        self.assertTrue(self.stub.wait_state('running'))

    def test_watch_hit_pauses_and_resolves_the_store(self):
        self.connect()
        self.set_hit_registers()
        self.ok('trace_start', address='0x02000100', mode='write', length=4, after_hit='pause')
        # mGBA ignores the Z length: exactly one byte-wide watchpoint is armed
        self.assertEqual(self.stub.watches, [(2, EWRAM + 0x100, 1)])
        self.assertTrue(self.stub.fire('watch', EWRAM + 0x100))
        self.assertTrue(wait_for(lambda: self.ok('status')['trace']['state'] == 'hit'))
        hit = self.ok('status')['trace']['hit']
        self.assertEqual(hit['pc'], '0x080000D4')
        self.assertEqual((hit['access']['address'], hit['access']['confirmed']), ('0x080000D0', True))
        self.assertEqual(self.stub.watches, [])

    def test_bare_s05_uses_the_armed_address(self):
        self.connect()
        self.set_hit_registers()
        self.ok('trace_start', address='0x02000100', mode='write', after_hit='pause')
        self.assertTrue(self.stub.fire(bare=True))
        self.assertTrue(wait_for(lambda: self.ok('status')['trace']['state'] == 'hit'))
        hit = self.ok('status')['trace']['hit']
        self.assertEqual(hit['data_address'], '0x02000100')
        self.assertTrue(hit['access']['confirmed'])

    def test_continue_mode_counts_and_resumes(self):
        self.connect()
        self.set_hit_registers(pc=0x080000EC)
        self.ok('trace_start', address='0x02000100', mode='read', after_hit='continue', seconds=30)
        for _ in range(3):
            self.assertTrue(wait_for(lambda: self.stub.fire('watch', EWRAM + 0x100, mode='rwatch')))
            self.assertTrue(wait_for(lambda: self.stub.state == 'running'))
        trace = self.ok('status')['trace']
        self.assertEqual(trace['total'], 3)
        self.assertEqual(trace['by_pc'][0]['count'], 3)
        self.assertEqual(trace['by_pc'][0]['access']['address'], '0x080000E8')
        self.assertEqual(trace['by_pc'][0]['access']['text'], 'ldr r2, [r0]')

    def test_trace_stop_interrupts_and_removes_the_watch(self):
        self.connect()
        self.ok('trace_start', address='0x02000100', mode='write', after_hit='continue')
        status = self.ok('trace_stop')
        self.assertEqual(status['trace']['state'], 'stopped')
        self.assertEqual(self.stub.watches, [])
        self.assertIn('^C', self.stub.log)
        self.assertEqual(status['state'], 'running')

    def test_stray_stop_reply_does_not_desynchronise_the_next_command(self):
        self.connect()
        self.stub.stray_before_g = 'S02'
        self.assertEqual(self.ok('registers')['pc'], '0x08000000')

    def test_read_limit_and_error_replies(self):
        self.connect()
        self.assertEqual(len(self.ok('memory_read', address='0x08000000', length=1500)['bytes']), 1500)
        self.assertIn('E01', self.err('memory_read', address='0x0F000000', length=4))

    def test_rom_and_ram_patches_verify_and_restore(self):
        self.connect()
        original = bytes(self.stub.mem[ROM][0xE8:0xEC])
        self.assertEqual(self.ok('patch_preview', address='0x080000E8', text='mov r2, #5')['region'], 'rom')
        applied = self.ok('patch_apply', address='0x080000E8', text='mov r2, #5')
        self.assertTrue(applied['verified'])
        self.assertEqual(bytes(self.stub.mem[ROM][0xE8:0xEC]), assemble_arm('mov r2, #5', 0x080000E8))
        self.ok('patch_apply', address='0x03000000', text='mov r6, #9')
        self.assertEqual(self.stub.mem[IWRAM][0:4], assemble_arm('mov r6, #9', 0x03000000))
        cheat = self.ok('patch_cheat')
        ips = base64.b64decode(cheat['ips'])
        self.assertEqual(ips, build_ips([(0xE8, assemble_arm('mov r2, #5', 0x080000E8))]))
        self.assertEqual(cheat['ram_patches'][0]['address'], '0x03000000')
        self.assertEqual(cheat['code'], '')
        self.ok('patch_restore', address='0x080000E8')
        self.assertEqual(bytes(self.stub.mem[ROM][0xE8:0xEC]), original)

    def test_stale_preview_is_rejected(self):
        self.connect()
        self.stub.mem[ROM][0xE8:0xEC] = b'\x01\x02\x03\x04'
        self.assertIn('Code changed', self.err('patch_apply', address='0x080000E8', text='nop', expected_hex='00209E5'))

    def test_breakpoints_in_either_mode(self):
        self.connect()
        self.ok('break_set', address='0x08000200', thumb=True)      # mGBA has no mode restriction
        self.assertEqual(self.stub.breaks[0][0], 0x08000200)
        self.assertEqual(self.ok('status')['breakpoints'], ['0x08000200'])
        self.ok('break_clear', address='0x08000200')
        self.assertEqual(self.stub.breaks, [])

    def test_thumb_hit_resolves_the_thumb_store(self):
        self.connect()
        self.set_hit_registers(pc=0x08000202, thumb=True)
        self.stub.regs['r2'] = 7
        self.ok('trace_start', address='0x02000104', mode='write', after_hit='pause')
        self.stub.fire('watch', EWRAM + 0x104)
        self.assertTrue(wait_for(lambda: self.ok('status')['trace']['state'] == 'hit'))
        hit = self.ok('status')['trace']['hit']
        self.assertTrue(hit['thumb'])
        self.assertEqual((hit['access']['address'], hit['access']['confirmed']), ('0x08000200', True))

    def test_disconnect_clears_watch_and_breaks(self):
        self.connect()
        self.ok('trace_start', address='0x02000100', mode='write', after_hit='pause')
        self.ok('disconnect')
        self.assertEqual(self.stub.watches, [])
        self.assertIn('D', self.stub.log)


class VbamProtocolTests(Base):
    """Modelled from VBA-M's source; not run against a real VBA-M."""
    flavor = 'vbam'

    def test_connect_leaves_the_game_stopped_with_registers_inline(self):
        status = self.connect()
        self.assertEqual(status['state'], 'stopped')
        self.assertFalse(status['capabilities']['interrupt'])
        self.assertEqual(self.stub.violations, [])

    def test_pause_is_refused_with_instructions(self):
        self.connect(resume=True)
        self.assertTrue(self.stub.wait_state('running'))
        self.assertIn('Break into GDB', self.err('pause'))
        self.assertNotIn('^C', self.stub.log)

    def test_cannot_arm_a_watch_while_running(self):
        self.connect(resume=True)
        self.assertTrue(self.stub.wait_state('running'))
        self.assertIn('Break into GDB', self.err('trace_start', address='0x02000100', mode='write'))
        self.assertEqual(self.stub.violations, [])

    def test_watch_hit_uses_inline_registers_and_skips_console_output(self):
        self.connect()
        self.set_hit_registers()
        self.ok('trace_start', address='0x02000100', mode='write', length=4, after_hit='pause')
        self.assertEqual(self.stub.watches, [(2, EWRAM + 0x100, 4)])   # per-byte range is honoured
        self.assertTrue(self.stub.fire('watch', console='Breakpoint (on write) address 02000100'))
        self.assertTrue(wait_for(lambda: self.ok('status')['trace']['state'] == 'hit'))
        status = self.ok('status')
        hit = status['trace']['hit']
        self.assertEqual(hit['data_address'], '0x02000100')       # not in the VBA-M stop reply
        self.assertEqual((hit['pc'], hit['access']['address']), ('0x080000D4', '0x080000D0'))
        self.assertIn('Breakpoint', ' '.join(status['console']))
        self.assertEqual(self.stub.violations, [])

    def test_continue_mode_runs_and_stop_is_deferred_to_the_next_stop(self):
        self.connect()
        self.set_hit_registers(pc=0x080000EC)
        self.ok('trace_start', address='0x02000100', mode='read', after_hit='continue', seconds=30)
        self.assertTrue(wait_for(lambda: self.stub.fire('watch')))
        self.assertTrue(wait_for(lambda: self.stub.state == 'running' and self.ok('status')['trace'].get('total') == 1))
        stopping = self.ok('trace_stop')
        self.assertEqual(stopping['trace']['state'], 'stopping')       # cannot pause VBA-M
        self.assertEqual(self.stub.violations, [])
        self.assertNotIn('^C', self.stub.log)
        self.assertEqual(len(self.stub.watches), 1)                    # still armed until it stops
        self.assertTrue(wait_for(lambda: self.stub.fire('watch')))     # the next stop (a final hit)
        self.assertTrue(wait_for(lambda: self.ok('status')['trace']['state'] == 'stopped'))
        self.assertEqual(self.stub.watches, [])
        self.assertTrue(self.stub.wait_state('running'))
        self.assertEqual(self.stub.violations, [])

    def test_breakpoint_only_arms_for_the_cpu_mode(self):
        self.connect()
        self.assertIn('Thumb', self.err('break_set', address='0x08000200', thumb=True))
        self.assertEqual(self.stub.breaks, [])
        self.ok('break_set', address='0x080000D0', thumb=False)
        self.assertEqual(self.stub.breaks, [(0x080000D0, False)])
        self.stub.regs['cpsr'] |= 0x20
        self.dbg._regs = None
        self.ok('break_set', address='0x08000200', thumb=True)
        self.assertEqual(self.stub.breaks[-1], (0x08000200, True))

    def test_rom_and_ram_patches_both_work(self):
        self.connect()
        self.ok('patch_apply', address='0x080000E8', text='mov r2, #5')
        self.assertEqual(bytes(self.stub.mem[ROM][0xE8:0xEC]), assemble_arm('mov r2, #5', 0x080000E8))
        self.ok('patch_apply', address='0x03000000', text='mov r6, #9')
        self.assertEqual(self.stub.mem[IWRAM][0:4], assemble_arm('mov r6, #9', 0x03000000))

    def test_connection_loss_explains_the_fortify_crash(self):
        self.connect()
        self.stub.sock.close()
        reply = self.dbg.request('registers')
        self.assertFalse(reply['ok'])
        self.assertIn('buffer overflow', reply['error'])

    def test_long_writes_are_chunked_under_the_packet_limit(self):
        self.connect()
        self.dbg._gdb_write(EWRAM, bytes(range(256)) * 3)
        writes = [p for p in self.stub.log if p.startswith('M')]
        self.assertGreaterEqual(len(writes), 4)
        self.assertTrue(all(len(p) <= 1000 for p in writes))
        self.assertEqual(self.stub.mem[EWRAM][:768], bytes(range(256)) * 3)

    def test_registers_through_the_vbam_g_layout(self):
        self.connect()
        self.stub.regs.update({'r4': 0xDEADBEEF, 'pc': 0x080000E8, 'cpsr': 0x1F})
        regs = {k: v for k, v in self.ok('registers')['registers']}
        self.assertTrue(regs['r4'].startswith('0xDEADBEEF'))
        self.assertEqual(self.ok('registers')['pc'], '0x080000E8')


class RowActionTests(Base):
    """Backend support for acting on a disassembly row: ARMv4T-safe NOPs and row flags."""

    def test_nop_is_valid_for_arm7tdmi_in_both_modes(self):
        self.connect()
        self.assertEqual(self.ok('patch_preview', address='0x080000E8', text='nop')['after_hex'], '0000A0E1')
        self.assertEqual(self.ok('patch_preview', address='0x08000200', text='nop', thumb=True)['after_hex'], 'C046')
        self.assertEqual(self.ok('patch_preview', address='0x08000200', nop=True, thumb=True, size=4,
                                 text='x')['after_hex'], 'C046C046')   # a 4-byte Thumb BL becomes two NOPs
        applied = self.ok('patch_apply', address='0x08000200', nop=True, thumb=True, text='')
        self.assertEqual(applied['after_hex'], 'C046')
        self.assertEqual(bytes(self.stub.mem[ROM][0x200:0x202]), bytes.fromhex('c046'))

    def test_thumb2_encodings_are_refused(self):
        self.connect()
        for kwargs in ({'text': 'nop.w'}, {'text': 'movw r0, #1'}, {'text': 'BF00', 'mode': 'hex'},
                       {'text': 'F240 0001', 'mode': 'hex'}):
            reply = self.dbg.request('patch_preview', {'address': '0x08000200', 'thumb': True, **kwargs})
            self.assertFalse(reply['ok'], kwargs)
            self.assertIn('Thumb', reply['error'], kwargs)
        self.assertTrue(self.dbg.request('patch_preview', {'address': '0x08000200', 'thumb': True,
                                                           'text': 'adds r2, #1'})['ok'])

    def test_rows_carry_mode_breakpoint_and_patch_state(self):
        self.connect()
        self.ok('break_set', address='0x080000E8')
        self.ok('patch_apply', address='0x080000D0', text='mov r2, #5')
        rows = {r['address']: r for r in self.ok('disassemble', address='0x080000D0', before=0, count=8)['rows']}
        self.assertTrue(all(r['thumb'] is False for r in rows.values()))
        self.assertTrue(rows['0x080000E8'].get('breakpoint'))
        self.assertNotIn('breakpoint', rows['0x080000D4'])
        self.assertTrue(rows['0x080000D0']['patched'])
        self.assertEqual(rows['0x080000D0']['original_hex'], assemble_arm('str r2, [r0]', 0x080000D0).hex().upper())
        self.ok('break_clear', address='0x080000E8')
        again = {r['address']: r for r in self.ok('disassemble', address='0x080000D0', before=0, count=8)['rows']}
        self.assertNotIn('breakpoint', again['0x080000E8'])


class FortifyGuardTests(unittest.TestCase):
    """A VBA-M build with _FORTIFY_SOURCE aborts on the first reply; refuse BEFORE sending anything."""

    def setUp(self):
        self.stub = FakeStub('vbam', rom_with((0x080000E8, 'ldr r2, [r0]', False)))
        self.dbg = GbaDebugger('vbam', port=self.stub.port)
        self.addCleanup(self.stub.close)
        self.addCleanup(self.dbg.close)

    def test_fortified_vbam_is_refused_without_sending_a_single_packet(self):
        import malory_gba_debug as module
        with mock.patch.object(module, 'vbam_build_state', return_value='fortified'):
            reply = self.dbg.request('connect', {'port': self.stub.port, 'pid': 4242})
        self.assertFalse(reply['ok'])
        self.assertIn('_FORTIFY_SOURCE', reply['error'])
        time.sleep(0.1)
        self.assertEqual(self.stub.log, [])

    def test_override_still_connects(self):
        import malory_gba_debug as module
        with mock.patch.object(module, 'vbam_build_state', return_value='fortified'):
            self.assertTrue(self.dbg.request('connect', {'port': self.stub.port, 'pid': 4242,
                                                         'allow_fortified': True, 'resume': False})['ok'])

    def test_unverifiable_build_is_refused_like_a_fortified_one(self):
        import malory_gba_debug as module
        with mock.patch.object(module, 'vbam_build_state', return_value='unknown'):
            reply = self.dbg.request('connect', {'port': self.stub.port, 'pid': 4242, 'resume': False})
        self.assertFalse(reply['ok'])
        self.assertIn('Native mode', reply['error'])
        time.sleep(0.1)
        self.assertEqual(self.stub.log, [])

    def test_verified_clean_build_connects(self):
        import malory_gba_debug as module
        with mock.patch.object(module, 'vbam_build_state', return_value='clean'):
            self.assertTrue(self.dbg.request('connect', {'port': self.stub.port, 'pid': 4242, 'resume': False})['ok'])

    def test_mgba_is_never_blocked_by_the_vbam_guard(self):
        import malory_gba_debug as module
        stub = FakeStub('mgba', rom_with((0x080000E8, 'ldr r2, [r0]', False)))
        self.addCleanup(stub.close)
        dbg = GbaDebugger('mgba', port=stub.port)
        self.addCleanup(dbg.close)
        with mock.patch.object(module, 'vbam_fortified', return_value=True):
            self.assertTrue(dbg.request('connect', {'port': stub.port, 'pid': 4242, 'resume': False})['ok'])

    def test_elf_reader_flags_fortified_imports(self):
        import malory_gba_debug as module
        self.assertIsNone(module.elf_fortify_imports('/nonexistent/binary'))
        self.assertIsNone(module.elf_fortify_imports(__file__))            # not an ELF file
        self.assertEqual(module.elf_fortify_imports('/bin/true') is None, False)


if __name__ == '__main__':
    unittest.main()
