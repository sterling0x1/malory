"""End-to-end packet tests for isolated Eden guest ARM64 debugging."""
import importlib.util
import pathlib
import socket
import struct
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('malory_eden_guest', ROOT / 'malory_eden_guest.py')
guest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest)


class FakeEdenStub(threading.Thread):
    def __init__(self, channel):
        super().__init__(daemon=True)
        self.channel = channel
        self.pc = 0x7100000000
        self.running = False
        self.commands = []
        self.fastmem_enabled = True
        self.memory_patches = {}
        self.module_base = 0x7100000000
        self.program_id = '0x0100000000010000'
        self.modules_named = True

    def _recv(self):
        item = self.channel.recv(1)
        if not item:
            return None
        if item == b'\x03':
            return 'interrupt'
        if item != b'$':
            return 'ack'
        content = bytearray()
        while True:
            item = self.channel.recv(1)
            if not item:
                return None
            if item == b'#':
                break
            content.extend(item)
        self.channel.recv(2)
        self.channel.sendall(b'+')
        return content.decode('ascii')

    def _reply(self, text):
        data = text.encode('ascii')
        self.channel.sendall(b'$' + data + b'#' + f'{sum(data) & 255:02x}'.encode())

    def run(self):
        try:
            while True:
                cmd = self._recv()
                if cmd is None:
                    return
                if cmd == 'ack':
                    continue
                self.commands.append(cmd)
                if cmd.startswith('qSupported:'):
                    self._reply('PacketSize=1000;qXfer:features:read+')
                elif cmd == '?':
                    self._reply('S05')
                elif cmd == 'g':
                    registers = list(range(31)) + [0x7000FF00, self.pc]
                    self._reply(b''.join(struct.pack('<Q', n) for n in registers).hex())
                elif cmd == 'qRcmd,666173746d656d':
                    report = ('Region bits: 39\nHost address: 0x700000000000 - 0x707fffffffff\n'
                              if self.fastmem_enabled else 'Fastmem is not enabled.\n')
                    self._reply(report.encode('ascii').hex())
                elif cmd in ('qRcmd,696e666f', 'qRcmd,67657420696e666f'):
                    report = (f'Process:     0x51 (Application)\nProgram Id:  {self.program_id}\nLayout:\n'
                              '  Alias: 0x100 - 0x200\nModules:\n')
                    if self.modules_named:
                        report += f'  0x{self.module_base:010x} - 0x{self.module_base + 0xffff:010x} Bravely.nss\n'
                    self._reply(report.encode('ascii').hex())
                elif cmd in ('qRcmd,6d617070696e6773', 'qRcmd,676574206d617070696e6773'):
                    report = (f'Mappings:\n  0x{self.module_base:010x} - '
                              f'0x{self.module_base + 0xffff:010x} r-x Code ----- [0, 0]\n')
                    self._reply(report.encode('ascii').hex())
                elif cmd.startswith('m'):
                    at = int(cmd[1:].split(',')[0], 16)
                    length = int(cmd.split(',')[1], 16)
                    data = bytes.fromhex(('1f2003d5c0035fd6' + '1f2003d5' * 40)[:length * 2])
                    for pos, word in self.memory_patches.items():
                        if at <= pos and pos + 4 <= at + len(data):
                            offset = pos - at
                            data = data[:offset] + word + data[offset + 4:]
                    self._reply(data.hex())
                elif cmd.startswith('M'):
                    loc, hexdata = cmd[1:].split(':', 1)
                    at, size = (int(x, 16) for x in loc.split(','))
                    if size != 4 or len(hexdata) != 8:
                        self._reply('E01')
                    else:
                        self.memory_patches[at] = bytes.fromhex(hexdata)
                        self._reply('OK')
                elif cmd == 's':
                    self.pc += 4
                    self._reply('S05')
                elif cmd == 'c':
                    if self.pc in getattr(self, 'breaks', set()):
                        self._reply('S05')          # continuing ON a breakpoint stops again at once
                    else:
                        self.running = True
                elif cmd.startswith(('Z0,', 'z0,')):
                    self.breaks = getattr(self, 'breaks', set())
                    address = int(cmd.split(',')[1], 16)
                    (self.breaks.add if cmd[0] == 'Z' else self.breaks.discard)(address)
                    self._reply('OK')
                elif cmd.startswith(('Z2,', 'Z3,', 'Z4,', 'z2,', 'z3,', 'z4,')):
                    self._reply('OK')
                elif cmd == 'interrupt':
                    self.running = False
                    self._reply('S02')
                else:
                    self._reply('')
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.channel.close()


class EdenGuestDebuggerTests(unittest.TestCase):
    def setUp(self):
        self.client, peer = socket.socketpair()
        self.stub = FakeEdenStub(peer)
        self.stub.start()
        self.debugger = guest.EdenGuestDebugger()
        self.patcher = mock.patch.object(guest.socket, 'create_connection', return_value=self.client)
        self.patcher.start()

    def tearDown(self):
        self.debugger.close()
        self.client.close()
        self.patcher.stop()
        self.stub.join(timeout=2)

    def request(self, action, args=None):
        reply = self.debugger.request(action, args or {})
        self.assertTrue(reply['ok'], reply.get('error'))
        return reply['result']

    def wait_trace(self, expected, limit=2):
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            status = self.request('status')
            if status['trace']['state'] == expected:
                return status
            time.sleep(0.02)
        self.fail('Auto Trace never reached ' + expected + ': ' + str(self.request('status')['trace']))

    def test_guest_connect_inspect_step_resume(self):
        info = self.request('connect')
        self.assertTrue(info['connected'])
        self.assertEqual(info['architecture'], 'aarch64')
        self.assertEqual(info['state'], 'stopped')
        regs = self.request('registers')
        self.assertEqual(regs['registers']['X0'], '0x0000000000000000')
        self.assertEqual(regs['registers']['X30'], '0x000000000000001E')
        self.assertEqual(regs['registers']['SP'], '0x000000007000FF00')
        self.assertEqual(regs['pc'], '0x0000007100000000')
        code = self.request('disassemble', {'address': 'PC', 'count': 3})
        self.assertEqual(code['instructions'][0]['mnemonic'], 'nop')
        self.assertEqual(code['instructions'][1]['mnemonic'], 'ret')
        self.assertEqual(len(code['instructions']), 3)
        self.request('step')
        self.assertEqual(self.request('registers')['pc'], '0x0000007100000004')
        self.request('continue')
        self.assertEqual(self.request('status')['state'], 'running')
        self.assertFalse(self.debugger.request('registers')['ok'])
        self.request('pause')
        self.assertEqual(self.request('status')['state'], 'stopped')
        self.request('disconnect')
        self.assertEqual(self.request('status')['state'], 'disconnected')
        self.assertIn('c', self.stub.commands)

    def test_module_relative_address_survives_guest_relocation(self):
        self.request('connect')
        saved = self.request('module_at', {'address': '0x7100000008'})
        self.assertEqual(saved['locator']['offset'], 8)
        self.assertEqual(saved['locator']['name'], 'Bravely.nss')
        self.assertEqual(self.request('resolve_patch_address', saved)['address'], '0x7100000008')
        self.stub.module_base = 0x7200000000
        self.assertEqual(self.request('resolve_patch_address', saved)['address'], '0x7200000008')
        self.stub.program_id = '0x0200000000010000'
        failed = self.debugger.request('resolve_patch_address', saved)
        self.assertFalse(failed['ok'])
        self.assertIn('Program ID', failed['error'])

    def test_mapping_fallback_for_unlabelled_guest_code(self):
        self.stub.modules_named = False
        self.request('connect')
        saved = self.request('module_at', {'address': '0x710000000C'})
        self.assertEqual(saved['locator']['kind'], 'code_mapping')
        self.stub.module_base = 0x7200000000
        self.assertEqual(self.request('resolve_patch_address', saved)['address'], '0x720000000C')

    def test_guardrails_and_no_auto_connect(self):
        self.assertFalse(self.debugger.request('registers')['ok'])
        self.assertFalse(self.debugger.request('random-packet')['ok'])
        self.request('connect')
        self.assertFalse(self.debugger.request('connect')['ok'])
        self.assertFalse(self.debugger.request('disassemble', {'address': '0x1002'})['ok'])
        self.assertFalse(self.debugger.request('disassemble', {'address': 'PC', 'count': 300})['ok'])
        self.assertFalse(self.debugger.request('disassemble', {'address': '-1'})['ok'])
        # Rejected actions never leave the debugger disconnected or the guest running.
        self.assertEqual(self.request('status')['state'], 'stopped')

    def test_arm64_patch_preview_apply_and_guarded_restore(self):
        self.request('connect')
        at = '0x7100000000'
        preview = self.request('patch_preview', {
            'address': at, 'expected': '1F2003D5', 'mode': 'asm', 'text': 'ret'})
        self.assertEqual(preview['before_word'], '0xD503201F')
        self.assertEqual(preview['after'], 'C0035FD6')
        self.assertEqual(self.request('disassemble', {'address': at, 'count': 1})['instructions'][0]['mnemonic'], 'nop')
        changed = self.request('patch_apply', {'address': at, 'token': preview['token']})
        self.assertTrue(changed['patched'])
        self.assertEqual(self.stub.memory_patches[int(at,16)], bytes.fromhex('c0035fd6'))
        self.assertEqual(self.request('status')['patches'], [at.upper().replace('X', 'x')])
        self.assertFalse(self.debugger.request('patch_apply', {'address': at, 'token': preview['token']})['ok'])
        self.assertFalse(self.debugger.request('patch_preview', {'address': at, 'expected': 'C0035FD6',
                                                                'mode': 'asm', 'text': 'nop'})['ok'])
        restored = self.request('patch_restore', {'address': at})
        self.assertTrue(restored['restored'])
        self.assertEqual(self.request('status')['patches'], [])
        self.assertEqual(self.stub.memory_patches[int(at,16)], bytes.fromhex('1f2003d5'))

    def test_arm64_patch_rejects_stale_code_and_invalid_asm(self):
        self.request('connect')
        at = '0x7100000000'
        self.assertFalse(self.debugger.request('patch_preview', {
            'address': at, 'expected': 'C0035FD6', 'mode': 'asm', 'text': 'nop'})['ok'])
        self.assertTrue(self.debugger.request('patch_preview', {
            'address': at, 'expected': '1F2003D5', 'mode': 'asm', 'text': 'ldr x0, [x1]'})['ok'],
            'The full ARM64 editor now supports memory-load instructions')
        self.assertFalse(self.debugger.request('patch_preview', {
            'address': at, 'expected': '1F2003D5', 'mode': 'asm', 'text': 'ldr x0, [bad]'})['ok'])
        preview = self.request('patch_preview', {
            'address': at, 'expected': '1F2003D5', 'mode': 'hex', 'text': 'D65F03C0'})
        self.stub.memory_patches[int(at, 16)] = bytes.fromhex('c0035fd6')
        self.assertFalse(self.debugger.request('patch_apply', {'address': at, 'token': preview['token']})['ok'])
        self.assertEqual(self.request('status')['patches'], [])

    def test_arm64_branch_encoding_and_watchpoint_patch_exclusion(self):
        self.request('connect')
        at = '0x7100000000'
        preview = self.request('patch_preview', {
            'address': at, 'expected': '1F2003D5', 'mode': 'asm', 'text': 'b 0x7100000010'})
        self.assertEqual(preview['after_word'], '0x14000004')
        self.request('watch_set', {'address': '0x7100001000', 'length': 4, 'mode': 'write'})
        self.assertFalse(self.debugger.request('patch_apply', {'address': at, 'token': preview['token']})['ok'])

    def test_persistent_patch_snapshot_apply_restore_and_fingerprint_guards(self):
        self.request('connect')
        at = '0x7100000000'
        preview = self.request('patch_preview', {'address': at,
            'expected': '1F2003D5', 'mode': 'asm', 'text': 'ret'})
        self.request('patch_apply', {'address': at, 'token': preview['token']})
        saved = self.request('patch_snapshot', {'address': at})
        self.assertEqual(saved['original_bytes'], '1F2003D5')
        self.assertEqual(saved['replacement_bytes'], 'C0035FD6')
        self.assertEqual(saved['context_bytes'][32:40], '1F2003D5')
        arguments = {'address': at, 'original_bytes': saved['original_bytes'],
                     'replacement_bytes': saved['replacement_bytes'],
                     'context_bytes': saved['context_bytes']}
        self.assertEqual(self.request('program_identity')['program_id'], '0x0100000000010000')
        self.assertEqual(self.request('patch_saved_inspect', arguments)['state'], 'enabled')
        self.assertEqual(self.request('patch_saved_restore', arguments)['after'], '1F2003D5')
        self.assertEqual(self.request('patch_saved_inspect', arguments)['state'], 'disabled')
        self.assertEqual(self.request('patch_saved_apply', arguments)['after'], 'C0035FD6')
        self.assertEqual(self.request('patch_saved_inspect', arguments)['state'], 'enabled')
        self.assertTrue(self.request('patch_saved_apply', arguments)['already_set'])
        self.assertEqual(self.request('patch_saved_restore', arguments)['after'], '1F2003D5')
        self.stub.memory_patches[int(at,16)] = bytes.fromhex('00000000')
        self.assertEqual(self.request('patch_saved_inspect', arguments)['state'], 'mismatch')
        self.assertFalse(self.debugger.request('patch_saved_apply', arguments)['ok'])

    def test_resolve_selected_host_alias_using_guest_fastmem_and_live_bytes(self):
        self.request('connect')
        verified=self.request('resolve_address',{
            'host_aliases':['0x700000001000','0x800000001000'],
            'live_raw_hex':'1f2003d5'})
        self.assertEqual(verified['addresses'],['0x1000'])
        self.assertTrue(verified['verified'])
        self.assertIn('qRcmd,666173746d656d',self.stub.commands)
        self.assertIn('m1000,4',self.stub.commands)
        invalid=self.debugger.request('resolve_address',{
            'host_aliases':['0x700000001000'], 'live_raw_hex':'00112233'})
        self.assertFalse(invalid['ok'],'wrong guest bytes must not produce a guessed VA')
        self.assertFalse(self.debugger.request('resolve_address',{
            'host_aliases':['0x800000001000'], 'live_raw_hex':'1f2003d5'})['ok'])
        self.assertEqual(self.request('status')['state'],'stopped')
        self.assertEqual(self.request('status')['watchpoints'],[])

    def test_resolve_refuses_guest_fastmem_disabled(self):
        self.stub.fastmem_enabled=False
        self.request('connect')
        reply=self.debugger.request('resolve_address',{
            'host_aliases':['0x700000001000'],'live_raw_hex':'1f2003d5'})
        self.assertFalse(reply['ok'])
        self.assertIn('disabled',reply['error'])

    def test_guest_watchpoints_and_nonblocking_hit_poll(self):
        self.request('connect')
        for invalid in ['+0x50', '0x1001', '0x', '0xFFFFFFFFFFFFFFFFF']:
            result = self.debugger.request('watch_set', {'address': invalid, 'mode': 'write', 'length': 4})
            self.assertFalse(result['ok'], invalid)
        point = self.request('watch_set', {'address': '0x7100001000', 'length': 4, 'mode': 'write'})
        self.assertEqual(point['watchpoints'][0]['address'], '0x7100001000')
        self.assertIn('Z2,7100001000,4', self.stub.commands)
        self.assertFalse(self.debugger.request('watch_set', {
            'address': '0x7100001004', 'length': 4, 'mode': 'access'})['ok'])
        self.request('continue')
        # After 'c' the stub sends only an ACK. status must never block for
        # three seconds or disconnect while the game is still running.
        self.assertEqual(self.request('status')['state'], 'running')
        self.stub._reply('T05watch:7100001000;thread:1;')
        info = self.request('status')
        self.assertEqual(info['state'], 'stopped')
        self.assertEqual(info['hits'][-1]['address'], '0x7100001000')
        self.assertEqual(info['hits'][-1]['mode'], 'watch')
        self.request('watch_remove')
        self.assertEqual(self.request('status')['watchpoints'], [])
        self.assertIn('z2,7100001000,4', self.stub.commands)

    def test_watchpoint_cleanup_on_disconnect(self):
        self.request('connect')
        self.request('watch_set', {'address':'0x1000', 'length':8, 'mode':'access'})
        self.request('disconnect')
        self.assertIn('z4,1000,8', self.stub.commands)
        self.assertEqual(self.request('status')['watchpoints'], [])

    def test_automatic_trace_connect_resolve_arm_hit_capture_and_resume(self):
        status = self.request('trace_start', {
            'host_aliases': ['0x700000001000'], 'live_raw_hex': '1f2003d5',
            'length': 4, 'mode': 'write', 'timeout_seconds': 3})
        self.assertEqual(status['state'], 'running')
        self.assertEqual(status['trace']['state'], 'armed')
        self.assertEqual(status['trace']['address'], '0x1000')
        self.assertIn('Z2,1000,4', self.stub.commands)
        # A GDB trap must be consumed by the background worker even if the
        # frontend makes no status requests after starting the trace.
        self.stub._reply('T05watch:1000;thread:1;')
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and self.debugger._trace['state'] == 'armed':
            time.sleep(0.02)
        status = self.request('status')
        self.assertEqual(status['trace']['state'], 'hit')
        self.assertEqual(status['state'], 'running')
        self.assertFalse(status['watchpoints'])
        self.assertEqual(status['trace']['capture']['pc'], '0x0000007100000000')
        self.assertEqual(status['trace']['capture']['registers']['X1'], '0x0000000000000001')
        self.assertEqual(status['trace']['capture']['registers']['X21'], '0x0000000000000015')
        self.assertEqual(status['trace']['capture']['registers']['SP'], '0x000000007000FF00')
        self.assertEqual(len(status['trace']['capture']['instructions']), 30)
        self.assertIn('z2,1000,4', self.stub.commands)
        self.assertEqual(self.stub.commands[-1], 'c', 'guest must resume automatically after a hit')

    def _wait(self, cond, seconds=2):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not cond():
            time.sleep(0.01)

    def test_keep_playing_logs_every_hit_and_resumes(self):
        status = self.request('trace_start', {
            'host_aliases': ['0x700000001000'], 'live_raw_hex': '1f2003d5',
            'length': 4, 'mode': 'write', 'timeout_seconds': 5, 'after_hit': 'continue'})
        self.assertEqual(status['trace']['after_hit'], 'continue')
        for n in range(1, 4):
            self.stub._reply('T05watch:1000;thread:1;')
            self._wait(lambda: self.debugger._trace.get('total') == n and self.debugger._state == 'running')
        trace = self.request('status')['trace']
        self.assertEqual(trace['state'], 'armed', 'keep playing: still watching after hits')
        self.assertEqual(trace['total'], 3)
        self.assertEqual([(e['pc'], e['count']) for e in trace['by_pc']], [('0x0000007100000000', 3)])
        self.assertEqual(len(trace['by_pc'][0]['instructions']), 30, 'code captured once per instruction')
        self.assertNotIn('z2,1000,4', self.stub.commands, 'watchpoint stays armed')
        self.assertEqual(self.stub.commands[-1], 'c', 'the game is resumed after every hit')
        self.stub._reply('T05watch:2000;thread:1;')
        self._wait(lambda: self.debugger._trace.get('other') == 1)
        self.assertEqual(self.request('status')['trace']['total'], 3, 'a stop for another address is not a hit')
        self.request('trace_stop')
        self.assertIn('z2,1000,4', self.stub.commands)

    def test_breakpoint_set_hit_continue_and_clear(self):
        self.request('connect')
        self.request('continue')
        status = self.request('break_set', {'address': '0x7100000004'})
        self.assertEqual(status['breakpoints'], ['0x7100000004'])
        self.assertEqual(status['state'], 'running', 'setting a breakpoint leaves the game running')
        self._wait(lambda: self.stub.running)      # the fake has processed the resume
        self.stub.running = False
        self.stub.pc = 0x7100000004
        self.stub._reply('T05thread:1;')              # the game reaches the breakpoint
        self._wait(lambda: self.request('status')['state'] == 'stopped')
        status = self.request('status')
        self.assertEqual(status['break_hit'], '0x7100000004')
        reply = self.debugger.request('continue', {})
        self.assertTrue(reply['ok'], (reply.get('error'), self.stub.commands[-8:]))
        self._wait(lambda: self.stub.commands[-1] == 'c')
        self.assertEqual(self.stub.commands[-4:], ['z0,7100000004,4', 's', 'Z0,7100000004,4', 'c'],
                         'lift, step, re-arm, continue (else it stops on the same breakpoint)')
        self.request('pause')
        status = self.request('break_clear', {'address': '0x7100000004'})
        self.assertEqual(status['breakpoints'], [])
        self.request('disconnect')

    def test_find_reads_arms_a_read_watchpoint(self):
        self.request('trace_start', {'host_aliases': ['0x700000001000'], 'live_raw_hex': '1f2003d5',
                                     'length': 4, 'mode': 'read', 'timeout_seconds': 3})
        self.assertIn('Z3,1000,4', self.stub.commands)
        self.request('trace_stop')

    def test_automatic_trace_cancel_restores_guest_execution(self):
        self.request('trace_start', {'guest_address': '0x2000', 'length': 4})
        blocked = self.debugger.request('pause')
        self.assertFalse(blocked['ok'])
        self.assertIn('Auto Trace owns', blocked['error'])
        status = self.request('trace_stop')
        self.assertEqual(status['trace']['state'], 'canceled')
        self.assertEqual(status['state'], 'running')
        self.assertFalse(status['watchpoints'])
        self.assertIn('interrupt', self.stub.commands)
        self.assertIn('z2,2000,4', self.stub.commands)
        for _ in range(30):
            if self.stub.commands[-1] == 'c':
                break
            time.sleep(0.005)
        self.assertEqual(self.stub.commands[-1], 'c')

    def test_automatic_trace_timeout_releases_watchpoint_without_ui(self):
        status = self.request('trace_start', {'guest_address': '0x3000', 'length': 4,
                                              'timeout_seconds': 1})
        self.assertEqual(status['trace']['state'], 'armed')
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and self.debugger._trace['state'] == 'armed':
            time.sleep(0.025)
        status = self.request('status')
        self.assertEqual(status['trace']['state'], 'timed_out')
        self.assertEqual(status['state'], 'running')
        self.assertEqual(status['watchpoints'], [])
        for _ in range(60):                       # the fake stub records commands on its own thread
            if self.stub.commands[-1] == 'c':
                break
            time.sleep(0.005)
        self.assertEqual(self.stub.commands[-1], 'c')

    def test_automatic_trace_unrelated_stop_disarms_and_resumes(self):
        self.request('trace_start', {'guest_address': '0x4000', 'length': 4})
        self.stub._reply('S05')
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and self.debugger._trace['state'] == 'armed':
            time.sleep(0.02)
        status = self.request('status')
        self.assertEqual(status['trace']['state'], 'interrupted')
        self.assertEqual(status['state'], 'running')
        self.assertEqual(status['watchpoints'], [])
        self.assertIn('z2,4000,4', self.stub.commands)

    def test_automatic_trace_rejects_unverified_mapping_and_resumes_guest(self):
        result = self.debugger.request('trace_start', {
            'host_aliases': ['0x800000001000'], 'live_raw_hex': '1f2003d5',
            'length': 4})
        self.assertFalse(result['ok'])
        self.assertIn('No Eden guest alias', result['error'])
        self.assertEqual(self.request('status')['state'], 'disconnected')
        self.assertFalse(any(cmd.startswith('Z2,') for cmd in self.stub.commands))
        self.assertIn('c', self.stub.commands)

    def test_disconnect_while_running_disarms_then_resumes(self):
        self.request('connect')
        self.request('watch_set', {'address':'0x2000', 'length':4, 'mode':'write'})
        self.request('continue')
        self.request('disconnect')
        for _ in range(25):
            if len(self.stub.commands) >= 7:
                break
            time.sleep(0.005)
        self.assertIn('interrupt', self.stub.commands)
        self.assertIn('z2,2000,4', self.stub.commands)
        self.assertLess(self.stub.commands.index('z2,2000,4'), len(self.stub.commands)-1)
        self.assertEqual(self.stub.commands[-1], 'c')

    def test_aarch64_decoder_has_honest_fallback(self):
        rows, engine = guest._decode_arm64(bytes.fromhex('1f2003d5c0035fd6ffffffff'), 0x1000)
        self.assertEqual(rows[0]['address'], '0x1000')
        self.assertEqual(rows[0]['mnemonic'], 'nop')
        self.assertEqual(rows[1]['mnemonic'], 'ret')
        self.assertTrue(rows[2]['mnemonic'].startswith('.word') or engine == 'capstone')
        with self.assertRaises(guest.GuestDebuggerError):
            guest._decode_arm64(b'\0', 0x1000)


if __name__ == '__main__':
    unittest.main()
