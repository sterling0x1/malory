"""melonDS (Nintendo DS) scanner + debugger.

Unit tests use a fake process image and a fake RSP stub that mimics melonDS's handshake. The real-core tests
run the genuine melonDS core headless (tests/fixtures/nds/melon_headless.cpp, built with build_melon_headless.sh;
point MALORY_MELON_HEADLESS at it, default /tmp/malory-test-build/melon_h/melon_headless) and are skipped when it is
absent. They are evidence for the core on this build, NOT for a stock melonDS AppImage/Flatpak on a Steam Deck.
"""
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import malory_melonds as rm  # noqa: E402
from malory_melonds import (MelonDS, MelonError, crc16, locate_instance, parse_header)  # noqa: E402
from malory_melonds_debug import (MelonDebugger, MelonDebugRouter, choose_active_block,  # noqa: E402
                                      find_register_blocks, guest_to_host)
from malory_vbam_native_debug import NativeDebugUnavailable  # noqa: E402

ROM = ROOT / 'tests' / 'fixtures' / 'nds' / 'rrp_test.nds'
HEADLESS = os.environ.get('MALORY_MELON_HEADLESS') or '/tmp/malory-test-build/melon_h/melon_headless'
FORTIFIED = os.environ.get('MALORY_MELON_FORTIFIED') or '/tmp/malory-test-build/melon_f/melon_headless'
HAVE_CORE = os.path.isfile(HEADLESS) and os.access(HEADLESS, os.X_OK)
BASE = 0x7F0000000000
TOTAL = 0x10DC000


def header_bytes(title=b'RRPLUSTEST', code=b'RRPT', unit=0):
    raw = bytearray(0x200)
    raw[0:len(title)] = title
    raw[12:16] = code
    raw[0x12] = unit
    raw[0x15C:0x15E] = (0xCF56).to_bytes(2, 'little')
    raw[0x15E:0x160] = crc16(bytes(raw[:0x15E])).to_bytes(2, 'little')
    return bytes(raw)


class FakeDS:
    """A process image holding a melonDS shm mapping (plus optional extras) behind read/write callables."""

    def __init__(self, title=b'RRPLUSTEST', code=b'RRPT', dsi=False, pid=4242):
        self.pid = pid
        self.mem = bytearray(TOTAL)
        at = 0xFFFE00 if dsi else 0x3FFE00
        self.mem[at:at + 0x200] = header_bytes(title, code, 2 if dsi else 0)
        self.overwrite = False          # emulate a game that re-stores a value immediately
        self.reads = 0

    def set_header(self, title, code):
        self.mem[0x3FFE00:0x3FFE00 + 0x200] = header_bytes(title, code)

    def word(self, address, value, width=4):
        at = address - 0x02000000
        self.mem[at:at + width] = value.to_bytes(width, 'little')

    def read(self, pid, address, length):
        self.reads += 1
        at = address - BASE
        if pid != self.pid or at < 0 or at + length > TOTAL:
            raise rm.DirectUnavailable('bad read')
        return bytes(self.mem[at:at + length])

    def write(self, pid, address, data):
        at = address - BASE
        if not self.overwrite:
            self.mem[at:at + len(data)] = data

    def maps(self, extra=()):
        rows = [(BASE, BASE + TOTAL, 'rw-s', 0, '/dev/shm/melondsfastmem%d (deleted)' % self.pid)]
        return rows + list(extra)


def scanner_for(fake, instances=1):
    ds = MelonDS(extra_names=('fake',), read_fn=fake.read, write_fn=fake.write)
    stack = [patch.object(rm, 'running_melonds', lambda extra=(): [(fake.pid, '77')]),
             patch.object(rm, 'running_melonds_details',
                          lambda extra=(): [{'pid': fake.pid, 'start': '77', 'name': 'melonDS'}]),
             patch.object(rm, '_parse_maps', lambda pid: fake.maps())]
    return ds, stack


class ScannerUnit(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDS()
        self.ds, self.patches = scanner_for(self.fake)
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def ok(self, action, **args):
        reply = self.ds.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def bad(self, action, **args):
        reply = self.ds.request(action, args)
        self.assertFalse(reply['ok'], reply)
        return reply['error']

    def test_header_identity(self):
        info = parse_header(header_bytes())
        self.assertEqual((info['title'], info['code']), ('RRPLUSTEST', 'RRPT'))
        broken = bytearray(header_bytes())
        broken[5] ^= 1
        self.assertIsNone(parse_header(bytes(broken)))
        self.assertIsNone(parse_header(b'\0' * 0x200))
        real = parse_header(ROM.read_bytes()[:0x200])
        self.assertEqual(real['code'], 'RRPT')

    def test_status_and_processes(self):
        status = self.ok('status')
        self.assertEqual((status['game'], status['code'], status['console']), ('RRPLUSTEST', 'RRPT', 'NDS'))
        procs = self.ok('processes')['processes']
        self.assertEqual(procs[0]['game']['name'], 'RRPLUSTEST')

    def test_undo_returns_to_the_previous_scan(self):
        self.fake.word(0x02000100, 77)
        self.fake.word(0x02000104, 77)
        self.assertEqual(self.ok('first', bits=32, mode='exact', value=77)['count'], 2)
        self.fake.word(0x02000100, 83)
        self.assertEqual(self.ok('next', bits=32, mode='exact', value=83)['count'], 1)
        self.assertEqual(self.ok('undo')['count'], 2)
        self.assertIn('Nothing to undo', self.bad('undo'))

    def test_exact_scan_addresses_and_rows(self):
        self.fake.word(0x02000100, 0x12345678)
        self.fake.word(0x03000010, 0x12345678)             # shared WRAM
        self.fake.mem[0x1008000 + 0x20:0x1008000 + 0x24] = (0x12345678).to_bytes(4, 'little')   # ARM7 WRAM
        result = self.ok('first', bits=32, mode='exact', value='0x12345678')
        self.assertEqual(result['count'], 3)
        self.assertEqual([r['address'] for r in result['rows']], ['0x02000100', '0x03000010', '0x03800020'])
        self.assertEqual(result['rows'][0]['value'], 0x12345678)

    def test_unaligned_values_are_not_reported_for_wide_scans(self):
        self.fake.mem[0x101:0x105] = (0xCAFEBABE).to_bytes(4, 'little')
        self.assertEqual(self.ok('first', bits=32, mode='exact', value='0xCAFEBABE')['count'], 0)
        self.assertEqual(self.ok('first', bits=8, mode='exact', value='0xBE')['count'], 1)

    def test_unknown_then_filters(self):
        self.fake.word(0x02000100, 10)
        self.fake.word(0x02000200, 50)
        self.fake.word(0x02000300, 7)
        first = self.ok('first', bits=32, mode='unknown')
        self.assertGreater(first['count'], 1_000_000)
        self.fake.word(0x02000100, 11)                      # +1
        self.fake.word(0x02000200, 49)                      # -1
        changed = self.ok('next', bits=32, mode='changed')
        self.assertEqual(changed['count'], 2)
        self.fake.word(0x02000100, 12)                      # each Next compares with the previous scan
        inc = self.ok('next', bits=32, mode='increased')
        self.assertEqual([r['address'] for r in inc['rows']], ['0x02000100'])
        self.assertEqual(self.ok('next', bits=32, mode='unchanged')['count'], 1)
        self.assertEqual(self.ok('next', bits=32, mode='exact', value=12)['count'], 1)

    def test_decreased_and_widths(self):
        self.fake.word(0x02000100, 300, 2)
        self.ok('first', bits=16, mode='unknown')
        self.fake.word(0x02000100, 299, 2)
        rows = self.ok('next', bits=16, mode='decreased')['rows']
        self.assertEqual((rows[0]['address'], rows[0]['value']), ('0x02000100', 299))
        self.assertIn('Value type changed', self.bad('next', bits=32, mode='changed'))

    def test_xor_scan_finds_encoded_value(self):
        key = 0xA5A5A5A5
        self.fake.word(0x02000400, 1000 ^ key)
        started = self.ok('first', bits=32, mode='xor', value=1000)
        self.assertTrue(started['awaiting'])
        self.fake.word(0x02000400, 1337 ^ key)
        self.fake.word(0x02000500, 0x1111)                  # a decoy that merely changes
        found = self.ok('next', bits=32, mode='xor', value=1337)
        self.assertEqual(found['count'], 1)
        self.assertEqual((found['rows'][0]['address'], found['rows'][0]['value']), ('0x02000400', 1337))
        self.assertEqual(found['rows'][0]['rawValue'], 1337 ^ key)
        edited = self.ok('edit', address='0x02000400', value=5000, bits=32)
        self.assertTrue(edited['verified'])
        self.assertEqual(int.from_bytes(self.fake.mem[0x400:0x404], 'little') ^ key, 5000)

    def test_edit_is_verified_and_honest_when_overwritten(self):
        self.fake.word(0x02000100, 1)
        self.ok('first', bits=32, mode='exact', value=1)
        self.ok('edit', address='0x02000100', value=99, bits=32)
        self.assertEqual(int.from_bytes(self.fake.mem[0x100:0x104], 'little'), 99)
        self.fake.overwrite = True
        self.assertIn('did not keep', self.bad('edit', address='0x02000100', value=7, bits=32))

    def test_edit_validation(self):
        self.fake.word(0x02000100, 1)
        self.assertIn('Start a scan', self.bad('edit', address='0x02000100', value=1, bits=32))
        self.ok('first', bits=32, mode='exact', value=1)
        self.assertIn('aligned', self.bad('edit', address='0x02000101', value=1, bits=32))
        self.assertIn('inside', self.bad('edit', address='0x08000000', value=1, bits=32))
        self.assertIn('outside', self.bad('edit', address='0x02000100', value=1 << 32, bits=32))
        self.assertIn('Value type', self.bad('edit', address='0x02000100', value=1, bits=16))

    def test_game_change_resets_session(self):
        self.fake.word(0x02000100, 5)
        self.ok('first', bits=32, mode='exact', value=5)
        self.fake.set_header(b'OTHER GAME', b'ABCD')
        self.assertIn('game changed', self.bad('next', bits=32, mode='changed'))
        self.assertEqual(self.ok('status')['game'], 'OTHER GAME')

    def test_pages(self):
        for i in range(30):
            self.fake.word(0x02001000 + i * 4, 0xDEADBEEF)
        first = self.ok('first', bits=32, mode='exact', value='0xDEADBEEF')
        self.assertEqual((first['count'], first['pages'], len(first['rows'])), (30, 3, 12))
        page3 = self.ok('page', page=3)
        self.assertEqual(len(page3['rows']), 6)

    def test_dsi_layout(self):
        fake = FakeDS(dsi=True)
        self.fake.mem = fake.mem
        inst = locate_instance(fake.pid, fake.read)
        self.assertEqual((inst.console, inst.main_size), ('DSi', 0x1000000))
        self.assertEqual(inst.index_to_address(0xFFFFFF), 0x02FFFFFF)
        self.assertEqual(inst.index_to_address(0x1000000), 0x03000000)

    def test_refuses_without_valid_header_or_with_two_instances(self):
        blank = FakeDS()
        blank.mem[0x3FFE00:0x3FFE00 + 0x200] = b'\0' * 0x200
        self.fake.mem = blank.mem
        with self.assertRaises(MelonError):
            locate_instance(self.fake.pid, self.fake.read)
        self.fake.mem = FakeDS().mem
        two = self.fake.maps() + [(BASE + TOTAL, BASE + 2 * TOTAL, 'rw-s', 0, '/dev/shm/melondsfastmem1 (deleted)')]
        with patch.object(rm, '_parse_maps', lambda pid: two):
            wide = bytearray(2 * TOTAL)
            wide[:TOTAL] = self.fake.mem
            wide[TOTAL:] = self.fake.mem
            with self.assertRaises(MelonError) as ctx:
                locate_instance(self.fake.pid, lambda p, a, n: bytes(wide[a - BASE:a - BASE + n]))
            self.assertIn('several DS instances', str(ctx.exception))

    def test_shm_views_and_foreign_mappings_are_ignored(self):
        views = [(BASE + TOTAL + 0x1000, BASE + TOTAL + 0x2000, 'r--s', 0x1000, '/dev/shm/melondsfastmem4242 (deleted)'),
                 (BASE + TOTAL + 0x9000, BASE + TOTAL + 0x9000 + TOTAL, 'rw-p', 0, '[anon:other]')]
        with patch.object(rm, '_parse_maps', lambda pid: self.fake.maps(views)):
            self.assertEqual(locate_instance(self.fake.pid, self.fake.read).base, BASE)

    def test_select_process_and_reset(self):
        self.assertTrue(self.ds.request('select-process', {'pid': 4242})['ok'])
        self.assertFalse(self.ds.request('select-process', {'pid': 999})['ok'])
        self.ok('first', bits=8, mode='unknown')
        self.ok('reset')
        self.assertEqual(self.ok('status')['count'], 0)

    def test_rejects_bad_input(self):
        self.assertIn('Use 8, 16 or 32', self.bad('first', bits=64, mode='exact', value=1))
        self.assertIn('Unsupported scan mode', self.bad('first', bits=8, mode='changed'))
        self.assertIn('Run a first scan', self.bad('next', bits=8, mode='changed'))
        self.assertIn('Enter a decimal', self.bad('first', bits=8, mode='exact', value='zz'))
        self.assertIn('XOR money requires', self.bad('first', bits=16, mode='xor-money', value=1))


class MappingUnit(unittest.TestCase):
    def test_guest_to_host(self):
        inst = rm.Instance(1, BASE, TOTAL, 'NDS', 0x400000, 'T', 'CODE')
        self.assertEqual(guest_to_host(inst, 'arm9', 0x02000010), BASE + 0x10)
        self.assertEqual(guest_to_host(inst, 'arm9', 0x02400010), BASE + 0x10)            # 4 MiB mirror
        self.assertEqual(guest_to_host(inst, 'arm9', 0x03000008), BASE + 0x1000008)
        self.assertEqual(guest_to_host(inst, 'arm7', 0x03800008), BASE + 0x1008008)
        self.assertEqual(guest_to_host(inst, 'arm7', 0x03000008), BASE + 0x1000008)
        self.assertIsNone(guest_to_host(inst, 'arm9', 0x08000000))
        self.assertIsNone(guest_to_host(inst, 'arm9', 0x03007FFE, 4))                      # crosses SWRAM end

    def test_register_block_discovery(self):
        regs = {'r0': 0x02000100, 'r1': 5, 'r2': 0x1234, 'r3': 9, 'r4': 0xAA, 'r5': 0xBB, 'r6': 0xCC, 'r7': 0xDD,
                'r8': 1, 'r9': 2, 'r10': 3, 'r11': 4, 'r12': 6, 'sp': 0x03007F00, 'lr': 0x02000050,
                'pc': 0x02000014, 'cpsr': 0x6000001F}
        words = [regs[n] for n in ['r%d' % i for i in range(13)] + ['sp', 'lr']] + [regs['pc'] + 4, regs['cpsr']]
        image = bytearray(0x40000)
        struct.pack_into('<17I', image, 0x2000, *(words[:15] + [words[15], words[16]]))
        decoy = list(words)
        decoy[15] = 0x99999999                                   # same r0..r14, different R15 -> rejected
        struct.pack_into('<17I', image, 0x8000, *decoy)
        mapping = [type('M', (), {'start': 0x100000, 'end': 0x100000 + len(image), 'perms': 'rw-p', 'name': '[heap]'})]
        with patch('malory_melonds_debug.maps_for', lambda pid: mapping):
            read = lambda pid, a, n: bytes(image[a - 0x100000:a - 0x100000 + n])   # noqa: E731
            self.assertEqual(find_register_blocks(1, regs, read), [0x102000])
            flat = dict(regs, **{n: 0 for n in ['r%d' % i for i in range(1, 13)]})
            with self.assertRaises(NativeDebugUnavailable):
                find_register_blocks(1, flat, read)

    def test_choose_active_block(self):
        states = {0xA0: [list(range(17))] * 6, 0xB0: [list(range(17))] * 6}
        counter = {'n': 0}

        def read(pid, address, length):
            counter['n'] += 1
            words = [0x1F if i == 16 else i for i in range(17)]
            if address == 0xA0:
                words[15] = counter['n']
            return struct.pack('<17I', *words)
        self.assertEqual(choose_active_block(1, [0xA0, 0xB0], read, samples=4, pause=0), 0xA0)
        with self.assertRaises(NativeDebugUnavailable):
            choose_active_block(1, [0xB0, 0xC0], lambda p, a, n: struct.pack('<17I', *([1] * 16 + [0x1F])), samples=3, pause=0)
        self.assertEqual(choose_active_block(1, [0xB0], lambda p, a, n: struct.pack('<17I', *([1] * 16 + [0x1F])),
                                             samples=3, pause=0), 0xB0)


class FakeStub(threading.Thread):
    """Speaks just enough of melonDS's RSP dialect: initial '+' handshake, ack per packet, S02 on '?'."""

    def __init__(self):
        super().__init__(daemon=True)
        self.server = socket.socket()
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.memory = bytearray(0x1000)
        self.log = []
        self.running = False
        self.regs = [0x02000100, 0, 0x55, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x03007F00, 0x02000050, 0x02000014,
                     0x6000001F] + [0] * 22
        self.start()

    @staticmethod
    def frame(text):
        data = text.encode()
        return b'$' + data + b'#' + b'%02x' % (sum(data) & 255)

    def run(self):
        conn, _ = self.server.accept()
        conn.settimeout(5)
        first = conn.recv(1)
        self.log.append(first)
        conn.sendall(b'+')
        buf = b''
        try:
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                while True:
                    if buf[:1] in (b'+', b'-'):
                        buf = buf[1:]
                        continue
                    if buf[:1] == b'\x03':
                        buf = buf[1:]
                        self.running = False
                        conn.sendall(self.frame('S02'))
                        continue
                    end = buf.find(b'#')
                    if buf[:1] != b'$' or end < 0 or len(buf) < end + 3:
                        break
                    cmd, buf = buf[1:end].decode(), buf[end + 3:]
                    self.log.append(cmd)
                    conn.sendall(b'+')
                    reply = self.answer(cmd)
                    if reply is not None:
                        conn.sendall(self.frame(reply))
        except OSError:
            pass

    def answer(self, cmd):
        if cmd.startswith('qSupported'):
            return 'PacketSize=47B;hwbreak+'
        if cmd == '?':
            return 'S02'
        if cmd == 'g':
            return ''.join(struct.pack('<I', v).hex() for v in self.regs)
        if cmd[0] == 'm':
            addr, size = (int(x, 16) for x in cmd[1:].split(','))
            return bytes(self.memory[addr:addr + size]).hex() if addr < 0x1000 else '00' * size
        if cmd[0] == 'M':
            head, data = cmd[1:].split(':')
            addr, size = (int(x, 16) for x in head.split(','))
            if addr < 0x1000:
                self.memory[addr:addr + size] = bytes.fromhex(data)
            else:
                return 'OK'
            return 'OK'
        if cmd[0] in 'Zz':
            return 'OK'
        if cmd == 'c':
            self.running = True
            return None
        if cmd == 's':
            return 'S05'
        if cmd == 'D':
            return 'OK'
        return ''


class DebuggerUnit(unittest.TestCase):
    def setUp(self):
        self.stub = FakeStub()
        self.dbg = MelonDebugger('arm9', port=self.stub.port)
        self.addCleanup(self.dbg.close)

    def call(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def fail(self, action, **args):
        reply = self.dbg.request(action, args)
        self.assertFalse(reply['ok'], reply)
        return reply['error']

    def test_handshake_registers_and_resume(self):
        status = self.call('connect', resume=False)
        self.assertEqual(self.stub.log[0], b'+')                    # melonDS needs the client's '+' first
        self.assertEqual((status['state'], status['cpu']), ('stopped', 'arm9'))
        self.assertEqual(status['pc'], '0x02000014')
        regs = self.call('registers')
        self.assertFalse(regs['thumb'])
        self.call('continue')
        time.sleep(0.1)
        self.assertTrue(self.stub.running)

    def test_breakpoints_and_patch_flow(self):
        self.call('connect', resume=False)
        self.stub.memory[0x10:0x14] = bytes.fromhex('012082e2')     # add r2,r2,#1
        self.assertEqual(self.call('break_set', address='0x02000014')['breakpoints'], ['0x02000014'])
        self.assertIn('Z0,2000014,4', self.stub.log)
        self.call('break_clear', address='0x02000014')
        self.assertIn('z0,2000014,4', self.stub.log)
        # RAM write below 0x1000 in the fake: address 0x02000010 maps to the fake's own memory? use direct check
        self.assertIn('limited to main RAM', self.fail('patch_apply', address='0x08000000', nop=True))
        cheat = self.fail('patch_cheat')
        self.assertIn('No applied patches', cheat)

    def test_unsupported_features_are_explicit(self):
        self.call('connect', resume=False)
        self.assertIn('no IPS', self.fail('patch_export'))
        self.assertIn('Bind melonDS', self.fail('trace_start', address='0x02000100', length=4))
        self.assertIn('aligned', self.fail('trace_start', address='0x02000101', length=4))

    def test_connection_failure_message(self):
        dead = MelonDebugger('arm9', port=1)
        error = dead.request('connect', {})['error']
        self.assertIn('GDB stub is not listening', error)
        self.assertIn('JIT', error)

    def test_stub_ownership_is_checked_before_connecting(self):
        with patch('malory_melonds_debug.gba_stub_owned_by', return_value=False):
            error = self.fail('connect', pid=999, port=self.stub.port)
        self.assertIn('is not owned by the selected melonDS process', error)
        self.assertEqual(self.stub.log, [])

    def test_continuous_watch_stays_armed_for_hot_addresses(self):
        """More than 500 hits before one poll must not silently kill keep-running mode."""
        dbg = self.dbg
        dbg._trace = {'state': 'armed', 'mode': 'write', 'address': '0x02000100',
                      'length': 4, 'seconds': 60, 'started': time.monotonic(),
                      'after_hit': 'continue', 'total': 0, 'sampled': 0, 'skipped': 0,
                      'by_pc': {}}
        dbg._poll = lambda: None
        dbg._native_record = lambda event: {
            'pc': f"0x{event['index'] * 4 + 0x02000000:08X}", 'thumb': False,
            'mode': 'write', 'data_address': '0x02000100', 'time': '12:00:00',
            'access': None, 'registers': []}
        for index in range(2000):
            dbg._on_event({'index': index})
        dbg._service_trace()
        trace = dbg._trace
        self.assertEqual(trace['state'], 'armed')
        self.assertEqual(trace['total'], 2000)
        self.assertEqual(trace['sampled'], dbg.WATCH_SNAPSHOT_BUDGET)
        self.assertEqual(trace['skipped'], 2000 - dbg.WATCH_SNAPSHOT_BUDGET)
        self.assertEqual(trace['hit']['pc'], '0x02001F3C')
        self.assertLessEqual(len(trace['by_pc']), dbg.WATCH_PC_BUDGET)

        # A second burst must count all events without accumulating old snapshots.
        for index in range(2000, 4000):
            dbg._on_event({'index': index})
        dbg._service_trace()
        self.assertEqual(dbg._trace['total'], 4000)
        self.assertEqual(dbg._trace['state'], 'armed')


class RouterUnit(unittest.TestCase):
    class Scanner:
        selected = (10, '1')

        def __init__(self, game='RRPLUSTEST', code='RRPT'):
            self.game, self.code = game, code

        def request(self, action, args):
            return {'ok': True, 'result': {'game': self.game, 'code': self.code}}

    def test_binding_guards(self):
        router = MelonDebugRouter(scanner=self.Scanner())
        bad_pid = router.request('status', {'__bound_pid': 11, '__bound_game': ('RRPLUSTEST', 'RRPT')})
        self.assertIn('selection changed', bad_pid['error'])
        changed = router.request('status', {'__bound_pid': 10, '__bound_game': ('OTHER', 'ABCD')})
        self.assertIn('game changed', changed['error'])
        unpinned = router.request('connect', {'__bound_pid': 10, '__bound_game': None})
        self.assertIn('not identified when it was bound', unpinned['error'])
        fine = router.request('status', {'__bound_pid': 10, '__bound_game': ('RRPLUSTEST', 'RRPT')})
        self.assertTrue(fine['ok'])
        self.assertEqual(sorted(fine['result']['cpus']), ['arm7', 'arm9'])

    def test_cpu_selection(self):
        router = MelonDebugRouter()
        self.assertEqual(router.request('status', {'cpu': 'arm7'})['result']['cpu'], 'arm7')
        self.assertEqual(router.request('status', {'cpu': 'arm7'})['result']['port'], 3334)
        self.assertEqual(router.request('status', {})['result']['port'], 3333)
        self.assertFalse(router.request('status', {'cpu': 'arm11'})['ok'])


# ----------------------------------------------------------------------- real melonDS core
def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def spawn(binary, *argv):
    proc = subprocess.Popen([binary, str(ROM), *argv], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    assert proc.stdout.readline().startswith('READY')
    time.sleep(0.5)
    return proc


def ptrace_ok():
    try:
        return int(Path('/proc/sys/kernel/yama/ptrace_scope').read_text()) == 0 or os.geteuid() == 0
    except (OSError, ValueError):
        return True


@unittest.skipUnless(HAVE_CORE, 'melonDS headless core not built')
class RealCoreScanner(unittest.TestCase):
    def run_scan(self, *flags):
        proc = spawn(HEADLESS, '0', '0', *flags)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close()))
        ds = MelonDS(extra_names=('melon_headless',))
        self.assertTrue(ds.request('select-process', {'pid': proc.pid})['ok'])
        status = ds.request('status', {})['result']
        self.assertEqual((status['game'], status['code']), ('RRPLUSTEST', 'RRPT'))
        self.assertEqual(ds.request('first', {'bits': 32, 'mode': 'unknown'})['result']['count'] > 1_000_000, True)
        time.sleep(0.1)
        changed = ds.request('next', {'bits': 32, 'mode': 'changed'})['result']
        self.assertEqual(changed['count'], 1)
        time.sleep(0.1)
        rows = ds.request('next', {'bits': 32, 'mode': 'increased'})['result']['rows']
        self.assertEqual(rows[0]['address'], '0x02000100')
        # an untouched word can be edited and read back (the counter itself is rewritten every instruction)
        ds.request('first', {'bits': 32, 'mode': 'exact', 'value': 0})
        edit = ds.request('edit', {'address': '0x02000200', 'value': 0x1BADB002, 'bits': 32})
        self.assertTrue(edit['ok'], edit)
        found = ds.request('first', {'bits': 32, 'mode': 'exact', 'value': 0x1BADB002})['result']
        self.assertEqual([r['address'] for r in found['rows']], ['0x02000200'])
        return ds

    def test_with_jit_mapping(self):
        self.run_scan()

    def test_without_jit(self):
        self.run_scan('nojit')


@unittest.skipUnless(HAVE_CORE, 'melonDS headless core not built')
class RealCoreDebugger(unittest.TestCase):
    def start(self, binary=None):
        port = free_port()
        proc = spawn(binary or HEADLESS, str(port), '0', 'nojit')
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close()))
        dbg = MelonDebugger('arm9', port=port)
        self.addCleanup(dbg.close)
        reply = dbg.request('connect', {'pid': proc.pid, 'port': port})
        self.assertTrue(reply['ok'], reply)
        time.sleep(0.3)
        return proc, dbg

    def call(self, dbg, action, **args):
        reply = dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def wait_state(self, dbg, wanted, seconds=5):
        end = time.time() + seconds
        while time.time() < end:
            status = self.call(dbg, 'status')
            if status['state'] == wanted:
                return status
            time.sleep(0.1)
        self.fail(f'never reached {wanted}: {status}')

    def test_break_step_registers_memory_disassembly(self):
        _, dbg = self.start()
        self.assertEqual(self.call(dbg, 'pause')['state'], 'stopped')
        rows = self.call(dbg, 'disassemble', address='0x02000000', count=6)['rows']
        self.assertEqual(rows[4]['text'], 'str r2, [r0]')
        self.call(dbg, 'break_set', address='0x02000014')
        self.call(dbg, 'continue')
        stopped = self.wait_state(dbg, 'stopped')
        self.assertEqual(stopped['pc'], '0x02000014')
        self.assertEqual(self.call(dbg, 'step')['pc'], '0x02000008')
        self.call(dbg, 'break_clear', address='0x02000014')
        regs = dict(self.call(dbg, 'registers')['registers'])
        self.assertTrue(regs['r0'].startswith('0x02000100'))
        self.assertEqual(self.call(dbg, 'memory_read', address='0x02000000', length=4)['bytes'], [2, 4, 160, 227])

    def test_patch_freezes_counter_and_restores(self):
        _, dbg = self.start()
        self.call(dbg, 'pause')
        preview = self.call(dbg, 'patch_preview', address='0x0200000C', nop=True)
        self.assertEqual((preview['before'], preview['after']), ('add r2, r2, #1', 'mov r0, r0'))
        self.call(dbg, 'patch_apply', address='0x0200000C', nop=True)
        code = self.call(dbg, 'patch_cheat', address='0x0200000C')['code']
        self.assertEqual(code.splitlines(), ['5200000C E2822001', '0200000C E1A00000', 'D0000000 00000000'])
        self.call(dbg, 'continue')
        time.sleep(0.4)
        first = self.call(dbg, 'memory_read', address='0x02000100', length=4)['bytes']
        time.sleep(0.4)
        second = self.call(dbg, 'memory_read', address='0x02000100', length=4)['bytes']
        self.assertEqual(first, second)                                  # counter no longer advances
        self.call(dbg, 'pause')
        self.call(dbg, 'patch_restore', address='0x0200000C')
        self.call(dbg, 'continue')
        time.sleep(0.3)
        self.assertNotEqual(self.call(dbg, 'memory_read', address='0x02000100', length=4)['bytes'], second)

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_hardware_write_watch_finds_the_store(self):
        proc, dbg = self.start()
        self.call(dbg, 'pause')
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='pause', seconds=20)
        end = time.time() + 10
        status = {}
        while time.time() < end:
            status = self.call(dbg, 'status')
            if status['trace']['state'] != 'armed':
                break
            time.sleep(0.2)
        self.assertEqual(status['trace']['state'], 'hit', status['trace'])
        hit = status['trace']['hit']
        self.assertEqual((hit['pc'], hit['attribution'], hit['cpu']), ('0x02000014', 'confirmed', 'arm9'))
        self.assertEqual(hit['access']['address'], '0x02000010')
        self.assertEqual(hit['access']['text'], 'str r2, [r0]')
        self.assertEqual(status['state'], 'stopped')
        self.call(dbg, 'disconnect')
        time.sleep(0.3)
        self.assertIsNone(proc.poll())
        with open(f'/proc/{proc.pid}/status') as handle:
            tracer = [line for line in handle if line.startswith('TracerPid')][0].split()[1]
        self.assertEqual(tracer, '0')                                   # nothing left attached to the emulator

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_continuous_watch_aggregates_hits(self):
        _, dbg = self.start()
        self.call(dbg, 'pause')
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='continue', seconds=5)
        time.sleep(1.5)
        trace = self.call(dbg, 'status')['trace']
        self.assertGreater(trace['total'], 5)
        self.assertEqual(trace['by_pc'][0]['pc'], '0x02000014')
        self.call(dbg, 'trace_stop')
        self.assertNotEqual(self.call(dbg, 'status')['trace']['state'], 'armed')

    def test_stub_watchpoints_really_are_inert(self):
        """Documents why watches use ptrace: melonDS accepts Z2 but never reports a hit."""
        proc, dbg = self.start()
        self.call(dbg, 'pause')
        self.assertEqual(dbg._send('Z2,2000100,4'), 'OK')
        self.call(dbg, 'continue')
        time.sleep(1.5)
        self.assertEqual(self.call(dbg, 'status')['state'], 'running')   # no stop reply ever came
        self.call(dbg, 'pause')
        dbg._send('z2,2000100,4')

    @unittest.skipUnless(os.path.isfile(FORTIFIED), 'fortified core not built')
    def test_stub_survives_fortify_source_3(self):
        proc, dbg = self.start(FORTIFIED)
        self.call(dbg, 'pause')
        self.assertTrue(self.call(dbg, 'registers')['pc'].startswith('0x02'))
        self.call(dbg, 'break_set', address='0x02000014')
        self.call(dbg, 'continue')
        self.wait_state(dbg, 'stopped')
        self.assertIsNone(proc.poll())


@unittest.skipUnless(HAVE_CORE, 'melonDS headless core not built')
class RealCoreWithoutStub(unittest.TestCase):
    def test_stub_requires_jit_off(self):
        port = free_port()
        proc = spawn(HEADLESS, str(port), '0')                         # JIT left on
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close()))
        dbg = MelonDebugger('arm9', port=port)
        error = dbg.request('connect', {})['error']
        self.assertIn('not listening', error)
        self.assertIn('JIT', error)


if __name__ == '__main__':
    unittest.main()
