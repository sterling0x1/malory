"""PS3 (RPCS3): guest window location over PINE, big-endian Find, edits, freezes, saved values, memory browser,
PowerPC code view, RPCS3 patch files and hardware watches, against tests/fixtures/ps3/fake_rpcs3.c."""
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_rpcs3 as R  # noqa: E402
from malory_mgba_direct import DirectUnavailable, read_process, start_time, write_process  # noqa: E402
from malory_rpcs3_debug import (Rpcs3Debugger, PatchFiles, assemble_ppc, decode_ppc,  # noqa: E402
                                    _upsert, _remove)

HASH = 'PPU-' + 'ab' * 20


class FakePine(threading.Thread):
    """RPCS3's IPC server as described by IPC_socket.h: 16/32/64-bit reads return the big-endian value."""

    def __init__(self, path, pid, base, serial='BLUS30001', title='Test Game: "Quotes"', version='01.02'):
        super().__init__(daemon=True)
        self.path, self.pid, self.base = path, pid, base
        self.strings = {8: 'RPCS3 v0.0.33', 11: title, 12: serial, 13: HASH, 14: version}
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(8)

    def run(self):
        self.conns = []
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def stop(self):
        """Close the listener and every connection, so nothing from a finished test can reach this server."""
        for sock in [self.sock] + list(getattr(self, 'conns', [])):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def serve(self, conn):
        def exact(n):
            out = b''
            while len(out) < n:
                block = conn.recv(n - len(out))
                if not block:
                    raise EOFError
                out += block
            return out
        try:
            while True:
                size = struct.unpack('<I', exact(4))[0]
                body = exact(size - 4)
                reply, at, ok = b'', 0, True
                while at < len(body):
                    op = body[at]
                    at += 1
                    if op <= 3:
                        addr = struct.unpack_from('<I', body, at)[0]
                        at += 4
                        width = 1 << op
                        try:
                            raw = read_process(self.pid, self.base + addr, width)
                        except (OSError, DirectUnavailable):
                            ok = False
                            break
                        reply += int.from_bytes(raw, 'big').to_bytes(width, 'little')
                    elif op in self.strings:
                        text = self.strings[op].encode() + b'\0'
                        reply += struct.pack('<I', len(text)) + text
                    elif op == 15:
                        reply += struct.pack('<I', 0)
                    else:
                        ok = False
                        break
                out = bytes([0x00]) + reply if ok else bytes([0xFF])
                conn.sendall(struct.pack('<I', len(out) + 4) + out)
        except (EOFError, OSError):
            conn.close()


class Rpcs3Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-ps3-')
        cls.exe = os.path.join(cls.dir, 'rpcs3')
        subprocess.run([cc, '-O1', '-pthread', '-o', cls.exe,
                        os.path.join(ROOT, 'tests', 'fixtures', 'ps3', 'fake_rpcs3.c')], check=True)

    def setUp(self):
        self.proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.proc.kill)
        self.base = int(self.proc.stdout.readline(), 16)
        self.pid = self.proc.pid
        self.tmp = tempfile.mkdtemp(prefix='rp-ps3-run-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock_path = os.path.join(self.tmp, 'rpcs3.sock')
        self.pine = FakePine(self.sock_path, self.pid, self.base)
        self.pine.start()
        self.addCleanup(self.pine.stop)
        original = R.Rpcs3Pine.for_pid
        R.Rpcs3Pine.for_pid = classmethod(lambda cls, pid, timeout=1.0: cls(self.sock_path, timeout))
        self.addCleanup(setattr, R.Rpcs3Pine, 'for_pid', original)
        R.forget(self.pid)
        self.settings = os.path.join(self.tmp, 'settings')
        self.service = R.Rpcs3Service(settings_dir=self.settings,
                                      running_fn=lambda: [(self.pid, start_time(self.pid))])
        self.addCleanup(self.service.close)
        self.conf = os.path.join(self.tmp, 'rpcs3conf')
        os.makedirs(os.path.join(self.conf, 'config'))
        self.debug = Rpcs3Debugger(self.service, settings_dir=self.settings, config_dir_fn=lambda pid: self.conf)
        self.addCleanup(self.debug.close)

    def cmd(self, line):
        self.proc.stdin.write(line + '\n')
        self.proc.stdin.flush()
        self.assertEqual(self.proc.stdout.readline().strip(), 'ok')

    def put(self, guest, data):
        self.cmd(f'w {guest:x} {data.hex()}')

    def ok(self, reply):
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def call(self, action, **args):
        return self.ok(self.service.request(action, args))

    def dbg(self, action, **args):
        return self.ok(self.debug.request(action, args))


class Location(Rpcs3Case):
    def test_base_identity_and_regions(self):
        inst = R.locate_instance(self.pid)
        self.assertEqual(inst.base, self.base)
        self.assertEqual((inst.serial, inst.title, inst.version, inst.exe_hash),
                         ('BLUS30001', 'Test Game: "Quotes"', '01.02', HASH))
        regions = R.guest_regions(R._maps(self.pid), inst.base)
        self.assertEqual(regions, [(0x10000, 0x110000), (0x20000000, 0x21000000), (0xD0000000, 0xD0010000)],
                         'RSX memory and the sudo view are not scanned')

    def test_pine_raw_and_big_endian_reads(self):
        pine = R.Rpcs3Pine(self.sock_path)
        self.addCleanup(pine.close)
        self.put(0x20000000, bytes.fromhex('11223344'))
        self.assertEqual(pine.read_raw(0x20000000, 4), bytes.fromhex('11223344'))
        self.assertEqual(pine.read(0x20000000, 4), 0x11223344, 'RPCS3 answers with the big-endian value')
        self.assertEqual(R.normal_hash(pine.executable_hash()), HASH)

    def test_socket_name_pattern(self):
        p = R.Rpcs3Pine.pattern
        self.assertTrue(p.search('/run/user/1000/rpcs3.sock'))
        self.assertEqual(p.search('/tmp/rpcs3.sock.28013').group(1), '28013')
        self.assertFalse(p.search('/tmp/pcsx2.sock'))

    def test_probe_reports_each_step(self):
        steps = R.probe(self.pid)
        self.assertEqual([s['step'] for s in steps][:4], ['RPCS3 process', 'IPC server', 'PS3 memory', 'PPU hash'])
        self.assertTrue(all(s['ok'] for s in steps[:4]), steps)


class Find(Rpcs3Case):
    def test_exact_big_endian_refine_edit_and_undo(self):
        self.put(0x20000100, struct.pack('>I', 123456))
        self.put(0x00012000, struct.pack('>I', 123456))
        self.put(0xC0000100, struct.pack('>I', 123456))           # RSX: never a result
        self.put(0x20000200, struct.pack('<I', 123456))            # little-endian copy: not a PS3 value
        first = self.call('first', type=3, mode='exact', value='123456')
        self.assertEqual(sorted(r['address'] for r in first['rows']), ['0x00012000', '0x20000100'])
        self.assertEqual({r['value'] for r in first['rows']}, {'123456'})
        self.put(0x20000100, struct.pack('>I', 123460))
        nxt = self.call('next', op='increased')
        self.assertEqual([r['address'] for r in nxt['rows']], ['0x20000100'])
        self.assertEqual(self.call('undo')['count'], 2)
        self.call('next', op='exact', value='123460')
        edited = self.call('edit', address='0x20000100', value='999', type=3)
        self.assertEqual(edited['value'], '999')
        self.assertEqual(read_process(self.pid, self.base + 0x20000100, 4), struct.pack('>I', 999))

    def test_float_unknown_and_auto(self):
        self.put(0x20000400, struct.pack('>f', 12.5))
        rows = self.call('first', type=5, mode='exact', value='12.5')['rows']
        self.assertIn('0x20000400', [r['address'] for r in rows])
        self.assertGreater(self.call('first', type=3, mode='unknown')['count'], 1000)
        self.put(0x20000800, struct.pack('>I', 7))
        self.assertGreaterEqual(self.call('next', op='changed')['count'], 1)
        self.put(0x20000900, struct.pack('>H', 300))
        auto = self.call('first', type=7, mode='exact', value='300')
        self.assertIn(('0x20000900', 16), [(r['address'], r.get('bits')) for r in auto['rows']])

    def test_xor_scan_keeps_the_key(self):
        key = 0x5A5A1234
        self.put(0x20000A00, struct.pack('>I', 100 ^ key))
        self.call('first', type=3, mode='xor', value='100')
        self.put(0x20000A00, struct.pack('>I', 250 ^ key))
        rows = self.call('next', op='xor', value='250')
        self.assertLess(rows['count'], 100)
        self.assertIn('0x20000A00', [r['address'] for r in rows['rows']])
        self.call('edit', address='0x20000A00', value='9999', type=3)
        self.assertEqual(struct.unpack('>I', read_process(self.pid, self.base + 0x20000A00, 4))[0] ^ key, 9999)

    def test_freeze_saved_values_and_browser(self):
        self.put(0x20000C00, struct.pack('>I', 50))
        self.call('freeze', address='0x20000C00', type=3, value='77')
        time.sleep(0.4)
        self.assertEqual(read_process(self.pid, self.base + 0x20000C00, 4), struct.pack('>I', 77))
        self.assertEqual(self.call('freezes')['freezes'][0]['value'], '77')
        self.call('unfreeze_all')
        saved = self.call('cheat_save', address='0x20000D00', type=2, value='1234', name='Lives')
        self.assertEqual(saved['cheats'][0]['name'], 'Lives')
        time.sleep(0.5)
        self.assertEqual(read_process(self.pid, self.base + 0x20000D00, 2), struct.pack('>H', 1234))
        self.call('cheat_toggle', id=saved['cheat']['id'], enabled=False)
        self.assertFalse(self.call('cheats')['cheats'][0]['enabled'])
        page = self.call('browser_read', address='0x20000D00', length=16)
        self.assertEqual(page['bytes'][:2], [0x04, 0xD2])
        self.assertIn('user memory', page['region'])
        self.call('browser_write', address='0x20000D00', starttime=page['starttime'], game=page['game'],
                  expected_hex='04D2', new_hex='0005')
        self.assertEqual(read_process(self.pid, self.base + 0x20000D00, 2), b'\x00\x05')
        bad = self.service.request('browser_read', {'address': '0x90000000', 'length': 16})
        self.assertFalse(bad['ok'])
        self.assertIn('not mapped', bad['error'])


class Debug(Rpcs3Case):
    def test_ppc_disassembly_and_assembler(self):
        self.put(0x10100, bytes.fromhex('38600001907F00106000000048000010'))
        rows = self.dbg('disassemble', address='0x10100', count=4)['rows']
        self.assertEqual([(r['mnemonic'], r['op_str']) for r in rows],
                         [('li', 'r3, 1'), ('stw', 'r3, 0x10(r31)'), ('nop', ''), ('b', '0x1011c')])
        self.assertEqual(assemble_ppc('li r3, 1', 0x10000).hex(), '38600001')
        self.assertEqual(assemble_ppc('lfs f1, 8(r3)', 0).hex(), 'c0230008')
        self.assertEqual(assemble_ppc('stw r0, 0x10(sp)', 0).hex(), '90010010')
        self.assertEqual(self.dbg('assemble', address='0x10100', text='bl 0x10200')['hex'], '48000101')
        self.assertEqual(rows[3]['target'], '0x0001011C', 'branch rows carry their target for Follow branch')
        self.assertEqual(rows[0]['text'], 'li r3, 1')
        self.assertEqual(self.dbg('decode', address='0x10100', hex='60000000')['rows'][0]['mnemonic'], 'nop')
        self.assertFalse(self.debug.request('decode', {'address': '0x10100', 'hex': '600000'})['ok'], 'whole words only')

    def test_saved_patch_takes_effect_now_and_off_takes_it_out(self):
        original = read_process(self.pid, self.base + 0x10404, 4)
        out = self.dbg('patch_save', address='0x10404', nop=True, name='Now')
        if 'Not changed in the running game now' in out['note'] and 'ptrace' in out['note'].lower():
            self.skipTest('ptrace unavailable here: ' + out['note'])
        self.assertIn('Applied to the running game now', out['note'])
        self.assertEqual(read_process(self.pid, self.base + 0x10404, 4), bytes.fromhex('60000000'),
                         'NOP is live without a reboot')
        entry = out['patch']
        off = self.dbg('patch_toggle', id=entry['id'], enabled=False)
        self.assertIn('Removed from the running game now', off['note'])
        self.assertEqual(read_process(self.pid, self.base + 0x10404, 4), original)
        on = self.dbg('patch_toggle', id=entry['id'], enabled=True)
        self.assertIn('Applied to the running game now', on['note'])
        self.assertEqual(read_process(self.pid, self.base + 0x10404, 4), bytes.fromhex('60000000'))
        self.dbg('patch_delete', id=entry['id'])
        self.assertEqual(read_process(self.pid, self.base + 0x10404, 4), original, 'delete takes it out too')

    def test_patch_saved_to_rpcs3_files_and_other_entries_kept(self):
        import yaml
        patches = os.path.join(self.conf, 'patches')
        os.makedirs(patches)
        user = ('Version: 1.2\n\nPPU-1111111111111111111111111111111111111111:\n  "Their patch":\n'
                '    Games:\n      "Other":\n        BLES00001: [ 01.00 ]\n    Patch:\n'
                '      - [ be32, 0x00010000, 0x60000000 ]\n\n' + HASH + ':\n  "Theirs on same game":\n'
                '    Games:\n      "Test":\n        BLUS30001: [ 01.02 ]\n    Patch:\n      - [ be16, 0x00010010, 0x1234 ]\n')
        with open(os.path.join(patches, 'imported_patch.yml'), 'w') as f:
            f.write(user)
        self.put(0x10200, bytes.fromhex('38600001'))
        saved = self.dbg('patch_save', address='0x10200', nop=True, name='Skip "intro"')
        entry = saved['patch']
        self.assertEqual((entry['before'], entry['after']), ('38600001', '60000000'))
        data = yaml.safe_load(open(os.path.join(patches, 'imported_patch.yml')))
        self.assertIn('Their patch', data['PPU-' + '1' * 40])
        ours = data[HASH][entry['rpcs3_name']]
        self.assertIn('Theirs on same game', data[HASH])
        self.assertEqual(ours['Patch'], [['be32', 0x10200, 0x60000000]])
        self.assertEqual(ours['Games'], {'Test Game: "Quotes"': {'BLUS30001': ['01.02']}})
        conf = yaml.safe_load(open(os.path.join(self.conf, 'config', 'patch_config.yml')))
        self.assertIs(conf[HASH][entry['rpcs3_name']]['Test Game: "Quotes"']['BLUS30001']['01.02']['Enabled'], True)
        self.dbg('patch_toggle', id=entry['id'], enabled=False)
        conf = yaml.safe_load(open(os.path.join(self.conf, 'config', 'patch_config.yml')))
        self.assertIs(conf[HASH][entry['rpcs3_name']]['Test Game: "Quotes"']['BLUS30001']['01.02']['Enabled'], False)
        self.dbg('patch_delete', id=entry['id'])
        data = yaml.safe_load(open(os.path.join(patches, 'imported_patch.yml')))
        self.assertEqual(set(data[HASH]), {'Theirs on same game'})
        self.assertIn('Their patch', data['PPU-' + '1' * 40])
        conf = yaml.safe_load(open(os.path.join(self.conf, 'config', 'patch_config.yml'))) or {}
        self.assertNotIn(HASH, conf)
        self.assertEqual(self.dbg('patch_list')['patches'], [])

    def test_hardware_watch_names_ppu_thread(self):
        reply = self.debug.request('watch_start', {'address': '0x20000F00', 'length': 4, 'mode': 'write'})
        if not reply['ok']:
            self.skipTest('hardware debug registers unavailable here: ' + reply['error'])
        self.assertEqual(reply['result']['watch']['views'], 2, 'both RPCS3 views are watched')
        self.cmd('t 20000f00 5')
        for _ in range(100):
            watch = self.dbg('watch_hits')['watch']
            if watch['hits'] >= 5:
                break
            time.sleep(0.02)
        self.assertGreaterEqual(watch['hits'], 5)
        site = watch['sites'][0]
        self.assertTrue(site['thread'].startswith('PPU['), site)
        self.assertIn('mov', site['instruction'])
        self.assertEqual(site['after'], struct.pack('>I', 1004).hex().upper())
        ps3 = site['ps3']
        self.assertEqual((ps3['kind'], ps3['function']), ('function', '0x00010400'), ps3)
        self.assertEqual([(c['address'], c['mnemonic']) for c in ps3['candidates']], [('0x00010404', 'stw')],
                         'only the 4-byte store of the function is a candidate')
        self.assertIn('one store of this size', ps3['note'])
        self.assertEqual(self.dbg('watch_stop')['watch']['running'], False)

    def test_registers_at_a_watch_hit_and_on_demand(self):
        reply = self.debug.request('watch_start', {'address': '0x20000F00', 'length': 4, 'mode': 'write'})
        if not reply['ok']:
            self.skipTest('hardware debug registers unavailable here: ' + reply['error'])
        self.cmd('t 20000f00 5')
        for _ in range(100):
            watch = self.dbg('watch_hits')['watch']
            if watch['hits'] >= 5:
                break
            time.sleep(0.02)
        site = watch['sites'][0]
        regs = dict(site['registers'])
        self.assertEqual(regs['pc'].split(' ')[0], '0x00010404', 'pc = the one store of the function')
        self.assertEqual(regs['r1 (sp)'].split(' ')[0], '0xD00FFF00', 'r1 read from the PPU thread object')
        self.assertEqual(regs['r2 (toc)'].split(' ')[0], '0x00890000')
        self.assertEqual(regs['r3'], '0x????????20000F00 · low 32 bits: 536874752 · from the hit (upper 32 bits unknown)',
                         'stw r4, 0(r3): r3 = the address')
        self.assertTrue(regs['r4'].startswith('0x????????000003EC · low 32 bits: 1004 · stored value'), regs['r4'])
        self.assertIn('older value', site['registers_note'])
        self.assertIn('"?" digits are unknown', site['registers_note'])
        refused = self.debug.request('registers', {})
        self.assertFalse(refused['ok'])
        self.assertIn('Stop the watch first', refused['error'])
        self.dbg('watch_stop')
        reply = self.debug.request('registers', {})
        if not reply['ok'] and 'stop RPCS3' in reply['error']:
            self.skipTest('ptrace unavailable here: ' + reply['error'])
        out = self.ok(reply)
        thread = out['threads'][0]
        self.assertEqual((thread['thread'], thread['state']), ('PPU[0x1000000]', 'waiting in RPCS3'),
                         'a waiting PPU thread is read through the pointer seen at the hit')
        regs = dict(thread['registers'])
        self.assertEqual(regs['r1 (sp)'].split(' ')[0], '0xD00FFF00')
        self.assertEqual(regs['r31'].split(' ')[0], '0x00001234')
        self.assertIn('general registers at thread +0x0 (confirmed', out['layout'])
        steps = {s['step']: s for s in self.dbg('probe')['steps']}
        self.assertTrue(steps['Registers'], steps.get('Registers'))

    def test_interpreter_style_hit_gives_exact_instruction(self):
        reply = self.debug.request('watch_start', {'address': '0x20000F10', 'length': 4, 'mode': 'write'})
        if not reply['ok']:
            self.skipTest('hardware debug registers unavailable here: ' + reply['error'])
        self.cmd('i 20000f10 3')
        for _ in range(100):
            watch = self.dbg('watch_hits')['watch']
            if watch['hits'] >= 3:
                break
            time.sleep(0.02)
        ps3 = watch['sites'][0]['ps3']
        self.assertEqual((ps3['kind'], ps3['address']), ('exact', '0x00010404'), ps3)
        self.assertEqual(ps3['candidates'][0]['mnemonic'], 'stw')

    def test_live_edit_redirects_compiled_chunk_to_the_interpreter(self):
        target = 0x20000E00
        mem = lambda: read_process(self.pid, self.base + target, 4)
        self.cmd(f'd {target:x} 1')
        self.assertEqual(mem(), struct.pack('>I', 1000), 'compiled chunk stores normally')
        reply = self.debug.request('live_apply', {'address': '0x10404', 'nop': True, 'expected': '90830000'})
        if not reply['ok'] and 'stop RPCS3' in reply['error']:
            self.skipTest('ptrace unavailable here: ' + reply['error'])
        out = self.ok(reply)
        self.assertTrue(out['full'], out)
        self.assertEqual(out['live']['cia_offset'], '0x1F8', 'current-address field found from compiled code')
        self.assertEqual(out['chunks'], ['0x00010400'])
        self.assertEqual(out['live']['methods'], {'code': 'unprotect', 'table': 'direct', 'ps3': 'second view'},
                         'read-only shared code: unprotected from inside RPCS3; PS3 code via the second view')
        self.put(target, bytes(4))
        self.cmd(f'd {target:x} 2')                     # direct call: only the trampoline can catch this
        self.assertEqual(mem(), bytes(4), 'the NOPed store no longer writes (direct call)')
        self.cmd(f't {target:x} 2')                     # through the table
        self.assertEqual(mem(), bytes(4), 'nor through the table')
        self.dbg('live_apply', address='0x10400', text='li r4, 77')          # any instruction, not only NOP
        self.dbg('live_undo', address='0x10404')                             # store back, li stays
        self.assertEqual([e['address'] for e in self.dbg('live_list')['live']['edits']], ['0x00010400'])
        self.cmd(f'd {target:x} 1')
        self.assertEqual(mem(), struct.pack('<I', 77), 'edited instruction runs live: the store now writes 77')
        note = self.dbg('live_undo_all')['note']
        self.assertIn('1 live edit', note)
        self.cmd(f'd {target:x} 1')
        self.assertEqual(mem(), struct.pack('>I', 1000), 'original compiled code is back')
        self.assertEqual(read_process(self.pid, self.base + 0x10400, 8).hex(), '7c0802a690830000', 'PS3 code restored')
        self.assertEqual(self.dbg('code_map')['functions'], 2, 'table entry restored')

    def test_two_instruction_live_edit_saves_and_undoes_as_one(self):
        reply = self.debug.request('live_apply', {'address': '0x10400', 'text': 'lis r4, 0xFF; ori r4, r4, 0xFFFF',
                                                  'expected': '7C0802A6'})
        if not reply['ok'] and 'stop RPCS3' in reply['error']:
            self.skipTest('ptrace unavailable here: ' + reply['error'])
        self.ok(reply)                                   # expected = the selected word only: still accepted
        saved = self.dbg('patch_save', address='0x10404', live=True, name='Cash')['patch']
        self.assertEqual((saved['address'], saved['before'], saved['after']),
                         ('0x00010400', '7C0802A690830000', '3C8000FF6084FFFF'),
                         'whole edit saved, original bytes from before the live edit')
        typed = self.dbg('patch_save', address='0x10400', text='li r4, 1; nop')['patch']
        self.assertEqual(typed['before'], '7C0802A690830000', 'typed save over a live edit keeps the true original')
        self.dbg('live_undo', address='0x10400')
        self.assertEqual(self.dbg('live_list')['live']['edits'], [], 'undo removes both words')
        self.assertEqual(read_process(self.pid, self.base + 0x10400, 8).hex(), '7c0802a690830000')

    def test_undo_never_overwrites_code_the_game_replaced(self):
        # alpha.68 audit (the GBA/DS/3DS/PS1 rule): new code loaded over a live edit must survive Undo.
        reply = self.debug.request('live_apply', {'address': '0x10404', 'nop': True})
        if not reply['ok'] and 'stop RPCS3' in reply['error']:
            self.skipTest('ptrace unavailable here: ' + reply['error'])
        self.ok(reply)
        game = bytes.fromhex('38A00005')                 # li r5, 5: the game's new code at that word
        write_process(self.pid, self.base + (1 << 32) + 0x10404, game)   # RPCS3's writable second view
        self.dbg('live_undo', address='0x10404')
        self.assertEqual(read_process(self.pid, self.base + 0x10404, 4), game, 'the game\'s new code is left alone')
        self.assertEqual(self.dbg('live_list')['live']['edits'], [])

    def test_probe_reports_live_edit_readiness(self):
        steps = {s['step']: s for s in self.dbg('probe')['steps']}
        self.assertTrue(steps['Live code edits (experimental)']['ok'], steps)
        self.assertIn('ready: current-address field +0x1F8', steps['Live code edits (experimental)']['detail'])
        self.assertIn('stub reads it', steps['Live code edits (experimental)']['detail'])
        self.assertIn('writes OK (table: direct, PS3 code: second view)', steps['Live code edits (experimental)']['detail'])

    def watch_hits(self, target, cmd, count):
        reply = self.debug.request('watch_start', {'address': f'0x{target:08X}', 'length': 4, 'mode': 'write'})
        if not reply['ok']:
            self.skipTest('hardware debug registers unavailable here: ' + reply['error'])
        self.cmd(f'{cmd} {target:x} {count}')
        for _ in range(100):
            watch = self.dbg('watch_hits')['watch']
            if watch['hits'] >= count:
                return watch
            time.sleep(0.02)
        return watch

    def test_live_nop_holds_on_paths_that_skip_the_redirect(self):
        target = 0x20000E40
        mem = lambda: read_process(self.pid, self.base + target, 4)
        site = self.watch_hits(target, 'b', 2)['sites'][0]
        self.assertEqual(site['ps3']['candidates'][0]['address'], '0x00010404', site)
        self.assertIn('compiled_store', site['ps3'], 'the compiled x86 store behind the hit is known')
        out = self.dbg('live_apply', address='0x10404', nop=True, expected='90830000')
        self.assertEqual(out['compiled_nops'], [site['ps3']['compiled_store']])
        self.assertIn('every path', out['note'])
        self.put(target, bytes(4))
        self.cmd(f'b {target:x} 2')                    # inner block entered directly: skips the chunk start
        self.assertEqual(mem(), bytes(4), 'NOP holds even on a path that never passes the redirect')
        self.cmd(f'd {target:x} 1')
        self.assertEqual(mem(), bytes(4))
        self.dbg('live_undo', address='0x10404')
        self.cmd(f'b {target:x} 1')
        self.assertEqual(mem(), struct.pack('>I', 1000), 'undo restores the compiled store too')

    def test_watch_reports_when_a_live_edit_is_bypassed(self):
        target = 0x20000E80
        self.dbg('live_apply', address='0x10404', nop=True, expected='90830000')     # no watch before: no pairing
        site = self.watch_hits(target, 'b', 2)['sites'][0]
        self.assertTrue(site['ps3'].get('bypassed'), site)
        self.assertIn('Still written by RPCS3', site['ps3']['note'])
        self.dbg('live_undo_all')

    def test_live_edit_in_code_with_a_writable_alias(self):
        reply = self.debug.request('live_apply', {'address': '0x10800', 'text': 'li r3, 5', 'expected': '38600000'})
        if not reply['ok'] and 'stop RPCS3' in reply['error']:
            self.skipTest('ptrace unavailable here: ' + reply['error'])
        out = self.ok(reply)
        self.assertEqual(out['live']['methods']['code'], 'shared alias')
        self.assertEqual(read_process(self.pid, self.base + 0x10800, 4).hex(), '38600005')
        self.dbg('live_undo_all')
        self.assertEqual(read_process(self.pid, self.base + 0x10800, 4).hex(), '38600000')

    def test_live_edit_outside_compiled_code_is_refused(self):
        reply = self.debug.request('live_apply', {'address': '0x00010000', 'nop': True})
        self.assertFalse(reply['ok'])
        self.assertIn('not inside code RPCS3 has compiled', reply['error'])

    def test_code_table_found(self):
        info = self.dbg('code_map')
        self.assertTrue(info['found'], info)
        self.assertEqual(info['table'], f'0x{self.base + (2 << 32):X}')
        self.assertEqual(info['functions'], 2)


class Wiring(unittest.TestCase):
    def test_registry_translates_ps3_like_3ds(self):
        from malory_target_core import TargetRegistry
        reg = TargetRegistry()
        cmd, out = reg._translate_scan('rpcs3', 'first', {'value_type': 'f64', 'mode': 'unknown'})
        self.assertEqual((cmd, out['type'], out['mode']), ('first', 6, 'unknown'))
        cmd, out = reg._translate_scan('rpcs3', 'first', {'value_type': 'auto', 'mode': 'exact', 'value': '5'})
        self.assertEqual(out['type'], 7)
        self.assertEqual(reg._translate_scan('rpcs3', 'next', {'mode': 'xor', 'value': '3'})[1]['op'], 'xor')
        self.assertEqual(reg._translate_scan('rpcs3', 'edit', {'value_type': 'u16', 'address': '0x10'})[1]['type'], 2)

    def test_all_library_lists_ps3_values_and_patches(self):
        import json
        import malory_library_all as lib
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, 'rpcs3-cheats'))
        os.makedirs(os.path.join(d, 'rpcs3-patches'))
        json.dump([{'id': 'a', 'name': 'Lives', 'address': '0x20000D00', 'type': 2, 'value': '9', 'enabled': True}],
                  open(os.path.join(d, 'rpcs3-cheats', 'BLUS30001.json'), 'w'))
        json.dump([{'id': 'b', 'name': 'Skip', 'address': '0x00010000', 'before': '38600001', 'after': '60000000',
                    'enabled': False}], open(os.path.join(d, 'rpcs3-patches', 'BLUS30001.json'), 'w'))

        class Empty:
            def all(self): return []
            def list(self): return []
            def titles(self): return []
        view = lib.overview(Empty(), Empty(), Empty(), os.path.join(d, 'none.json'), ps3_dir=d)
        ps3 = [g for g in view['groups'] if g['platform'] == 'ps3']
        self.assertEqual(sorted((g['kind'], g['items'][0]['detail']) for g in ps3),
                         [('patches', 'off · 38600001 → 60000000'), ('values', 'on · 9')])


class Stores(unittest.TestCase):
    def test_store_widths(self):
        from malory_rpcs3_code import store_width
        cases = {0x90830000: 4, 0xB0A30004: 2, 0x98830000: 1, 0xF8830000: 8, 0xF8830001: 8, 0xF8830002: None,
                 0xD0230008: 4, 0xD8230008: 8, 0x7C83292E: 4, 0x7C83292A: 8, 0x7C0802A6: None, 0x80830000: None,
                 0x7C0019CE: 16}
        for word, width in cases.items():
            self.assertEqual(store_width(word), width, hex(word))


class YamlText(unittest.TestCase):
    def test_upsert_into_four_space_file_and_remove(self):
        import yaml
        text = 'Version: 1.2\nPPU-x:\n    "A":\n        Patch:\n            - [ be32, 0x1, 0x2 ]\n'
        out = _upsert(text, 'PPU-x', 'Malory B', ['Patch:', '  - [ be32, 0x10, 0x60000000 ]'])
        data = yaml.safe_load(out)
        self.assertEqual(set(data['PPU-x']), {'A', 'Malory B'})
        again = _upsert(out, 'PPU-x', 'Malory B', ['Patch:', '  - [ be32, 0x20, 0x60000000 ]'])
        self.assertEqual(yaml.safe_load(again)['PPU-x']['Malory B']['Patch'], [['be32', 0x20, 0x60000000]])
        self.assertEqual(set(yaml.safe_load(_remove(again, 'PPU-x', 'Malory B'))['PPU-x']), {'A'})

    def test_old_format_file_is_never_rewritten(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, 'patches'))
        with open(os.path.join(d, 'patches', 'imported_patch.yml'), 'w') as f:
            f.write('PPU-abc:\n  - [ be32, 0x1, 0x2 ]\n')
        from malory_rpcs3_debug import Rpcs3DebugError
        with self.assertRaises(Rpcs3DebugError):
            PatchFiles(d).write('PPU-abc', {'id': 'f' * 32, 'name': 'x', 'address': '0x10', 'after': '60000000'},
                                't', 'BLUS30001', '01.00')


if __name__ == '__main__':
    unittest.main()
