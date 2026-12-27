"""N64 watchpoints (0.9.4-alpha.38), end to end: the real bin/reglatch (0.1.3: max_hits + captures) watching the
model RMG (tests/fixtures/n64: fake_rmg.c linked against the stand-in libmupen64plus.so, NOT mupen64plus). Each hit
captures the watched value while the writing thread is stopped."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_n64_cpu as cpu  # noqa: E402
import malory_n64_watch as n64watch  # noqa: E402
import malory_rmg as rmg  # noqa: E402
from malory_bridge import MaloryBridge  # noqa: E402
from malory_mgba_direct import start_time  # noqa: E402

REGLATCH = os.path.join(ROOT, 'bin', 'reglatch')
HERE = os.path.join(ROOT, 'tests', 'fixtures', 'n64')


class Units(unittest.TestCase):
    def test_host_windows_in_both_orders(self):
        self.assertEqual(n64watch.host_window(0x100021, 1, 'words'), (0x100022, 1))   # byte A -> A ^ 3
        self.assertEqual(n64watch.host_window(0x100012, 2, 'words'), (0x100010, 2))   # halfword A -> A ^ 2
        self.assertEqual(n64watch.host_window(0x100040, 4, 'words'), (0x100040, 4))
        self.assertEqual(n64watch.host_window(0x100048, 8, 'words'), (0x100048, 8))
        self.assertEqual(n64watch.host_window(0x100021, 1, 'big'), (0x100021, 1))
        with self.assertRaises(ValueError):
            n64watch.host_window(0x100042, 4, 'words')

    def test_unaligned_values_cover_only_the_requested_bytes(self):
        """The hardware slots cover exactly the guest bytes in either RAM layout."""
        for order in ('big', 'words'):
            for width in (1, 2, 4, 8):
                for offset in range(0x10F298, 0x10F2A0):
                    windows, (lo, hi), split = n64watch.windows(offset, width, order)
                    expected = {i ^ 3 if order == 'words' else i for i in range(offset, offset + width)}
                    actual = {i for start, length in windows for i in range(start, start + length)}
                    self.assertEqual(actual, expected)
                    self.assertLessEqual(len(windows), 4)
                    self.assertTrue(all(start % length == 0 for start, length in windows))
                    self.assertEqual((lo, hi, split), (min(actual), max(actual) + 1, len(windows) > 1))
        # N64 bytes 0x9C..0xA3 = 11 22 33 44 | 55 66 77 88 held as host-native words: 44 33 22 11 88 77 66 55
        span = bytes.fromhex('44332211' '88776655')
        self.assertEqual(n64watch.extract(span, 0x10F29C, 0x10F29D, 4, 'words'), 0x22334455)
        self.assertEqual(n64watch.extract(span, 0x10F29C, 0x10F29D, 2, 'words'), 0x2233)
        self.assertEqual(n64watch.extract(bytes.fromhex('1122334455667788'), 0x10F298, 0x10F29D, 2, 'big'), 0x6677)
        self.assertIsNone(n64watch.extract(span[:4], 0x10F29C, 0x10F29D, 4, 'words'))

    def test_access_check_with_the_registers(self):
        sw = 0xACA20040                                            # sw v0, 0x40(a1)
        regs = {f'r{i}': 0 for i in range(32)}
        regs['r5'] = 0x80100000
        self.assertEqual(n64watch.check_access(sw, regs, 0x100040, 0x100044, 'write'), 'verified')
        self.assertEqual(n64watch.check_access(sw, regs, 0x100042, 0x100043, 'write'), 'verified', 'a byte inside it')
        self.assertEqual(n64watch.check_access(sw, regs, 0x100044, 0x100048, 'write'), '', 'the next word')
        self.assertEqual(n64watch.check_access(0x8CA20040, regs, 0x100040, 0x100044, 'write'), 'kind', 'lw: a read')
        self.assertEqual(n64watch.check_access(0x8CA20040, regs, 0x100040, 0x100044, 'access'), 'verified')
        self.assertEqual(n64watch.check_access(0x00000000, regs, 0x100040, 0x100044, 'access'), '', 'nop')
        self.assertEqual(n64watch.check_access(0xF4A00040, regs, 0x100040, 0x100048, 'write'), 'verified', 'sdc1')

    def test_values_in_n64_order(self):
        self.assertEqual(n64watch.value_of(bytes.fromhex('78563412'), 4, 'words'), 0x12345678)
        self.assertEqual(n64watch.value_of(bytes.fromhex('12345678'), 4, 'big'), 0x12345678)
        self.assertEqual(n64watch.value_of(bytes.fromhex('44332211' '88776655'), 8, 'words'), 0x1122334455667788)
        self.assertIsNone(n64watch.value_of(b'', 4, 'words'))


    def test_host_store_sample_is_available_even_without_guest_cpu_state(self):
        service = SimpleNamespace()
        watch = n64watch.N64Watch(service, None)
        watch.state = {'mode': 'write', 'kind': 'none', 'windows': [(0x10100040, 4)], 'seen': 0,
                       'sites': {}, 'order_seen': [], 'offset': 0x100040, 'span_lo': 0x100040,
                       'width': 4, 'order': 'words', 'hits': 0, 'last': 41}
        watch._take([{'sequence': 1, 'kind': 'watchpoint', 'address': '0x10100040',
                      'rip': '0x1234', 'module': '[anonymous mapping]',
                      'captures': ['2a000000'], 'registers': {'rax': '0x80100000'}}])
        site = watch.state['sites']['0x1234']
        self.assertEqual(site['host_regs'], {'rax': '0x80100000'})
        self.assertEqual(site['sample_after'], 42)
        self.assertIsNone(site['pc'])
        self.assertEqual(site['verdict'], '')

    def test_stock_block_requires_host_store_to_overlap_hardware_slot(self):
        inst = SimpleNamespace(session='game', base=0x10000000, size=0x800000, order='words')
        watch = n64watch.N64Watch(SimpleNamespace(), None)
        watch.state = {'inst': inst}
        event = {'rip': '0x20000003', 'registers': {'rcx': '0x10100040', 'r15': '0x0'},
                 'n64_block': {'start': 0x80100200, 'words': '01006b25feff00104000a2ac',
                               'guest_pc': 0x80100208,
                               'writer': {'address': '0x20000000', 'size': 3,
                                          'mnemonic': 'mov dword ptr [rcx+r15*1], eax'}}}
        hit = watch._compiled_hit(event, 0x10100040, 4)
        self.assertEqual(hit[1], (0x80100208, 0xACA20040, 'verified', None))
        self.assertIsNone(watch._compiled_hit(event, 0x10100044, 4))
        event['rip'] = '0x20000004'
        self.assertIsNone(watch._compiled_hit(event, 0x10100040, 4))

    def test_block_filters_by_width_when_guest_base_was_folded(self):
        inst = SimpleNamespace(base=0x10000000, size=0x800000, order='words')
        watch = n64watch.N64Watch(SimpleNamespace(), None)
        watch.state = {'inst': inst}
        event = {'rip': '0x20000003', 'registers': {'rcx': '0x10100040'},
                 'n64_block': {'start': 0x80100200, 'words': '4000a2a04000a2ac',
                               'writer': {'address': '0x20000000', 'size': 3,
                                          'mnemonic': 'mov dword ptr [rcx], eax'}}}
        _store, exact, candidates, _block = watch._compiled_hit(event, 0x10100040, 4)
        self.assertIsNone(exact)
        self.assertEqual([(c['pc'], c['matched']) for c in candidates], [(0x80100204, False)])

    def test_a_single_guessed_recompiler_candidate_stays_a_candidate(self):
        inst = SimpleNamespace(session='game', base=0x10000000, size=0x800000, order='words')
        watch = n64watch.N64Watch(SimpleNamespace(instance=lambda: inst), None)
        watch.state = {'session': inst.session, 'width': 4, 'kind': 'recompiler', 'armed_at': time.monotonic(),
                       'sites': {}, 'order_seen': ['0x1234'], 'split': False, 'address': '0x80100040',
                       'mode': 'write', 'hits': 1, 'running': True, 'ended': '', 'last': 42,
                       'before': 41, 'cpu': 'test'}
        site = {'id': '0x1234', 'host_rip': '0x1234', 'count': 1, 'before': 41, 'after': 42, 'changes': 1,
                'pc': None, 'word': None, 'verdict': '', 'regs': None,
                'host_regs': {'rax': '0x80100000'}, 'sample_after': 42}
        watch.state['sites'][site['id']] = site
        guess = {'pc': 0x80100200, 'text': 'sw v0, 0x40(a1)'}
        with patch.object(n64watch.jit, 'narrow', return_value=[guess]):
            watch._narrow_site(site, {'written': '0x10100040', 'written_size': 4})
        result = watch._view()['watch']['sites'][0]
        self.assertFalse(result['verified'])
        self.assertEqual(result['pc'], '')
        self.assertEqual(result['candidates'][0]['pc'], '0x80100200')


@unittest.skipUnless(shutil.which('cc') and os.access(REGLATCH, os.X_OK), 'needs a C compiler and bin/reglatch')
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        subprocess.run(['cc', '-O1', '-fPIC', '-shared', '-o', os.path.join(cls.build, 'libmupen64plus.so'),
                        os.path.join(HERE, 'fake_core.c')], check=True)
        cls.exe = os.path.join(cls.build, 'RMG')
        subprocess.run(['cc', '-O1', '-o', cls.exe, os.path.join(HERE, 'fake_rmg.c'), '-Wl,--no-as-needed',
                        '-L' + cls.build, '-lmupen64plus', '-Wl,-rpath,' + cls.build], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def watch(self, address, length, seconds=1.5, max_hits=None, until_stopped=False, options=''):
        async def go():
            game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '0'] + ([options] if options else []),
                                    stdout=subprocess.PIPE, text=True)
            game.stdout.readline()
            rmg.forget(game.pid)
            cpu.forget_cpu()
            time.sleep(0.1)
            svc = rmg.RmgService(settings_dir=self.build, running_fn=lambda: [(game.pid, start_time(game.pid))])
            bridge = MaloryBridge(REGLATCH, self.build)
            watch = n64watch.N64Watch(svc, bridge)
            saved = n64watch.MAX_HITS
            if max_hits:
                n64watch.MAX_HITS = max_hits
            try:
                started = await watch.request('start', {'address': address, 'length': length, 'mode': 'write'})
                if not started['ok'] and 'ptrace' in str(started.get('error')).lower():
                    self.skipTest(started['error'])
                self.assertTrue(started['ok'], started)
                end = time.time() + seconds
                view = started['result']['watch']
                while time.time() < end:
                    await asyncio.sleep(0.2)
                    reply = await watch.request('hits', {})
                    self.assertTrue(reply['ok'], reply)
                    view = reply['result']['watch']
                    if until_stopped and not view['running']:
                        break
                if not until_stopped:
                    view = (await watch.request('stop', {}))['result']['watch']
                state = (await bridge.request('debug_state', {}))['result']
                return view, state, game.poll()
            finally:
                n64watch.MAX_HITS = saved
                await watch.close()
                game.kill()
                game.wait()
                svc.close()
                if bridge.proc:
                    bridge.proc.kill()
                    await bridge.proc.wait()
        return asyncio.run(go())

    def test_every_write_with_the_value(self):
        view, state, exited = self.watch('0x80100040', 4)            # the frame counter: written every 20 ms
        self.assertIsNone(exited, 'the game kept running')
        self.assertGreater(view['hits'], 20)
        self.assertEqual(len(view['sites']), 1, 'one N64 store, one writer')
        site = view['sites'][0]
        self.assertEqual(site['count'], view['hits'])
        self.assertGreater(int(site['after'], 16), int(site['before'], 16), 'the counter rose')
        self.assertEqual(site['changes'], site['count'], 'each hit changed the value')
        self.assertFalse(view['pc_known'])
        self.assertEqual(state['pid'], 0, 'Stop let go of RMG')

    def test_a_value_rewritten_with_the_same_number(self):
        view, _state, _exited = self.watch('0x80100030', 4)            # the game writes 100 there every frame
        site = view['sites'][0]
        self.assertEqual((site['before'], site['after'], site['changes']), ('0x00000064', '0x00000064', 0))
        self.assertGreater(site['count'], 20, 'rewrites are hits too')

    def test_stops_by_itself_after_the_hit_budget(self):
        view, state, exited = self.watch('0x80100040', 4, seconds=4, max_hits=10, until_stopped=True)
        self.assertEqual((view['hits'], view['running']), (10, False))
        self.assertIn('Stopped after 10 hits', view['ended'])
        self.assertEqual((state['pid'], exited), (0, None), 'RegLatch let go by itself and the game runs on')

    def test_recompiler_candidate_remains_unverified(self):
        view, _state, _exited = self.watch('0x80100040', 4)
        self.assertEqual((view['exact'], view['kind']), (False, 'recompiler'))
        site = view['sites'][0]
        self.assertEqual((site['pc'], site['instruction'], site['verified']), ('', '', False))
        self.assertEqual([(c['pc'], c['matched']) for c in site['candidates']], [('0x80100200', True)])
        self.assertEqual((site['store']['address'], site['store']['width'], site['fits']), ('0x80100040', 4, 1))

    def test_interpreter_gives_the_exact_writer_and_registers(self):
        """alpha.39: like the other platforms. The model's frame counter is written by sw v0, 0x40(a1) at
        0x80100200 while the interpreter's PC points there."""
        view, _state, exited = self.watch('0x80100040', 4, options='interp')
        self.assertIsNone(exited)
        self.assertEqual((view['exact'], view['note']), (True, ''))
        self.assertEqual(len(view['sites']), 1)
        site = view['sites'][0]
        self.assertEqual((site['pc'], site['instruction'], site['verified'], site['access']),
                         ('0x80100200', 'sw v0, 0x40(a1)', True, 'store'))
        regs = dict(site['registers'])
        self.assertEqual((regs['pc'], regs['a1']), ('0x80100200', '0x80100000'))
        self.assertEqual(int(regs['v0'], 16), int(site['after'], 16), 'v0 at the hit is the value it stored')
        self.assertEqual(site['count'], view['hits'])

    def test_interpreter_hit_that_cannot_be_verified_is_not_trusted(self):
        view, _state, _exited = self.watch('0x80100030', 4, options='interp')   # written by C, not by an instruction
        self.assertTrue(view['exact'])
        self.assertEqual(len(view['sites']), 1, 'grouped by RMG code, not split by an unchecked PC')
        self.assertFalse(view['sites'][0]['verified'])

    def test_unaligned_address_from_the_library(self):
        """A 4-byte watch at 0x80100041 covers the frame counter's word: its sw is the verified writer."""
        view, _state, _exited = self.watch('0x80100041', 4, options='interp')
        self.assertTrue(view['sites'] and view['sites'][0]['verified'], view)
        self.assertEqual(view['sites'][0]['pc'], '0x80100200')
        self.assertIn('hardware slots', view['note'])

    def test_quiet_value_and_halfword_window(self):
        view, _state, _exited = self.watch('0x80100012', 2, seconds=0.8)  # 0x1234, never written again
        self.assertEqual((view['hits'], view['start_value'], view['value']), (0, '0x1234', '0x1234'))


if __name__ == '__main__':
    unittest.main()
