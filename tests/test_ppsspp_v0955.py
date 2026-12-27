"""PPSSPP (PSP): Find, Memory, saved values, Debug (watch, code, live edits, CWCheat patches) and Probe, end to end
against a fake PPSSPP remote debugger (tests/fake_ppsspp.py: a real WebSocket server over fake PSP RAM)."""
import os
import struct
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from fake_ppsspp import FakePpsspp  # noqa: E402
from malory_mgba_direct import start_time  # noqa: E402
from malory_ppsspp import PpssppService, forget, ram_regions  # noqa: E402
from malory_ppsspp_debug import (PspDebugger, assemble_psp, cheats_enabled, remove_block,  # noqa: E402
                                     upsert_block)
from malory_ppsspp_ws import Session, connect, listening_ports  # noqa: E402
from malory_userfiles import write_user_file  # noqa: E402

PID = os.getpid()
CODE = 0x08804000


def le(text):
    return assemble_psp(text, 0).hex().upper()


class PpssppTest(unittest.TestCase):
    def setUp(self):
        forget(PID)
        self.fake = FakePpsspp()
        self.tmp = tempfile.TemporaryDirectory()
        self.psp = os.path.join(self.tmp.name, 'ppsspp', 'PSP')
        os.makedirs(os.path.join(self.psp, 'SYSTEM'))
        with open(os.path.join(self.psp, 'SYSTEM', 'ppsspp.ini'), 'w') as f:
            f.write('[General]\nEnableCheats = True\n')
        session = Session(lambda pid: connect(pid, ports_fn=lambda _p: [('127.0.0.1', self.fake.port)]))
        started = start_time(PID)
        self.svc = PpssppService(settings_dir=os.path.join(self.tmp.name, 'settings'), running_fn=lambda: [(PID, started)],
                                 maps_fn=self.fake.maps, session=session)
        self.dbg = PspDebugger(self.svc, settings_dir=os.path.join(self.tmp.name, 'settings'),
                               psp_dir_fn=lambda _pid: self.psp)

    def tearDown(self):
        self.dbg.close()
        self.svc.close()
        self.fake.stop()
        forget(PID)
        self.tmp.cleanup()

    def ok(self, reply):
        self.assertTrue(reply['ok'], reply.get('error'))
        return reply['result']

    def s(self, action, **args):
        return self.ok(self.svc.request(action, args))

    def d(self, action, **args):
        return self.ok(self.dbg.request(action, args))

    def code(self, address, *lines):
        self.fake.put(address, b''.join(assemble_psp(t, address + 4 * i) for i, t in enumerate(lines)))

    # ------------------------------------------------------------------ Find / Memory / values
    def test_status_finds_psp_ram_and_game(self):
        for i in range(8):
            self.fake.put_word(0x08800000 + i * 0x40000, 0x1000 + i)      # non-zero samples confirm the base
        status = self.s('status')
        self.assertEqual((status['rom_code'], status['rom_title']), ('ULUS10041', 'Test Game'))
        self.assertEqual(status['base'], f'0x{self.fake.base:X}')
        self.assertEqual(status['game']['console'], 'PSP')
        self.assertEqual(ram_regions(self.fake.maps(PID), self.fake.base), [(0x08000000, 0x0A000000)])

    def test_scan_edit_freeze_and_memory_browser(self):
        self.fake.put_word(0x08A00000, 1234)
        self.fake.put_word(0x08B00010, 1234)
        first = self.s('first', type=3, mode='exact', value='1234')
        self.assertEqual({r['address'] for r in first['rows']} >= {'0x08A00000', '0x08B00010'}, True, first['rows'])
        self.fake.put_word(0x08A00000, 99)
        rows = self.s('next', op='exact', value='99')['rows']
        self.assertEqual([r['address'] for r in rows], ['0x08A00000'])
        self.assertEqual(rows[0]['region'], 'user RAM')
        self.s('edit', address='0x08A00000', value='500', type=3)
        self.assertEqual(self.fake.word(0x08A00000), 500, 'little-endian write')
        self.s('freeze', address='0x08A00000', type=3)
        self.fake.put_word(0x08A00000, 1)
        deadline = time.time() + 2
        while self.fake.word(0x08A00000) != 500 and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.fake.word(0x08A00000), 500, 'frozen value written back')
        self.s('unfreeze', address='0x08A00000')
        page = self.s('browser-read', address='0x08A00000', length=8)
        self.assertEqual(page['bytes'][:4], [0xF4, 0x01, 0, 0])
        out = self.s('browser-write', address='0x08A00000', starttime=page['starttime'], game=page['game'], expected_hex='F4010000',
                     new_hex='07000000')
        self.assertTrue(out['verified'])
        self.assertEqual(self.fake.word(0x08A00000), 7)

    def test_saved_values_apply_in_background(self):
        saved = self.s('cheat_save', address='0x08A00100', type=2, value='321', name='Lives')
        self.assertEqual(saved['cheat']['name'], 'Lives')
        deadline = time.time() + 3
        while self.fake.get(0x08A00100, 2) != struct.pack('<H', 321) and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.fake.get(0x08A00100, 2), struct.pack('<H', 321))
        self.s('cheat_toggle', id=saved['cheat']['id'])
        self.assertFalse(self.s('cheats')['cheats'][0]['enabled'])

    # ------------------------------------------------------------------ code view
    def test_disassembly_uses_ppsspp_names_and_original_code(self):
        self.code(CODE, 'addiu sp, sp, -16', 'lui v0, 0xFF', 'ori v0, v0, 0xFFFF', 'nop', 'sw v0, 0(a0)')
        self.fake.put_word(CODE + 12, 0x0085102C)                 # Allegrex "max v0, a0, a1"
        self.fake.compile_block(CODE)
        self.assertEqual(self.fake.word(CODE) >> 24, 0x68, 'RAM holds the JIT marker')
        rows = self.d('disassemble', address='0x08804000', count=10)
        self.assertEqual(rows['decoder'], 'PPSSPP')
        self.assertEqual([r['mnemonic'] for r in rows['rows'][:5]], ['addiu', 'lui', 'ori', 'max', 'sw'],
                         'original instruction behind compiled code; macro split; Allegrex names from PPSSPP')
        self.assertEqual(rows['rows'][0]['bytes'], le('addiu sp, sp, -16'))

    def test_live_edits_one_and_two_instructions(self):
        self.code(CODE, 'addiu sp, sp, -16', 'lui v0, 0x1', 'ori v0, v0, 0x2', 'sw v0, 0(a0)', 'jr ra')
        self.fake.compile_block(CODE)
        out = self.d('live_apply', address='0x0880400C', nop=True, expected=le('sw v0, 0(a0)'))
        self.assertEqual(self.fake.word(CODE + 12), 0, 'store NOPed in PSP RAM')
        self.assertIn('full speed', out['note'])
        self.d('live_apply', address='0x08804004', text='lui v0, 0xFF; ori v0, v0, 0xFFFF', expected=le('lui v0, 0x1'))
        self.assertEqual(self.fake.get(CODE + 4, 8).hex().upper(), le('lui v0, 0xFF') + le('ori v0, v0, 0xFFFF'))
        edits = self.d('live_list')['live']['edits']
        self.assertEqual([e['address'] for e in edits], ['0x08804004', '0x08804008', '0x0880400C'])
        self.d('live_apply', address='0x08804000', text='addiu sp, sp, -32', expected=le('addiu sp, sp, -16'))
        self.assertEqual(self.fake.original(CODE), struct.unpack('<I', assemble_psp('addiu sp, sp, -32', 0))[0],
                         'edit at a compiled block start: PPSSPP dropped the block and runs the edit')
        self.d('live_undo', address='0x08804008')                  # one unit: both words of the lui/ori edit
        self.assertEqual(self.fake.get(CODE + 4, 8).hex().upper(), le('lui v0, 0x1') + le('ori v0, v0, 0x2'))
        self.assertIn('2 live edit', self.d('live_undo_all')['note'])
        self.assertEqual(self.fake.word(CODE + 12), struct.unpack('<I', assemble_psp('sw v0, 0(a0)', 0))[0])
        self.assertEqual(self.d('live_list')['live']['edits'], [])

    # ------------------------------------------------------------------ CWCheat patches
    def test_patches_saved_as_cwcheat_and_other_cheats_kept(self):
        cheats = os.path.join(self.psp, 'Cheats')
        os.makedirs(cheats)
        path = os.path.join(cheats, 'ULUS10041.ini')
        with open(path, 'w') as f:
            f.write('_S ULUS-10041\n_G Test Game\n_C1 Their infinite health\n_L 0x20001000 0x00000063\n')
        self.code(CODE + 0x40, 'lui v0, 0x1', 'ori v0, v0, 0x2')
        self.d('live_apply', address='0x08804040', text='lui v0, 0xFF; ori v0, v0, 0xFFFF')
        saved = self.d('patch_save', address='0x08804044', live=True, name='Cash')['patch']
        self.assertEqual((saved['address'], saved['before'], saved['after']),
                         ('0x08804040', le('lui v0, 0x1') + le('ori v0, v0, 0x2'),
                          le('lui v0, 0xFF') + le('ori v0, v0, 0xFFFF')))
        text = open(path).read()
        self.assertIn('_C1 Their infinite health\n_L 0x20001000 0x00000063\n', text)
        self.assertIn(f'_C1 Malory Cash #{saved["id"][:6]}\n_L 0x20004040 0x3C0200FF\n_L 0x20004044 0x3442FFFF\n', text)
        self.d('patch_toggle', id=saved['id'])
        self.assertIn(f'_C0 Malory Cash #{saved["id"][:6]}\n', open(path).read())
        self.d('patch_rename', id=saved['id'], name='Max cash')
        self.assertIn(f'_C0 Malory Max cash #{saved["id"][:6]}\n', open(path).read())
        self.code(CODE + 0x100, 'li v0, 1')
        typed = self.d('patch_save', address='0x08804100', text='nop')['patch']
        self.assertEqual(len(self.d('patch_list')['patches']), 2)
        self.d('patch_delete', id=saved['id'])
        self.d('patch_delete', id=typed['id'])
        self.assertEqual(open(path).read(), '_S ULUS-10041\n_G Test Game\n_C1 Their infinite health\n'
                                            '_L 0x20001000 0x00000063\n', 'only Malory blocks are touched')

    def test_saved_patch_takes_effect_now_and_off_takes_it_out(self):
        self.code(CODE + 0x300, 'li v0, 1')
        original = self.fake.get(CODE + 0x300, 4)
        self.fake.compile_block(CODE + 0x300)
        out = self.d('patch_save', address='0x08804300', text='li v0, 5', name='Five')
        self.assertIn('Applied to the running game now', out['note'])
        self.assertEqual(self.fake.original(CODE + 0x300), struct.unpack('<I', assemble_psp('li v0, 5', 0))[0],
                         'live without a restart (PPSSPP only reads its cheat file when a game starts)')
        entry = out['patch']
        off = self.d('patch_toggle', id=entry['id'])
        self.assertIn('Removed from the running game now', off['note'])
        self.assertEqual(self.fake.get(CODE + 0x300, 4), original)
        self.assertIn('Applied to the running game now', self.d('patch_toggle', id=entry['id'])['note'])
        self.d('patch_delete', id=entry['id'])
        self.assertEqual(self.fake.get(CODE + 0x300, 4), original, 'delete takes it out too')
        self.code(CODE + 0x400, 'li v0, 1')
        saved = self.d('patch_save', address='0x08804400', text='li v0, 7', name='Seven')['patch']
        self.d('patch_toggle', id=saved['id'])                          # off
        self.code(CODE + 0x400, 'addiu v0, v0, 1')                      # other code there now (another version)
        note = self.d('patch_toggle', id=saved['id'])['note']
        self.assertIn('Not applied to the running game now', note)
        self.assertEqual(self.fake.get(CODE + 0x400, 4), assemble_psp('addiu v0, v0, 1', 0), 'nothing written')

    def test_cheat_file_created_and_status_reports_enable_cheats(self):
        self.d('patch_save', address='0x08804100', text='li v0, 99', name='x')
        text = open(os.path.join(self.psp, 'Cheats', 'ULUS10041.ini')).read()
        self.assertTrue(text.startswith('_S ULUS-10041\n_G Test Game\n_C1 Malory x #'))
        self.assertTrue(self.d('status')['cheats_enabled'])
        with open(os.path.join(self.psp, 'SYSTEM', 'ppsspp.ini'), 'w') as f:
            f.write('[General]\nEnableCheats = False\n')
        self.assertIs(cheats_enabled(self.psp), False)
        self.assertFalse(self.dbg.request('patch_save', {'address': '0x08000100', 'text': 'li v0, 5'})['ok'],
                         'CWCheat reaches user RAM only')

    def test_cwcheat_block_helpers(self):
        entry = {'id': 'abcdef123', 'name': 'N', 'address': '0x08900000', 'after': '00000000', 'enabled': True}
        text = upsert_block('', entry, 'ULES00001', 'Game')
        self.assertEqual(text, '_S ULES-00001\n_G Game\n_C1 Malory N #abcdef\n_L 0x20100000 0x00000000\n')
        self.assertEqual(remove_block(text, entry), '_S ULES-00001\n_G Game\n')

    # ------------------------------------------------------------------ watch
    def _store_soon(self, pc, address, value, delay=0.3):
        def go():
            time.sleep(delay)
            self.fake.game_store(pc, address, value)
        thread = threading.Thread(target=go)
        thread.start()
        return thread

    def _hits(self, want=1, timeout=4):
        end = time.time() + timeout
        while time.time() < end:
            watch = self.d('watch_hits')['watch']
            if watch and watch['hits'] >= want:
                return watch
            time.sleep(0.05)
        return self.d('watch_hits')['watch']

    def test_watch_catches_the_very_first_hit(self):
        self.fake.log_hits = False                      # PPSSPP's logging is off by default: never rely on it
        self.code(CODE, 'sw v0, 0(a0)')
        self.d('watch_start', address='0x08A00000', length=4, mode='write')
        self.assertEqual(self.fake.memchecks[(0x08A00000, 4)]['enabled'], True, 'pause at hits from the start')
        self._store_soon(CODE, 0x08A00000, 77, delay=0.05).join()       # ONE store
        watch = self._hits()
        self.assertEqual(watch['hits'], 1, 'the first write is caught')
        self.assertEqual(watch['sites'][0]['pc'], '0x08804000')
        self.assertTrue(watch['sites'][0]['instruction'].startswith('sw v0'), watch['sites'][0])
        self.assertEqual(watch['sites'][0]['access'], 'store')
        self.assertTrue(any(c.get('event') == 'cpu.resume' for c in self.fake.calls), 'resumed at once')
        self.assertNotIn('registers', watch['sites'][0], 'no registers unless asked')
        self.d('watch_stop')
        self.assertEqual(self.fake.memchecks, {}, 'memory breakpoint removed')

    def test_only_pauses_caused_by_reroll_are_resumed(self):
        self.fake.cpu_stepping = True                     # paused by something else (PPSSPP's own debugger)
        status = self.d('status')
        self.assertFalse(status['resumed'])
        self.assertTrue(status['paused_elsewhere'])
        self.assertFalse(any(c.get('event') == 'cpu.resume' for c in self.fake.calls), 'a foreign pause is kept')
        self.dbg._lease = True                            # a Malory watch-hit pause whose resume got lost
        self.assertTrue(self.d('status')['resumed'])
        end = time.time() + 2
        while not any(c.get('event') == 'cpu.resume' for c in self.fake.calls) and time.time() < end:
            time.sleep(0.02)
        self.assertTrue(any(c.get('event') == 'cpu.resume' for c in self.fake.calls))
        self.fake.cpu_stepping = True
        self.assertEqual(self.d('resume')['note'], 'PPSSPP resumed.', 'deliberate resume on request')

    def test_register_read_keeps_an_existing_pause(self):
        self.fake.regs_need_stepping = True
        self.fake.cpu_stepping = True                     # the person paused PPSSPP
        self.d('registers')
        time.sleep(0.1)
        self.assertTrue(self.fake.cpu_stepping, 'still paused after reading')
        self.assertFalse(any(c.get('event') == 'cpu.resume' for c in self.fake.calls))

    def test_patch_clash_is_warned(self):
        self.code(CODE + 0x200, 'li v0, 1')
        self.d('patch_save', address='0x08804200', text='li v0, 5', name='Five')
        note = self.d('live_apply', address='0x08804200', nop=True)['note']
        self.assertIn('saved patch "Five" is ON', note)

    # ------------------------------------------------------------------ sessions (same PID, another game)
    def _switch(self):
        self.fake.switch_game({'id': 'ULES00002', 'title': 'Game B', 'version': '1.00'})
        end = time.time() + 2
        while self.svc.session.generation(PID) < 2 and time.time() < end:
            time.sleep(0.02)

    def test_freeze_never_writes_into_the_next_game(self):
        self.fake.put_word(0x08A00000, 500)
        self.s('freeze', address='0x08A00000', type=3)
        self.fake.put_word(0x08A00000, 1)
        end = time.time() + 2
        while self.fake.word(0x08A00000) != 500 and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(self.fake.word(0x08A00000), 500, 'freeze works in game A')
        self._switch()
        self.fake.put_word(0x08A00000, 7)                 # game B's own value at the same address
        time.sleep(0.6)
        self.assertEqual(self.fake.word(0x08A00000), 7, 'game A\'s freeze wrote nothing into game B')
        status = self.s('status')
        self.assertEqual((status['rom_code'], status['freezes']), ('ULES00002', 0))
        self.assertIn('temporary freeze', status['note'])

    def test_live_edits_are_not_undone_into_the_next_game(self):
        self.code(CODE, 'addiu sp, sp, -16', 'sw v0, 0(a0)')
        self.d('live_apply', address='0x08804004', nop=True)
        self._switch()
        self.code(CODE, 'addiu sp, sp, -32', 'lw v0, 0(a0)')     # game B's code at the same address
        b_code = self.fake.get(CODE, 8)
        out = self.d('live_undo_all')
        self.assertEqual(self.fake.get(CODE, 8), b_code, 'no write of game A\'s originals into game B')
        self.assertEqual(out['live']['edits'], [])
        self.assertFalse(self.dbg.request('live_undo', {'address': '0x08804004'})['ok'])

    def test_undo_never_overwrites_code_the_game_replaced(self):
        # alpha.68 audit (the GBA/DS/3DS/PS1 rule): the game loaded new code over a live edit (an overlay);
        # Undo must not write the old instruction into it.
        self.code(CODE, 'addiu sp, sp, -16', 'sw v0, 0(a0)')
        self.d('live_apply', address='0x08804004', nop=True)
        self.code(CODE + 4, 'lw v1, 0(a1)')                   # the game's new code at that word
        overlay = self.fake.get(CODE + 4, 4)
        out = self.d('live_undo', address='0x08804004')
        self.assertEqual(self.fake.get(CODE + 4, 4), overlay, 'the game\'s new code is left alone')
        self.assertEqual(out['live']['edits'], [])

    # ------------------------------------------------------------------ recovery-safe undo, verified writes
    def test_failed_undo_keeps_the_originals_for_a_retry(self):
        self.code(CODE, 'lui v0, 0x1', 'ori v0, v0, 0x2', 'sw v0, 0(a0)')
        original = self.fake.get(CODE, 12)
        self.d('live_apply', address='0x08804000', text='lui v0, 0xFF; ori v0, v0, 0xFFFF')
        self.d('live_apply', address='0x08804008', nop=True)
        self.fake.fail_writes = {CODE + 4}                # the second word of the pair cannot be written back
        out = self.d('live_undo', address='0x08804000')
        self.assertEqual(out['kept'], ['0x08804004'])
        self.assertIn('originals are kept', out['note'])
        states = {e['address']: e['state'] for e in out['live']['edits']}
        self.assertEqual(states, {'0x08804004': 'restore failed', '0x08804008': 'verified'})
        all_out = self.d('live_undo_all')                 # still failing: kept again, the other word restored
        self.assertEqual(all_out['kept'], ['0x08804004'])
        self.fake.fail_writes = set()
        self.d('live_undo', address='0x08804004')         # retry succeeds
        self.assertEqual(self.fake.get(CODE, 12), original)
        self.assertEqual(self.d('live_list')['live']['edits'], [])

    def test_unverified_write_is_not_reported_as_verified(self):
        self.code(CODE, 'sw v0, 0(a0)')
        self.fake.no_readback = True
        out = self.d('live_apply', address='0x08804000', nop=True)
        self.assertEqual(out['outcome'], 'unverified')
        self.assertIn('could not read the code back', out['note'])
        self.assertEqual(out['live']['edits'][0]['state'], 'unverified')
        self.fake.no_readback = False
        self.fake.fail_writes = {CODE + 0x10}
        self.code(CODE + 0x10, 'sw v0, 4(a0)')
        failed = self.dbg.request('live_apply', {'address': '0x08804010', 'nop': True})
        self.assertFalse(failed['ok'])
        self.assertIn('original code is kept', failed['error'])
        self.fake.fail_writes = set()
        self.d('live_undo', address='0x08804010')         # the journal had it: restore works
        self.assertEqual(self.fake.get(CODE + 0x10, 4), assemble_psp('sw v0, 4(a0)', 0))

    # ------------------------------------------------------------------ registers
    def test_read_registers_live_and_with_a_brief_pause(self):
        regs = dict(self.d('registers')['registers'])
        self.assertEqual(regs['v0'], '0x00000063 · 99')
        self.assertEqual(regs['pc'], '0x08804000 · 142622720')
        self.assertEqual(regs['f12'], '0x3FC00000 · 1.5')
        self.assertNotIn('v000', regs, 'the 128 VFPU registers are left out')
        self.assertEqual(list(regs)[:3], ['zero', 'at', 'v0'], 'general registers first')
        self.fake.regs_need_stepping = True
        out = self.d('registers')
        self.assertIn('brief pause', out['note'])
        self.assertIn('Registers at hits', out['note'], 'manual reads say they are a random moment')
        end = time.time() + 2
        while self.fake.cpu_stepping and time.time() < end:
            time.sleep(0.02)
        self.assertFalse(self.fake.cpu_stepping, 'resumed after reading')

    def test_watch_registers_at_each_hit(self):
        self.code(CODE, 'sw v0, 0(a0)')
        self.d('watch_start', address='0x08A00000', length=4, mode='write', registers=True)
        self.assertEqual(self.d('watch_hits')['watch']['method'], 'pause')
        self.fake.regs['v0'] = 77
        self._store_soon(CODE, 0x08A00000, 77, delay=0.05).join()      # pauses; registers read; resumed
        watch = self._hits()
        self.assertTrue(watch['capture'])
        self.assertEqual(watch['hits'], 1, 'counted once (log and pause do not both count)')
        site = watch['sites'][0]
        self.assertEqual([n for n, _v in site['registers'][:2]], ['v0 · stored value', 'a0 · address base'],
                         'the hit instruction\'s registers first')
        regs = dict(site['registers'])
        self.assertEqual(regs['v0 · stored value'], '0x0000004D · 77')
        self.assertEqual(regs['a0 · address base'], '0x08A00000 · 144703488')
        self.assertTrue(site['registers_ok'])
        self.assertIn('✓ the watched address', site['registers_check'])
        self.fake.regs['a0'] = 0x08B00000                  # registers that moved on after the hit
        self._store_soon(CODE, 0x08A00000, 78, delay=0.05).join()
        watch = self._hits(want=2)
        self.assertFalse(watch['sites'][0]['registers_ok'])
        self.assertIn('✗ not the watched address', watch['sites'][0]['registers_check'])
        self.d('watch_stop')

    # ------------------------------------------------------------------ probe
    def test_probe(self):
        for i in range(8):
            self.fake.put_word(0x08800000 + i * 0x40000, 0x1000 + i)
        self.code(CODE, 'addiu sp, sp, -16', 'sw ra, 12(sp)', 'nop', 'nop')
        steps = {s['step']: s for s in self.d('probe')['steps']}
        for name in ('PPSSPP process', 'Remote debugger', 'Game', 'PSP memory', 'Disassembler', 'Live code edits',
                     'Cheat file (patches)', 'PPSSPP "Enable cheats"'):
            self.assertTrue(steps[name]['ok'], (name, steps.get(name)))
        self.assertIn('v1.17.1-fake', steps['Remote debugger']['detail'])

    def test_debugger_off_is_explained(self):
        svc = PpssppService(running_fn=lambda: [(PID, start_time(PID))], maps_fn=self.fake.maps,
                            session=Session(lambda pid: connect(pid, ports_fn=lambda _p: [])))
        reply = svc.request('status', {})
        self.assertFalse(reply['ok'])
        self.assertIn('Allow remote debugger', reply['error'])
        svc.close()

    def test_listening_ports_reads_this_process(self):
        self.assertIn(('127.0.0.1', self.fake.port), listening_ports(PID))


def make_sfo(entries):
    keys = b''.join(k.encode() + b'\0' for k in entries)
    vals, index, koff, doff = b'', b'', 0, 0
    for k, v in entries.items():
        raw = v.encode() + b'\0'
        raw += b'\0' * (-len(raw) % 4)
        index += struct.pack('<HHIII', koff, 0x0204, len(v) + 1, len(raw), doff)
        koff += len(k) + 1
        vals += raw
        doff += len(raw)
    key_table = 20 + len(index)
    keys += b'\0' * (-len(keys) % 4)
    return b'\0PSF' + struct.pack('<IIII', 0x101, key_table, key_table + len(keys), len(entries)) + index + keys + vals


def make_iso(path, sfo):
    """A tiny ISO9660 image: / -> PSP_GAME/ -> PARAM.SFO (what a PSP disc image holds)."""
    def record(name, extent, size, folder):
        ident = name.encode()
        rec = bytearray(33 + len(ident) + (len(ident) + 1) % 2)
        rec[0] = len(rec)
        struct.pack_into('<I', rec, 2, extent)
        struct.pack_into('<I', rec, 10, size)
        rec[25] = 2 if folder else 0
        rec[32] = len(ident)
        rec[33:33 + len(ident)] = ident
        return bytes(rec)
    img = bytearray(24 * 2048)
    pvd = bytearray(2048)
    pvd[0:6] = b'\x01CD001'
    pvd[156:156 + 34] = record('\0', 18, 2048, True)[:34]
    img[16 * 2048:17 * 2048] = pvd
    img[18 * 2048:18 * 2048 + 40] = record('PSP_GAME', 19, 2048, True).ljust(40, b'\0')
    folder = record('PARAM.SFO;1', 20, len(sfo), False)
    img[19 * 2048:19 * 2048 + len(folder)] = folder
    img[20 * 2048:20 * 2048 + len(sfo)] = sfo
    with open(path, 'wb') as f:
        f.write(img)


DECK_MAPS = [   # from a Steam Deck Probe (PPSSPP v1.20.4 Flatpak, FINAL FANTASY TYPE-0)
    (0x7F1808000000 + k * 0x40000000, 0x7F1808000000 + k * 0x40000000 + (32 << 20), 'rw-s', 0x204000, '4242',
     '/dev/shm/ppsspp_0.ram (deleted)') for k in range(4)] + [
    (0x7F199C000000, 0x7F19A0000000, 'rw-s', 0x19B5F1000, '77', '/dev/dri/renderD128'),
    (0x7F19FDD89000, 0x7F1A0168A000, 'r-xp', 0x789000, '88', '/usr/lib/libLLVM.so.21.1'),
    (0x7F1956000000, 0x7F1958000000, 'rw-s', 0x11D2D6000, '77', '/dev/dri/renderD128')]


class NoDebuggerTest(unittest.TestCase):
    def test_fingerprint_on_the_deck_layout(self):
        from malory_ppsspp import fingerprint_base
        self.assertEqual(fingerprint_base(DECK_MAPS), 0x7F1800000000)
        self.assertIsNone(fingerprint_base(DECK_MAPS[4:]), 'no mirrors: not guessed')

    def test_find_works_with_the_debugger_off(self):
        import malory_ppsspp as mod
        forget(PID)
        fake = FakePpsspp()
        rows = [(fake.host + k * 0x40000000, fake.host + k * 0x40000000 + (32 << 20), 'rw-s', 0x204000, '9',
                 '/dev/shm/ppsspp_0.ram (deleted)') for k in range(4)]
        with tempfile.TemporaryDirectory() as tmp:
            iso = os.path.join(tmp, 'ff0.iso')
            make_iso(iso, make_sfo({'DISC_ID': 'NPJH-50443', 'TITLE': 'FINAL FANTASY TYPE-0', 'DISC_VERSION': '1.01'}))
            old_cmd, old_fd = mod._cmdline, mod._open_files
            mod._cmdline = lambda _pid: ['/app/bin/PPSSPPSDL']                 # started from PPSSPP's own menu
            mod._open_files = lambda _pid: ['socket:[1]', iso]                 # ... but the game file is open
            mod._FILE_GAMES.clear()
            try:
                svc = PpssppService(running_fn=lambda: [(PID, start_time(PID))], maps_fn=fake.maps,
                                    session=Session(lambda pid: connect(pid, ports_fn=lambda _p: [])),
                                    full_maps_fn=lambda _p: rows)
                status = svc.request('status', {})['result']
                self.assertEqual((status['rom_code'], status['rom_title']), ('NPJH50443', 'FINAL FANTASY TYPE-0'))
                self.assertEqual(status['base'], f'0x{fake.base:X}')
                fake.put_word(0x08A00000, 4321)
                rows_found = svc.request('first', {'type': 3, 'mode': 'exact', 'value': '4321'})['result']['rows']
                self.assertIn('0x08A00000', [r['address'] for r in rows_found])
                svc.close()
            finally:
                mod._cmdline, mod._open_files = old_cmd, old_fd
                mod._FILE_GAMES.clear()
                fake.stop()
                forget(PID)


class GameNameTest(unittest.TestCase):
    """Find shows the game, not "PPSSPPSDL": from the debugger, else from the game file on the command line."""

    def test_title_and_id_from_the_iso_when_the_debugger_is_off(self):
        import malory_ppsspp as mod
        with tempfile.TemporaryDirectory() as tmp:
            iso = os.path.join(tmp, 'Need for Speed Carbon (USA).iso')
            make_iso(iso, make_sfo({'DISC_ID': 'ULUS-10114', 'DISC_VERSION': '1.00',
                                    'TITLE': 'Need for Speed Carbon: Own the City'}))
            old = mod._cmdline
            mod._cmdline = lambda _pid: ['/app/bin/PPSSPPSDL', '--fullscreen', iso]
            mod._FILE_GAMES.clear()
            try:
                svc = PpssppService(running_fn=lambda: [(PID, 1)], maps_fn=lambda _p: [],
                                    session=Session(lambda pid: connect(pid, ports_fn=lambda _p: [])))
                row = svc.request('processes', {})['result']['processes'][0]
                self.assertEqual(row['game']['name'], 'Need for Speed Carbon: Own the City')
                self.assertEqual(row['game']['title_id'], 'ULUS10114')
                svc.close()
                bad = os.path.join(tmp, 'Some Game (Europe).cso')
                open(bad, 'wb').close()
                mod._cmdline = lambda _pid: ['PPSSPPSDL', bad]
                self.assertEqual(mod.game_from_file(PID)['title'], 'Some Game (Europe)', 'compressed: file name')
                mod._cmdline = lambda _pid: ['PPSSPPSDL']
                self.assertIsNone(mod.game_from_file(PID))
            finally:
                mod._cmdline = old
                mod._FILE_GAMES.clear()

    def test_title_from_the_debugger_without_locating_memory(self):
        fake = FakePpsspp(game={'id': 'ULES-00001', 'title': 'From PPSSPP', 'version': '1.01'})
        try:
            svc = PpssppService(running_fn=lambda: [(PID, 1)], maps_fn=lambda _p: [],      # no memory found at all
                                session=Session(lambda pid: connect(pid, ports_fn=lambda _p: [('127.0.0.1', fake.port)])))
            game = svc.request('processes', {})['result']['processes'][0]['game']
            self.assertEqual((game['name'], game['title_id']), ('From PPSSPP', 'ULES00001'))
            svc.close()
        finally:
            fake.stop()


class UserFilesTest(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'needs root (the Decky backend runs as root)')
    def test_files_stay_readable_by_the_emulator_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            user = os.path.join(tmp, 'config')
            os.makedirs(user)
            os.chown(user, 1000, 1000)
            path = os.path.join(user, 'patches', 'imported_patch.yml')
            write_user_file(path, 'a')
            for p in (path, os.path.dirname(path)):
                self.assertEqual((os.stat(p).st_uid, os.stat(p).st_gid), (1000, 1000), p)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
            old = os.path.join(user, 'patch_config.yml')               # left by an older Malory: root, 0600
            with open(old, 'w') as f:
                f.write('x')
            os.chmod(old, 0o600)
            write_user_file(old, 'y')
            self.assertEqual((os.stat(old).st_uid, os.stat(old).st_mode & 0o777), (1000, 0o644), 'repaired')
            os.chmod(old, 0o640)
            os.chown(old, 1000, 1000)
            write_user_file(old, 'z')
            self.assertEqual((os.stat(old).st_uid, os.stat(old).st_mode & 0o777), (1000, 0o640), 'mode kept')


if __name__ == '__main__':
    unittest.main()
