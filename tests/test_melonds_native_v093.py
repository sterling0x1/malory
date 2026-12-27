"""melonDS Native (JIT-on) debugger: unit tests plus real-core tests with the JIT enabled.

Real-core tests need the headless driver (see test_melonds_v093.py) and are skipped without it."""
import os
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import malory_melonds_native_debug as native  # noqa: E402
from malory_azahar_gdb import decode_arm  # noqa: E402
from malory_melonds_debug import MelonDebugRouter  # noqa: E402
from malory_melonds_native_debug import (MelonNativeDebugger, PendingLivePatch, attribute_write, choose_blocks,  # noqa: E402
                                             find_cpu_blocks)
from test_melonds_v093 import HAVE_CORE, HEADLESS, ptrace_ok, spawn, free_port  # noqa: E402

LOOP = bytes.fromhex('002090e5' '012082e2' '002080e5' 'fbffffea')   # the test ROM's loop
REGS = {f'r{i}': 0 for i in range(13)}
REGS.update(r0=0x02000100, sp=0x03007F00, lr=0, pc=0x02000008, cpsr=0x1F)


def image_with_blocks(extra=()):
    image = bytearray(0x20000)

    def put(at, num, r15, cpsr, r2=0x1234):
        base = at - 28
        struct.pack_into('<Q', image, base - 8, 0x555500001000 + num * 0x100)
        struct.pack_into('<7I', image, base, num, 0, 0, 0, 0, 0, 0)
        words = [0x02000100, 0, r2] + [1] * 10 + [0x03007F00, 1, r15, cpsr]
        struct.pack_into('<17I', image, at, *words)
    put(0x4000, 0, 0x0200000C, 0x1F)
    put(0x9000, 1, 0x03800004, 0x1F)
    for at, num, r15, cpsr in extra:
        put(at, num, r15, cpsr)
    return image


class FakeMaps:
    def __init__(self, image):
        self.image = image
        self.rows = [type('M', (), {'start': 0x100000, 'end': 0x100000 + len(image), 'perms': 'rw-p', 'name': '[heap]'})]

    def read(self, pid, address, length):
        return bytes(self.image[address - 0x100000:address - 0x100000 + length])


class BlockDiscovery(unittest.TestCase):
    def test_finds_both_cpus_and_rejects_decoys(self):
        image = image_with_blocks(extra=[(0xC000, 2, 0x02000000, 0x1F),          # Num is neither 0 nor 1
                                         (0xD000, 0, 0x02000000, 0x00),          # invalid mode
                                         (0xE000, 0, 0x02000001, 0x1F)])         # odd PC
        maps = FakeMaps(image)
        with patch.object(native, 'maps_for', lambda pid: maps.rows):
            found = find_cpu_blocks(1, maps.read)
        self.assertEqual(found, {0: [0x100000 + 0x4000], 1: [0x100000 + 0x9000]})
        chosen = choose_blocks(1, found, maps.read, samples=2, pause=0)
        self.assertEqual(chosen, {0: 0x104000, 1: 0x109000})          # idle CPUs are accepted when unique

    def test_two_live_candidates_for_one_cpu_are_refused(self):
        image = image_with_blocks(extra=[(0xB000, 0, 0x0200000C, 0x1F)])
        maps = FakeMaps(image)
        counter = {'n': 0}

        def read(pid, address, length):
            counter['n'] += 1
            data = bytearray(maps.read(pid, address, length))
            if address in (0x104000, 0x10B000) and length == 68:
                struct.pack_into('<I', data, 8, counter['n'])               # both look alive
            return bytes(data)
        with patch.object(native, 'maps_for', lambda pid: maps.rows):
            found = find_cpu_blocks(1, maps.read)
            chosen = choose_blocks(1, found, read, samples=3, pause=0)
        self.assertIsNone(chosen[0])                                        # never guess
        self.assertEqual(chosen[1], 0x109000)

    def test_invalid_stack_or_guest_pc_is_not_a_cpu(self):
        image = image_with_blocks(extra=[(0xB000, 0, 0x0200000C, 0x1F),
                                         (0xC000, 0, 0x0200000C, 0x1F),
                                         (0xD000, 0, 0xDEADBEEF, 0x1F)])
        struct.pack_into('<I', image, 0xB000 + 13 * 4, 0x04000000)     # MMIO is not a stack
        struct.pack_into('<I', image, 0xC000 + 16 * 4, 0x0001001F)     # reserved CPSR bits set
        maps = FakeMaps(image)
        with patch.object(native, 'maps_for', lambda pid: maps.rows):
            found = find_cpu_blocks(1, maps.read)
        self.assertEqual(found, {0: [0x104000], 1: [0x109000]})

    def test_arm9_main_ram_mirror_stack_is_a_valid_cpu(self):
        image = image_with_blocks()
        struct.pack_into('<I', image, 0x4000 + 13 * 4, 0x027FFFA0)
        maps = FakeMaps(image)
        with patch.object(native, 'maps_for', lambda pid: maps.rows):
            found = find_cpu_blocks(1, maps.read)
        self.assertEqual(found, {0: [0x104000], 1: [0x109000]})

    def test_vtable_must_belong_to_executable_image(self):
        image = image_with_blocks(extra=[(0xB000, 0, 0x0200000C, 0x1F)])
        vtables = bytearray(0x1000)
        code_base, vt_base = 0x600000, 0x500000
        for at, vptr in ((0x4000, vt_base + 0x10),
                         (0x9000, vt_base + 0x20),
                         (0xB000, vt_base + 0x30)):
            struct.pack_into('<Q', image, at - 28 - 8, vptr)
        struct.pack_into('<Q', vtables, 0x10, code_base + 0x80)
        struct.pack_into('<Q', vtables, 0x20, code_base + 0xA0)
        struct.pack_into('<Q', vtables, 0x30, 0x100200)             # decoy points to heap, not code
        maps = [type('M', (), {'start': 0x100000, 'end': 0x120000,
                               'perms': 'rw-p', 'name': '[heap]'})(),
                type('M', (), {'start': vt_base, 'end': vt_base + len(vtables),
                               'perms': 'r--p', 'name': '/usr/bin/melonDS'})(),
                type('M', (), {'start': code_base, 'end': code_base + 0x10000,
                               'perms': 'r-xp', 'name': '/usr/bin/melonDS'})()]

        def read(pid, address, length):
            if 0x100000 <= address and address + length <= 0x120000:
                return bytes(image[address - 0x100000:address - 0x100000 + length])
            if vt_base <= address and address + length <= vt_base + len(vtables):
                return bytes(vtables[address - vt_base:address - vt_base + length])
            raise OSError('unmapped')

        with patch.object(native, 'maps_for', lambda pid: maps):
            found = find_cpu_blocks(1, read)
        self.assertEqual(found, {0: [0x104000], 1: [0x109000]})


class Attribution(unittest.TestCase):
    def rows(self, code=LOOP, at=0x02000008):
        return decode_arm(code, at)

    def test_confirmed_when_effective_address_matches(self):
        best, candidates = attribute_write(self.rows(), REGS, False, 'write', 0x02000100, 4)
        self.assertTrue(best['confirmed'])
        self.assertEqual((best['address'], best['text']), ('0x02000010', 'str r2, [r0]'))

    def test_wrong_address_is_unconfirmed(self):
        best, _ = attribute_write(self.rows(), dict(REGS, r0=0x02000200), False, 'write', 0x02000100, 4)
        self.assertFalse(best['confirmed'])

    def test_clobbered_base_register_is_not_trusted(self):
        code = bytes.fromhex('040080e2' '002080e5')                           # add r0,r0,#4 ; str r2,[r0]
        best, _ = attribute_write(decode_arm(code, 0x02000000), REGS, False, 'write', 0x02000100, 4)
        self.assertFalse(best['confirmed'])
        self.assertIsNone(best['ea'])

    def test_stops_at_block_end(self):
        code = bytes.fromhex('fdffffea' '002080e5')                           # b . ; str r2,[r0] (unreachable)
        best, candidates = attribute_write(decode_arm(code, 0x02000000), REGS, False, 'write', 0x02000100, 4)
        self.assertIsNone(best)
        self.assertEqual(candidates, [])


class RouterModes(unittest.TestCase):
    def test_auto_prefers_native_when_the_stub_is_not_listening(self):
        router = MelonDebugRouter()
        seen = []
        with patch('malory_melonds_debug.gba_stub_owned_by', return_value=False), \
                patch.object(router._native['arm9'], 'request', lambda a, b: seen.append(('native', a)) or {'ok': True, 'result': {}}), \
                patch.object(router._gdb['arm9'], 'request', lambda a, b: seen.append(('gdb', a)) or {'ok': True, 'result': {}}):
            reply = router.request('connect', {'__bound_pid': 5})
        self.assertEqual(reply['result']['mode'], 'native')
        self.assertEqual(seen, [('native', 'connect')])

    def test_auto_prefers_gdb_when_stub_is_owned(self):
        router = MelonDebugRouter()
        with patch('malory_melonds_debug.gba_stub_owned_by', return_value=True), \
                patch.object(router._gdb['arm9'], 'request', lambda a, b: {'ok': True, 'result': {}}):
            self.assertEqual(router.request('connect', {'__bound_pid': 5})['result']['mode'], 'gdb')

    def test_explicit_mode_and_validation(self):
        router = MelonDebugRouter()
        self.assertFalse(router.request('connect', {'mode': 'turbo'})['ok'])
        error = router.request('connect', {'mode': 'native'})['error']
        self.assertIn('Bind the melonDS process', error)

    def test_watchpoint_and_assembly_modes_are_not_confused_with_transport(self):
        router = MelonDebugRouter()
        router._mode['arm9'] = 'native'
        forwarded = []

        def capture(action, args):
            forwarded.append((action, dict(args)))
            return {'ok': True, 'result': {'connected': True}}

        with patch.object(router._native['arm9'], 'request', side_effect=capture):
            for watch_mode in ('write', 'access'):
                reply = router.request('trace_start', {
                    'cpu': 'arm9', 'mode': watch_mode, 'address': '0x02000100',
                    'length': 4, 'after_hit': 'continue'})
                self.assertTrue(reply['ok'], reply)
            for code_mode in ('assembly', 'hex'):
                reply = router.request('patch_preview', {
                    'cpu': 'arm9', 'mode': code_mode, 'address': '0x02000010',
                    'text': 'nop' if code_mode == 'assembly' else '0000A0E1'})
                self.assertTrue(reply['ok'], reply)
        self.assertEqual([params['mode'] for _, params in forwarded],
                         ['write', 'access', 'assembly', 'hex'])
        self.assertTrue(all('cpu' not in params for _, params in forwarded))


class UnsafePatchAmbiguity(unittest.TestCase):
    def test_timeout_is_not_reported_as_staged_when_stub_may_run_later(self):
        dbg = MelonNativeDebugger('arm9')
        with patch.object(dbg, '_require'), patch.object(dbg, '_writable'), \
                patch.object(dbg, '_patch_bytes', return_value=(0x02000010, False, b'\0\0\xa0\xe1')), \
                patch.object(dbg, '_gdb_read', return_value=b'\x00\x00\x80\xe5'), \
                patch.object(dbg, '_live_write', side_effect=PendingLivePatch('uncertain completion')):
            with self.assertRaises(PendingLivePatch):
                dbg._do_patch_apply({})
        self.assertEqual(dbg._patches, {})


class WatchLiveChangeCoordination(unittest.TestCase):
    def test_automatically_releasing_watch_keeps_hits_and_explains_why(self):
        dbg = MelonNativeDebugger('arm9')
        hit = {'pc': '0x02000104', 'registers': [['r0', '0x02000100']]}
        dbg._trace = {'state': 'armed', 'address': '0x02000100', 'mode': 'write', 'after_hit': 'continue',
                      'total': 1, 'by_pc': {'0x02000104': {'last': hit}}, 'hit': hit}
        with patch.object(dbg, '_clear_watch') as clear:
            dbg._release_watch_for_ptrace()
        clear.assert_called_once()
        self.assertEqual(dbg._trace['state'], 'stopped')
        self.assertEqual(dbg._trace['total'], 1)
        self.assertIs(dbg._trace['hit'], hit)
        self.assertIn('stopped automatically', dbg._trace['note'])

    def test_idle_watch_state_is_not_changed(self):
        dbg = MelonNativeDebugger('arm9')
        before = dict(dbg._trace)
        dbg._release_watch_for_ptrace()
        self.assertEqual(dbg._trace, before)


@unittest.skipUnless(HAVE_CORE, 'melonDS headless core not built')
class RealCoreNativeJitOn(unittest.TestCase):
    def start(self, *flags):
        proc = spawn(HEADLESS, '0', '0', *flags)                              # no GDB ports at all
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close()))
        dbg = MelonNativeDebugger('arm9')
        self.addCleanup(dbg.close)
        reply = dbg.request('connect', {'pid': proc.pid})
        self.assertTrue(reply['ok'], reply)
        return proc, dbg

    def call(self, dbg, action, **args):
        reply = dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_registers_memory_and_disassembly_with_jit_on(self):
        _, dbg = self.start()
        regs = dict(self.call(dbg, 'registers')['registers'])
        self.assertTrue(regs['r0'].startswith('0x02000100'))
        rows = self.call(dbg, 'disassemble', address='0x02000000', count=6)['rows']
        self.assertEqual(rows[4]['text'], 'str r2, [r0]')
        self.assertEqual(self.call(dbg, 'memory_read', address='0x02000000', length=4)['bytes'], [2, 4, 160, 227])

    def test_unavailable_features_are_honest(self):
        _, dbg = self.start()
        for action, args in (('pause', {}), ('step', {}), ('break_set', {'address': '0x02000014'})):
            reply = dbg.request(action, args)
            self.assertFalse(reply['ok'])
            self.assertIn('JIT', reply['error'])

    def counter_moves(self, dbg, address, wait=0.35):
        first = self.call(dbg, 'memory_read', address=address, length=4)['bytes']
        time.sleep(wait)
        return self.call(dbg, 'memory_read', address=address, length=4)['bytes'] != first

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_live_patch_changes_what_the_jit_runs_and_restores(self):
        proc, dbg = self.start()
        self.assertTrue(self.counter_moves(dbg, '0x02000100'))
        applied = self.call(dbg, 'patch_apply', address='0x0200000C', nop=True)
        self.assertEqual((applied['live'], applied['via'], applied['verified'], applied['staged']),
                         (True, 'stub', True, False))
        self.assertFalse(self.counter_moves(dbg, '0x02000100'))            # the compiled block really changed
        self.assertEqual(self.call(dbg, 'memory_read', address='0x0200000C', length=4)['bytes'], [0, 0, 160, 225])
        code = self.call(dbg, 'patch_cheat', address='0x0200000C')['code']
        self.assertEqual(code.splitlines(), ['5200000C E2822001', '0200000C E1A00000', 'D0000000 00000000'])
        restored = self.call(dbg, 'patch_restore', address='0x0200000C')
        self.assertTrue(restored['restored'] and restored['live'])
        self.assertTrue(self.counter_moves(dbg, '0x02000100'))
        self.assertEqual(self.call(dbg, 'status')['patches'], [])
        status = Path(f'/proc/{proc.pid}/status').read_text()
        self.assertIn('TracerPid:\t0', status)
        self.assertNotIn('State:\tT', status)

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_live_patch_survives_many_applications_without_reusing_stub_memory(self):
        _, dbg = self.start()
        for _ in range(4):
            self.call(dbg, 'patch_apply', address='0x0200000C', nop=True)
            self.assertFalse(self.counter_moves(dbg, '0x02000100', 0.2))
            self.call(dbg, 'patch_restore', address='0x0200000C')
            self.assertTrue(self.counter_moves(dbg, '0x02000100', 0.2))

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_register_edit_takes_effect_and_only_flags_change_in_cpsr(self):
        _, dbg = self.start()
        self.assertTrue(self.counter_moves(dbg, '0x02000100'))
        done = self.call(dbg, 'registers_set', values={'r0': '0x02000300'})
        self.assertEqual((done['changed'], done['live']), (['r0'], True))
        self.assertFalse(self.counter_moves(dbg, '0x02000100'))            # no longer incrementing the old word
        self.assertTrue(self.counter_moves(dbg, '0x02000300'))             # the new word counts
        for bad in ({'r99': '1'}, {'r0': 'zz'}, {'pc': '0x02000001'}):
            self.assertFalse(dbg.request('registers_set', {'values': bad})['ok'])
        before = int(dict(self.call(dbg, 'registers')['registers'])['cpsr'].split()[0], 16)
        self.call(dbg, 'registers_set', values={'cpsr': '0xFFFFFFFF'})
        after = int(dict(self.call(dbg, 'registers')['registers'])['cpsr'].split()[0], 16)
        self.assertEqual(after & 0x3F, before & 0x3F)                       # mode and Thumb bit untouched

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_live_patch_with_the_interpreter_writes_directly(self):
        proc, dbg = self.start('nojit')
        applied = self.call(dbg, 'patch_apply', address='0x0200000C', nop=True)
        self.assertEqual((applied['live'], applied['via']), (True, 'interpreter'))
        self.assertFalse(self.counter_moves(dbg, '0x02000100'))
        self.call(dbg, 'patch_restore', address='0x0200000C')
        self.assertTrue(self.counter_moves(dbg, '0x02000100'))
        self.assertNotIn('State:\tT', Path(f'/proc/{proc.pid}/status').read_text())   # never left stopped
        reply = dbg.request('registers_set', {'values': {'r0': '0x02000300'}})
        self.assertFalse(reply['ok'])
        self.assertIn('JIT is off', reply['error'])

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_patch_while_a_watch_is_armed_stops_watch_and_goes_live(self):
        _, dbg = self.start()
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='continue', seconds=20)
        applied = self.call(dbg, 'patch_apply', address='0x0200000C', nop=True)
        self.assertTrue(applied['live'], applied)
        status = self.call(dbg, 'status')
        self.assertEqual(status['trace']['state'], 'stopped')
        self.assertIn('stopped automatically', status['trace']['note'])

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_write_watch_finds_the_store_with_jit_on(self):
        proc, dbg = self.start()
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='pause', seconds=20)
        end, status = time.time() + 10, {}
        while time.time() < end:
            status = self.call(dbg, 'status')
            if status['trace']['state'] != 'armed':
                break
            time.sleep(0.2)
        self.assertEqual(status['trace']['state'], 'hit', status['trace'])
        hit = status['trace']['hit']
        self.assertEqual((hit['attribution'], hit['cpu'], hit['precision']), ('confirmed', 'arm9', 'jit-block'))
        self.assertEqual((hit['access']['address'], hit['access']['text']), ('0x02000010', 'str r2, [r0]'))
        self.assertEqual(hit['pc'], '0x02000014')
        self.call(dbg, 'disconnect')
        time.sleep(0.3)
        self.assertIsNone(proc.poll())
        with open(f'/proc/{proc.pid}/status') as handle:
            self.assertEqual([x for x in handle if x.startswith('TracerPid')][0].split()[1], '0')

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_continuous_watch_aggregates_with_jit_on(self):
        _, dbg = self.start()
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='continue', seconds=5)
        time.sleep(1.5)
        trace = self.call(dbg, 'status')['trace']
        self.assertGreater(trace['total'], 5)
        self.assertEqual(trace['by_pc'][0]['pc'], '0x02000014')

    @unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
    def test_native_mode_also_works_with_jit_off(self):
        _, dbg = self.start('nojit')
        self.call(dbg, 'trace_start', address='0x02000100', length=4, mode='write', after_hit='pause', seconds=20)
        end, status = time.time() + 10, {}
        while time.time() < end:
            status = self.call(dbg, 'status')
            if status['trace']['state'] != 'armed':
                break
            time.sleep(0.2)
        self.assertEqual(status['trace']['hit']['attribution'], 'confirmed')


if __name__ == '__main__':
    unittest.main()


ROM2 = Path(__file__).resolve().parent / 'fixtures' / 'nds' / 'rrp_test2.nds'


@unittest.skipUnless(HAVE_CORE and ROM2.exists(), 'melonDS headless core or second test ROM missing')
@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class RealCoreThumbAndArm7(unittest.TestCase):
    """rrp_test2.nds: the ARM9 loop is Thumb, and the ARM7 counts at 0x03800100."""

    def setUp(self):
        import subprocess
        self.proc = subprocess.Popen([HEADLESS, str(ROM2), '0', '0'], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (self.proc.kill(), self.proc.wait(), self.proc.stdout.close()))
        self.assertTrue(self.proc.stdout.readline().startswith('READY'))
        time.sleep(0.6)
        self.nine, self.seven = MelonNativeDebugger('arm9'), MelonNativeDebugger('arm7')
        self.addCleanup(self.nine.close)
        self.addCleanup(self.seven.close)
        for dbg in (self.nine, self.seven):
            self.assertTrue(dbg.request('connect', {'pid': self.proc.pid})['ok'])

    def call(self, dbg, action, **args):
        reply = dbg.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def moves(self, dbg, address, wait=0.35):
        first = self.call(dbg, 'memory_read', address=address, length=4)['bytes']
        time.sleep(wait)
        return self.call(dbg, 'memory_read', address=address, length=4)['bytes'] != first

    def test_thumb_patch_and_restore(self):
        self.assertTrue(self.call(self.nine, 'registers')['thumb'])
        self.assertTrue(self.moves(self.nine, '0x02000100'))
        applied = self.call(self.nine, 'patch_apply', address='0x02000012', thumb=True, nop=True)
        self.assertEqual((applied['live'], applied['via'], applied['after_hex']), (True, 'stub', 'C046'))
        self.assertFalse(self.moves(self.nine, '0x02000100'))
        self.call(self.nine, 'patch_restore', address='0x02000012')
        self.assertTrue(self.moves(self.nine, '0x02000100'))

    def test_arm7_patch_is_run_by_the_arm7_and_leaves_arm9_alone(self):
        self.assertTrue(self.moves(self.seven, '0x03800100'))
        applied = self.call(self.seven, 'patch_apply', address='0x0380000C', nop=True)
        self.assertEqual((applied['live'], applied['via']), (True, 'stub'))
        self.assertFalse(self.moves(self.seven, '0x03800100'))
        self.assertTrue(self.moves(self.nine, '0x02000100'))                # ARM9 untouched
        self.call(self.seven, 'patch_restore', address='0x0380000C')
        self.assertTrue(self.moves(self.seven, '0x03800100'))

    def test_register_edit_in_thumb_state(self):
        done = self.call(self.nine, 'registers_set', values={'r0': '0x02000200'})
        self.assertEqual(done['changed'], ['r0'])
        self.assertTrue(self.moves(self.nine, '0x02000200'))
        self.assertFalse(self.moves(self.nine, '0x02000100'))
        self.assertTrue(self.call(self.nine, 'registers')['thumb'])         # still Thumb afterwards


class WatchAliasSelection(unittest.TestCase):
    """Fastmem watchpoint coverage, including the four-slot mirror limit."""

    class Instance:
        base, main_size = 0x7F0000000000, 0x400000

    @classmethod
    def rows(cls, views=True, mapped_target=True):
        class Row:
            def __init__(self, start, end, perms='rw-s'):
                self.start, self.end, self.perms = start, end, perms
                self.name = '/dev/shm/melondsfastmem7 (deleted)'

        main = cls.Instance.base
        out = [Row(main, main + 0x10DC000)]
        if views:
            fast9 = main + 0x10DC000
            fast7 = fast9 + (1 << 32)
            size = 0x400000 if mapped_target else 0x1000
            out.extend([Row(fast9 + 0x02000000, fast9 + 0x02000000 + size),
                        Row(fast7 + 0x02000000, fast7 + 0x02000000 + size),
                        Row(fast7 + 0x03800000, fast7 + 0x03810000)])
        return out

    def plan(self, cpu, address, views=True, mapped_target=True):
        return native.watch_alias_plan(1, self.Instance, cpu, address, 4,
                                       maps=lambda pid: self.rows(views, mapped_target))

    def test_three_aliases_cover_main_ram_for_both_cpus(self):
        fast9 = self.Instance.base + 0x10DC000
        got = self.plan('arm9', 0x02100000)
        self.assertEqual(got['selected'], [('host', self.Instance.base + 0x100000),
                                           ('arm9', fast9 + 0x02100000),
                                           ('arm7', fast9 + (1 << 32) + 0x02100000)])
        self.assertEqual(got['omitted'], [])
        self.assertTrue(all(row['mapped_now'] for row in got['details']))

    def test_mirror_prioritises_original_guest_address_on_both_cpus(self):
        fast9 = self.Instance.base + 0x10DC000
        fast7 = fast9 + (1 << 32)
        got = self.plan('arm9', 0x02500000)
        self.assertEqual(got['selected'], [('host', self.Instance.base + 0x100000),
                                           ('arm9', fast9 + 0x02500000),
                                           ('arm7', fast7 + 0x02500000),
                                           ('arm9', fast9 + 0x02100000)])
        self.assertEqual([(entry['label'], entry['address']) for entry in got['omitted']],
                         [('arm7', f'0x{fast7 + 0x02100000:X}')])

    def test_arm7_session_gets_the_fourth_slot_for_its_canonical_mirror(self):
        fast7 = self.Instance.base + 0x10DC000 + (1 << 32)
        got = self.plan('arm7', 0x02500000)
        self.assertEqual(got['selected'][3], ('arm7', fast7 + 0x02100000))

    def test_arm7_wram_is_not_exposed_to_arm9(self):
        self.assertEqual(self.plan('arm9', 0x03808000)['selected'], [])
        self.assertEqual([name for name, _ in self.plan('arm7', 0x03808000)['selected']],
                         ['host', 'arm7'])

    def test_missing_specific_page_is_reported_without_discarding_future_watch(self):
        plan = self.plan('arm9', 0x02100000, mapped_target=False)
        self.assertTrue(plan['fastmem_found'])
        self.assertEqual([row['mapped_now'] for row in plan['details']], [True, False, False])
        self.assertEqual(len(plan['selected']), 3)

    def test_missing_fastmem_reservation_falls_back_to_main(self):
        plan = self.plan('arm9', 0x02100000, views=False)
        self.assertEqual([name for name, _ in plan['selected']], ['host'])
        self.assertFalse(plan['fastmem_found'])

    def test_four_x86_debug_registers_are_encoded(self):
        watch = native.HwWatch(1, 0x1000, 4, False, 0, lambda event: None,
                               extra_hosts=[0x2000, 0x3000, 0x4000])
        self.assertEqual(len(watch.hosts), 4)
        for slot in range(4):
            self.assertTrue((watch._dr7() >> (2 * slot)) & 1)
            self.assertEqual((watch._dr7() >> (16 + 4 * slot)) & 3, 0b01)
            self.assertEqual((watch._dr7() >> (18 + 4 * slot)) & 3, 0b11)
        with self.assertRaisesRegex(ValueError, 'four hardware'):
            native.HwWatch(1, 0x1000, 4, False, 0, lambda event: None,
                           extra_hosts=[0x2000, 0x3000, 0x4000, 0x5000])

ROM3 = Path(__file__).resolve().parent / 'fixtures' / 'nds' / 'rrp_test3.nds'


@unittest.skipUnless(HAVE_CORE and ROM3.exists(), 'melonDS headless core or third test ROM missing')
@unittest.skipUnless(ptrace_ok(), 'ptrace not permitted')
class RealCoreFastmemWatch(unittest.TestCase):
    """rrp_test3.nds: ARM9 counts at 0x02100000, ARM7 at 0x03808000; neither page contains code."""

    def setUp(self):
        import subprocess
        self.flags = ()
        self.proc = None
        self.dbgs = {}

    def boot(self, *flags):
        import subprocess
        self.proc = subprocess.Popen([HEADLESS, str(ROM3), '0', '0', *flags], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (self.proc.kill(), self.proc.wait(), self.proc.stdout.close()))
        self.assertTrue(self.proc.stdout.readline().startswith('READY'))
        time.sleep(0.8)
        for cpu in ('arm9', 'arm7'):
            self.dbgs[cpu] = MelonNativeDebugger(cpu)
            self.addCleanup(self.dbgs[cpu].close)
            self.assertTrue(self.dbgs[cpu].request('connect', {'pid': self.proc.pid})['ok'])

    def watch(self, cpu, address, after_hit='pause'):
        dbg = self.dbgs[cpu]
        reply = dbg.request('trace_start', {'address': address, 'length': 4, 'mode': 'write',
                                            'after_hit': after_hit, 'seconds': 20})
        self.assertTrue(reply['ok'], reply)
        end, status = time.time() + 10, {}
        while time.time() < end:
            status = dbg.request('status', {})['result']
            if status['trace']['state'] != 'armed':
                break
            time.sleep(0.2)
        dbg.request('trace_stop', {})
        return status['trace']

    def test_arm9_store_through_the_jit_fastmem_view_is_found(self):
        self.boot()
        trace = self.watch('arm9', '0x02100000')
        self.assertEqual(trace['state'], 'hit', trace)
        hit = trace['hit']
        self.assertEqual((hit['attribution'], hit['cpu'], hit['pc']), ('confirmed', 'arm9', '0x02000014'))
        self.assertEqual(hit['access']['text'], 'str r2, [r0]')

    def test_arm7_store_in_arm7_wram_is_found(self):
        self.boot()
        trace = self.watch('arm7', '0x03808000')
        self.assertEqual(trace['state'], 'hit', trace)
        self.assertEqual((trace['hit']['attribution'], trace['hit']['cpu'], trace['hit']['pc']),
                         ('confirmed', 'arm7', '0x03800014'))

    def test_a_write_by_the_other_cpu_is_attributed_to_that_cpu(self):
        self.boot()
        trace = self.watch('arm7', '0x02100000')            # the ARM7 session watches a word only the ARM9 writes
        self.assertEqual(trace['state'], 'hit', trace)
        self.assertEqual((trace['hit']['attribution'], trace['hit']['cpu']), ('confirmed', 'arm9'))

    def test_interpreter_still_works(self):
        self.boot('nojit')
        trace = self.watch('arm9', '0x02100000')
        self.assertEqual(trace['state'], 'hit', trace)
        self.assertEqual(trace['hit']['attribution'], 'confirmed')

    def test_continuous_watch_counts_fastmem_stores(self):
        self.boot()
        dbg = self.dbgs['arm9']
        self.assertTrue(dbg.request('trace_start', {'address': '0x02100000', 'length': 4, 'mode': 'write',
                                                    'after_hit': 'continue', 'seconds': 5})['ok'])
        time.sleep(1.5)
        trace = dbg.request('status', {})['result']['trace']
        dbg.request('trace_stop', {})
        self.assertGreater(trace['total'], 5)
        self.assertEqual(trace['by_pc'][0]['pc'], '0x02000014')
