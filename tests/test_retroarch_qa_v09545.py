"""RetroArch QA fixes (0.9.5-alpha.45): one test per finding of the independent alpha.44 review."""
import asyncio
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, 'vendor'), os.path.join(ROOT, 'tests')]
import malory_retro_isa as isa  # noqa: E402
import malory_retroarch as ra  # noqa: E402
import malory_retroarch_debug as rd  # noqa: E402
from test_retroarch_wave3_v09544 import FlycastWriter  # noqa: E402


class FileMemory:
    """Host memory backed by a temporary file (pwrite/pread like /proc/PID/mem)."""

    def __init__(self, data):
        self.file = tempfile.TemporaryFile()
        self.file.write(data)
        self.file.flush()
        self.fd = self.file.fileno()
        self.rows = []

    def read(self, at, size):
        return os.pread(self.fd, size, at)

    def readable(self, *args, **kwargs):
        return True

    def bytes(self):
        return os.pread(self.fd, 1 << 16, 0)


class F1AmbiguousBoundaries(unittest.TestCase):
    def test_snes_operand_decode_is_not_claimed(self):
        p = rd.Snes9x.__new__(rd.Snes9x)
        code = bytes.fromhex('8d8500')                        # STA $0085 at $8000; '85 00' at $8001 = STA $00
        p.read_code = lambda _m, a, n: code[a - 0x8000:a - 0x8000 + n]
        found = p.writer(None, dict(D=0x85, DB=0, X=0, Y=0), 0x8003, dict(m16=False, x16=False), 0x85, 1)
        self.assertIsNone(found)
        self.assertEqual(sorted(c[0] for c in p.candidates), [0x8000, 0x8001])

    def test_unique_match_still_verified(self):
        p = rd.Snes9x.__new__(rd.Snes9x)
        code = bytes.fromhex('8d8500')
        p.read_code = lambda _m, a, n: code[a - 0x8000:a - 0x8000 + n]
        found = p.writer(None, dict(D=0, DB=0, X=0, Y=0), 0x8003, dict(m16=False, x16=False), 0x85, 1)
        self.assertEqual(found[:2], (0x8000, 3))
        self.assertEqual(p.candidates, [])


class F5Sh4ConditionalBranch(unittest.TestCase):
    def setUp(self):
        self.case = FlycastWriter()

    def test_plain_bt_ends_the_proven_path(self):
        p, pc = self.case.profile(bytes.fromhex('01893222'))   # bt; mov.l r3,@r2
        self.assertIsNone(p.writer(None, self.case.regs(r2=0x8C100100), pc, {}, 0x8C100100, 4))

    def test_bt_s_delay_slot_runs_either_way(self):
        p, pc = self.case.profile(bytes.fromhex('018d3222'))   # bt/s; mov.l r3,@r2 (delay slot)
        found = p.writer(None, self.case.regs(r2=0x8C100100), pc, {}, 0x8C100100, 4)
        self.assertEqual(found[0], pc + 2)

    def test_store_before_plain_bf_is_found(self):
        p, pc = self.case.profile(bytes.fromhex('3222018b'))   # mov.l r3,@r2; bf
        self.assertEqual(p.writer(None, self.case.regs(r2=0x8C100100), pc, {}, 0x8C100100, 4)[0], pc)


class F2LaneWrites(unittest.TestCase):
    def test_neighbour_changed_by_the_game_is_kept(self):
        for unit, expect in ((4, '55000077'), (2, '5577')):
            mem = FileMemory(bytes(unit))
            layout = ra.Layout('N64' if unit == 4 else 'MD', 'x', (ra.Region('r', 0, 0, unit),), unit)
            original = os.pwrite

            def racing(fd, payload, at):
                original(fd, b'\x55', 0)                          # the game updates another lane meanwhile
                return original(fd, payload, at)
            with patch.object(os, 'pwrite', racing):
                ra.write_guest(mem, layout, 0, b'\x77')
            self.assertEqual(os.pread(mem.fd, unit, 0).hex(), expect)

    def test_random_spans_match_a_whole_word_model(self):
        rng = random.Random(7)
        for unit in (2, 4):
            for _ in range(200):
                host = bytes(rng.randrange(256) for _ in range(16))
                mem = FileMemory(host)
                layout = ra.Layout('X', 'x', (ra.Region('r', 0, 0, 16),), unit)
                off, n = rng.randrange(13), rng.randrange(1, 4)
                data = bytes(rng.randrange(256) for _ in range(n))
                ra.write_guest(mem, layout, off, data)
                guest = bytearray(ra._swap(host, unit))
                guest[off:off + n] = data
                self.assertEqual(os.pread(mem.fd, 16, 0), ra._swap(bytes(guest), unit))


class F3ContentGeneration(unittest.TestCase):
    def test_history_playlist_change_invalidates_the_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            lpl = Path(tmp) / 'content_history.lpl'
            lpl.write_text(json.dumps({'items': [{'path': '/roms/a.sfc', 'core_path': '/c/snes9x_libretro.so'}]}))
            with patch.object(ra, '_history_files', lambda pid: [str(lpl)]):
                first = ra.content_signal(1)
                self.assertEqual(ra._history_content(1), '/roms/a.sfc')
                core = type('C', (), {'path': '/x/mesen_libretro.so'})()
                self.assertIsNone(ra._history_content(1, core))     # newest entry belongs to another core
                os.utime(lpl, ns=(first[1] + 10_000_000, first[1] + 10_000_000))
                lpl.write_text(json.dumps({'items': [{'path': '/roms/b.sfc', 'core_path': ''}]}))
                self.assertNotEqual(ra.content_signal(1), first)
                self.assertEqual(ra._history_content(1), '/roms/b.sfc')

    def test_checked_refuses_after_a_game_load(self):
        binding = ra.Binding(1, 's', None, 'snes9x', True, None, ('f', 1, 1), 'id')
        with patch.object(ra, 'retroarch_start', lambda pid: 's'), \
                patch.object(ra, 'content_signal', lambda pid: ('f', 2, 1)):
            with self.assertRaises(ra.RetroArchError):
                ra._checked(binding)

    def test_cfg_history_off_and_custom_playlist_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfgdir = Path(tmp + '/home/u/.var/app/org.libretro.RetroArch/config/retroarch')
            cfgdir.mkdir(parents=True)
            (cfgdir / 'retroarch.cfg').write_text('playlist_directory = "~/pl"\n')
            env = {'HOME': '/home/u', 'XDG_CONFIG_HOME': '/home/u/.var/app/org.libretro.RetroArch/config'}
            ra._HISTORY_PATHS.clear()
            real_path = ra.Path
            with patch.object(ra, '_environ', lambda pid: env), patch.object(ra, 'retroarch_start', lambda p: 's'), \
                    patch.object(ra, 'Path', lambda p: real_path(str(p).replace('/proc/9/root', tmp))):
                files = ra._history_files(9)
                self.assertEqual(files[0], '/proc/9/root/home/u/pl/builtin/content_history.lpl')
                ra._HISTORY_PATHS.clear()
                (cfgdir / 'retroarch.cfg').write_text('history_list_enable = "false"\n')
                self.assertEqual(ra._history_files(9), [])
            ra._HISTORY_PATHS.clear()


class FakeBridge:
    def __init__(self, state=None):
        self.calls, self.state = [], state or {}

    async def request(self, action, args):
        self.calls.append((action, args))
        if action == 'debug_state':
            return {'ok': True, 'result': self.state}
        if action == 'watch_set':
            self.state.setdefault('watchpoints', {})[str(args['slot'])] = {}
        if action == 'watch_remove':
            self.state.get('watchpoints', {}).pop(str(args['slot']), None)
        if action == 'debug_attach':
            self.state['pid'] = 5
        if action == 'debug_detach':
            self.state.pop('pid', None)
        return {'ok': True, 'result': []}


class F6OwnedSlots(unittest.TestCase):
    def test_release_removes_only_its_own_slot_and_keeps_a_foreign_attach(self):
        bridge = FakeBridge({'pid': 5, 'watchpoints': {'0': {}}})          # another view's watch
        dbg = rd.RetroDebug(None, bridge, asyncio.Lock(), '/tmp')
        dbg.owned = {'pid': 5, 'slots': {1}, 'attached': False}
        bridge.state['watchpoints']['1'] = {}
        asyncio.run(dbg._release())
        self.assertEqual(set(bridge.state['watchpoints']), {'0'})
        self.assertNotIn(('debug_detach', {}), bridge.calls)
        self.assertIsNone(dbg.owned)

    def test_release_detaches_what_it_attached_and_ignores_another_process(self):
        bridge = FakeBridge({'pid': 5, 'watchpoints': {'2': {}}})
        dbg = rd.RetroDebug(None, bridge, asyncio.Lock(), '/tmp')
        dbg.owned = {'pid': 5, 'slots': {2}, 'attached': True}
        asyncio.run(dbg._release())
        self.assertIn(('debug_detach', {}), bridge.calls)
        bridge = FakeBridge({'pid': 6, 'watchpoints': {'2': {}}})          # RegLatch now serves another game
        dbg = rd.RetroDebug(None, bridge, asyncio.Lock(), '/tmp')
        dbg.owned = {'pid': 5, 'slots': {2}, 'attached': True}
        asyncio.run(dbg._release())
        self.assertEqual([a for a, _ in bridge.calls], ['debug_state'])


class Profile:
    """Code at guest address == host address in a FileMemory."""
    core, system, cpu = 'x', 'X', '6502'

    def __init__(self, mem):
        self.mem = mem
        self.binding = 'B'

    def host_of(self, memory, address):
        return address

    def read_code(self, memory, address, length):
        return memory.read(address, length)

    def fmt(self, a):
        return f'0x{a:04X}'


class F7Rollback(unittest.TestCase):
    def test_failed_byte_puts_the_original_back(self):
        mem = FileMemory(bytes.fromhex('a9018d0020'))
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        profile = Profile(mem)
        original, count = os.pwrite, [0]

        def flaky(fd, payload, at):
            count[0] += 1
            if count[0] == 3:
                raise OSError(5, 'Input/output error')
            return original(fd, payload, at)
        with patch.object(os, 'pwrite', flaky):
            with self.assertRaises(rd.DebugError) as ctx:
                dbg._write(mem, 0, bytes.fromhex('eaeaeaeaea'), profile)
        self.assertIn('put back', str(ctx.exception))
        self.assertEqual(os.pread(mem.fd, 5, 0).hex(), 'a9018d0020')


class F8OverlappingEdits(unittest.TestCase):
    def test_shorter_re_edit_keeps_true_originals(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        p = Profile(None)
        dbg._record(p, 0x100, bytes.fromhex('8d0020'), bytes.fromhex('eaeaea'))     # NOP x3
        dbg._record(p, 0x100, bytes.fromhex('ea'), bytes.fromhex('60'))            # re-edit the first byte
        self.assertEqual(dbg.live[0x100]['original'], '8D0020')
        self.assertEqual(dbg.live[0x100]['patched'], '60EAEA')
        dbg._record(p, 0x101, bytes.fromhex('ea'), bytes.fromhex('00'))            # put one byte back by hand
        self.assertEqual(dbg.live[0x100]['patched'], '6000EA')                    # still one edit, true originals
        self.assertEqual(dbg._live_at(0x102)[0], 0x100)
        dbg._record(p, 0x100, bytes.fromhex('60'), bytes.fromhex('8d'))
        dbg._record(p, 0x102, bytes.fromhex('ea'), bytes.fromhex('20'))
        self.assertEqual(dbg.live, {})
        self.assertEqual(dbg.edits, {})

    def test_edit_whose_first_byte_is_unchanged_keeps_its_address(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        dbg._record(Profile(None), 0x200, bytes.fromhex('003080e5'), bytes.fromhex('0000a0e1'))  # str -> mov r0,r0
        self.assertEqual(list(dbg.live), [0x200])
        self.assertEqual(dbg.live[0x200]['original'], '003080E5')


class F9PinnedSession(unittest.TestCase):
    def test_rebind_before_the_lock_writes_nothing(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        old = type('P', (), {'binding': 'old'})()
        dbg.session, dbg.profile = 'new', type('P', (), {'binding': 'new'})()
        dbg._write_if_outside = lambda *a: self.fail('wrote after a rebind')
        with self.assertRaises(rd.DebugError):
            asyncio.run(dbg._safe_write(0x100, b'\0', b'\1', old))


class F4IsaGate(unittest.TestCase):
    def test_v6_media_refused_and_long_multiply_allowed(self):
        for cpu in ('arm', 'arm9'):
            for text in ('uhadd8 r0, r1, r2', 'sxtb r0, r1', 'ldrex r0, [r1]', 'movw r0, #1', 'umaal r0, r1, r2, r3'):
                with self.assertRaises(isa.IsaError, msg=(cpu, text)):
                    isa.assemble(cpu, text, 0x1000, 4)
            for text in ('smull r0, r1, r2, r3', 'swp r0, r1, [r2]', 'ldrh r0, [r1, #2]', 'mul r0, r1, r2'):
                isa.assemble(cpu, text, 0x1000, 4)
        for text in ('clz r0, r1', 'ldrd r0, r1, [r2]', 'smulbb r0, r1, r2', 'qadd r0, r1, r2'):
            isa.assemble('arm9', text, 0x1000, 4)
            with self.assertRaises(isa.IsaError, msg=text):
                isa.assemble('arm', text, 0x1000, 4)

    def test_common_spellings(self):
        self.assertEqual(isa.assemble('arm', 'b 0x1100', 0x1000, 4).hex(), '3e0000ea')
        self.assertEqual(isa.assemble('arm', 'swi #0', 0x1000, 4).hex(), '000000ef')
        self.assertEqual(isa.assemble('arm', 'stmfd sp!, {r4, lr}', 0x1000, 4).hex(), '10402de9')
        self.assertEqual(isa.assemble('thumb', 'bl 0x1100', 0x1000, 4).hex(), '00f07ef8')


class F11Messages(unittest.TestCase):
    def test_hex_entry_errors_say_what_to_type(self):
        for text, part in (('EA 0G', '"G" is not a hex digit'), ('EA0', 'two hex digits per byte'), ('', 'for example')):
            with self.assertRaises(rd.DebugError) as ctx:
                rd._hex_bytes(text, 'the new bytes')
            self.assertIn(part, str(ctx.exception))
        self.assertEqual(rd._hex_bytes('0xEA, 0x00', 'x'), b'\xea\x00')

    def test_internal_errors_are_not_raw(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')

        async def boom(_args):
            raise KeyError('address')
        dbg._do_status = boom
        reply = asyncio.run(dbg.request('status', {}))
        self.assertFalse(reply['ok'])
        self.assertIn('refresh', reply['error'])


if __name__ == '__main__':
    unittest.main()


class N64RecompilerWriters(unittest.TestCase):
    """RetroArch N64 in Mupen64Plus-Next's Dynamic Recompiler (alpha.45): the x86 store plus the block RegLatch
    names give one writer even when the block holds several stores of the same size."""

    RAM = 0x7F0000000000
    # lw t1,0x300(t0); addiu t1,t1,1; sw t1,0x300(t0); sw t1,0x310(t0); addiu t3,t1,7; sw t3,0x320(t0); j; nop
    WORDS = ('8d090300', '25290001', 'ad090300', 'ad090310', '252b0007', 'ad0b0320', '08000400', '00000000')

    def profile(self):
        p = rd.Mupen64PlusNext.__new__(rd.Mupen64PlusNext)
        p.jit, p.ram, p.size = True, self.RAM, 8 << 20
        return p

    def event(self, n64_offset, extra=None, guest_pc=None):
        source = b''.join(bytes.fromhex(w)[::-1] for w in self.WORDS)       # host-order (little-endian) words
        block = {'start': 0x80001000, 'words': source.hex(),
                 'writer': {'address': '0x5000', 'size': 3, 'mnemonic': 'mov dword ptr [rsi + rdx], ecx'}}
        if guest_pc:
            block['guest_pc'] = guest_pc
        regs = {'rsi': hex(self.RAM), 'rdx': hex(n64_offset), 'rcx': '0x2a', 'rip': '0x5003', **(extra or {})}
        return {'rip': '0x5003', 'registers': regs, 'n64_block': block}

    def test_the_store_whose_base_is_in_a_host_register(self):
        p = self.profile()
        found = p.event_writer(None, self.event(0x310, {'rbx': '0x80000000'}), 0x80000310, 4)
        self.assertEqual(found[0], 0x8000100C)
        self.assertEqual(found[2], 'sw t1, 0x310(t0)')

    def test_constant_base_lists_only_the_blocks_same_size_stores(self):
        p = self.profile()
        self.assertIsNone(p.event_writer(None, self.event(0x320), 0x80000320, 4))
        self.assertEqual(sorted(c[0] for c in p.candidates), [0x80001008, 0x8000100C, 0x80001014])

    def test_regLatch_exact_pc_wins_and_wrong_bytes_are_ignored(self):
        p = self.profile()
        self.assertEqual(p.event_writer(None, self.event(0x300, guest_pc=0x80001008), 0x80000300, 4)[0], 0x80001008)
        self.assertIsNone(p.event_writer(None, self.event(0x400), 0x80000300, 4))   # x86 store missed the watch

    def test_interpreter_profile_uses_captures(self):
        p = self.profile()
        p.jit = False
        self.assertIs(p.event_writer(None, self.event(0x300), 0x80000300, 4), NotImplemented)
