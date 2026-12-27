"""Standalone QA fixes (0.9.5-alpha.46): one block per finding of the independent alpha.44 standalone review."""
import asyncio
import ctypes
import os
import struct
import sys
import unittest
from dataclasses import replace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, 'vendor')]
import malory_mips as mips  # noqa: E402
import malory_x86_boundary as xb  # noqa: E402
from malory_azahar_gdb import AzaharDebugError, AzaharDebugger  # noqa: E402
from malory_gba_debug import GbaDebugError, GbaDebugger  # noqa: E402
from malory_host_watch import find_writer  # noqa: E402
from malory_melonds_debug import MelonDebugger  # noqa: E402
from malory_pc_debug import decode_x86  # noqa: E402
from malory_rmg import Instance, RmgError, RmgService  # noqa: E402


def fetcher(code, base):
    async def fetch(action, args):
        if action != 'disasm':
            return {'ok': False}
        i = int(args['address'], 16) - base
        rows = decode_x86(code[i:], base + i, 1) if 0 <= i < len(code) else []
        return {'ok': True, 'result': [dict(r, mnemonic=r['text']) for r in rows]}
    return fetch


class F1PcWriter(unittest.TestCase):
    CODE = bytes.fromhex('488903')            # mov [rbx], rax at 0x1000; '89 03' at 0x1001 is mov [rbx], eax

    def run_writer(self, prove=None, lo=0x2000, hi=0x2001):
        return asyncio.run(find_writer(fetcher(self.CODE, 0x1000), 0x1003, {'rbx': 0x2000}, lo, hi, prove=prove))

    def test_two_decodings_are_ambiguous(self):
        hit = self.run_writer(prove=lambda rip: None)
        self.assertFalse(hit['verified'])
        self.assertTrue(hit['ambiguous'])
        self.assertEqual(sorted(c['address'] for c in hit['candidates']), ['0x1000', '0x1001'])

    def test_proven_boundary_names_the_real_store(self):
        hit = self.run_writer(prove=lambda rip: 0x1000)
        self.assertTrue(hit['verified'])
        self.assertEqual((hit['address'], hit['written_size']), ('0x1000', 8))
        self.assertEqual(hit['proof'], 'function start')

    def test_only_one_writing_decoding_is_still_named(self):
        code = bytes.fromhex('c3880b')        # ret (end of something) then mov [rbx], cl: only one store ends at 3
        hit = asyncio.run(find_writer(fetcher(code, 0x1000), 0x1003, {'rbx': 0x2000}, 0x2000, 0x2001,
                                      prove=lambda rip: self.fail('no proof needed')))
        self.assertTrue(hit['verified'])
        self.assertEqual(hit['address'], '0x1001')


class F1Boundaries(unittest.TestCase):
    def test_elf_function_start_from_eh_frame_hdr(self):
        libc = ctypes.CDLL(None)
        getpid = ctypes.cast(libc.getpid, ctypes.c_void_p).value
        start = xb.function_start(os.getpid(), getpid + 1)
        if start is None:
            self.skipTest('libc has no .eh_frame_hdr search table here')
        self.assertLessEqual(start, getpid + 1)

    def test_pe_exception_directory(self):
        image = bytearray(0x3000)
        image[0:2] = b'MZ'
        struct.pack_into('<I', image, 0x3C, 0x80)
        image[0x80:0x84] = b'PE\0\0'
        opt = 0x80 + 0x18
        struct.pack_into('<H', image, opt, 0x20B)
        struct.pack_into('<I', image, opt + 108, 16)
        struct.pack_into('<II', image, opt + 112 + 24, 0x2000, 24)            # two RUNTIME_FUNCTIONs
        struct.pack_into('<III', image, 0x2000, 0x1000, 0x1010, 0)
        struct.pack_into('<III', image, 0x2000 + 12, 0x1010, 0x1020, 0)
        image[0x1010:0x1017] = bytes.fromhex('90488903c39090')                # nop; mov [rbx], rax; ret
        base = 0x140000000
        read = lambda at, n: bytes(image[at - base:at - base + n])
        rows = [(base, base + len(image), 'r-xp', 0, '/games/Game.exe')]
        self.assertEqual(xb.function_start(1, base + 0x1014, read, rows), base + 0x1010)
        self.assertEqual(xb.instruction_ending_at(1, base + 0x1014, read, rows), base + 0x1011)
        self.assertIsNone(xb.instruction_ending_at(1, base + 0x1013, read, rows))   # inside the store
        self.assertIsNone(xb.function_start(1, base + 0x2500, read, rows))


class F2GameIdentity(unittest.TestCase):
    def test_rmg_page_from_another_game_is_refused(self):
        memory = bytearray(8)
        game = Instance(100, '1', 0, 4 << 20, '11111111-11111111', 'Game A', 'A', 0)
        service = RmgService.__new__(RmgService)
        service.instance = lambda: game
        service.read_fn = lambda pid, addr, n: bytes(memory[addr:addr + n])
        service.write_fn = lambda pid, addr, data: memory.__setitem__(slice(addr, addr + len(data)), data)
        page = service._do_browser_read({'address': '0x80000000', 'length': 1})
        service._do_browser_write({**page, 'expected_hex': '00', 'new_hex': '11'})      # same game: fine
        game = replace(game, game_id='22222222-22222222', title='Game B')
        service.instance = lambda: game
        with self.assertRaises(RmgError):
            service._do_browser_write({**page, 'expected_hex': '11', 'new_hex': '77'})
        with self.assertRaises(RmgError):                                                # no token at all
            service._do_browser_write({'address': '0x80000000', 'starttime': '1', 'expected_hex': '11',
                                       'new_hex': '77'})
        self.assertEqual(memory[3], 0x11)


class F3MipsJumps(unittest.TestCase):
    def test_jump_outside_its_256_mib_region_is_refused(self):
        for cpu, pc in (('r3000', 0x80000100), ('ee', 0x00100000), ('vr4300', 0x80000100), ('allegrex', 0x08800100)):
            with self.assertRaises(AzaharDebugError, msg=cpu):
                mips.assemble_mips('j 0x90001000', pc, vr4300=cpu == 'vr4300', cpu=cpu)
            with self.assertRaises(AzaharDebugError, msg=cpu):
                mips.assemble_mips('jal 0x90001000', pc, vr4300=cpu == 'vr4300', cpu=cpu)
            target = (pc & 0xF0000000) | 0x1000
            word = struct.unpack('<I', mips.assemble_mips(f'j 0x{target:X}', pc, vr4300=cpu == 'vr4300', cpu=cpu))[0]
            self.assertEqual(((pc + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2), target)

    def test_region_boundary_uses_the_delay_slot_address(self):
        # the last word of a region: pc + 4 is already in the next region, which is the one j can reach
        word = struct.unpack('<I', mips.assemble_mips('j 0x90001000', 0x8FFFFFFC))[0]
        self.assertEqual(0x90000000 | ((word & 0x03FFFFFF) << 2), 0x90001000)
        with self.assertRaises(AzaharDebugError):
            mips.assemble_mips('j 0x80001000', 0x8FFFFFFC)


class F5MipsCpus(unittest.TestCase):
    BAD = {'r3000': ['movn v0, t0, t1', 'mul v0, t0, t1', 'clz v0, t0', 'beql t0, t1, 0x80000200', 'll t0, 0(t1)',
                     'sync', 'teq t0, t1', 'lwc1 f0, 0(t0)', 'eret'],
           'vr4300': ['movn v0, t0, t1', 'movz v0, t0, t1', 'mul v0, t0, t1', 'clz v0, t0', 'pref 0, 0(t0)'],
           'ee': ['ll t0, 0(t1)', 'sc t0, 0(t1)', 'ldc1 f0, 0(t0)', 'clz v0, t0', 'mul v0, t0, t1'],
           'allegrex': ['mul v0, t0, t1', 'clz v0, t0', 'madd t0, t1', 'ldc1 f0, 0(t0)', 'teq t0, t1']}
    GOOD = {'r3000': ['nop', 'addiu v0, v0, 1', 'lw t0, 0(sp)', 'jr ra', 'mult t0, t1', 'lui t0, 0x1f80'],
            'vr4300': ['ld t0, 0(sp)', 'daddu t0, t1, t2', 'beql t0, t1, 0x80000200', 'll t0, 0(t1)', 'sync',
                       'ldc1 f0, 0(t0)', 'eret'],
            'ee': ['movn v0, t0, t1', 'movz v0, t0, t1', 'beql t0, t1, 0x00100200', 'sync'],
            'allegrex': ['movn v0, t0, t1', 'beql t0, t1, 0x08800200', 'll t0, 0(t1)', 'sync']}

    def pc(self, cpu):
        return {'ee': 0x00100100, 'allegrex': 0x08800100}.get(cpu, 0x80000100)

    def test_instructions_the_cpu_does_not_have_are_refused(self):
        for cpu, texts in self.BAD.items():
            for text in texts:
                with self.assertRaises(AzaharDebugError, msg=(cpu, text)):
                    mips.assemble_mips(text, self.pc(cpu), vr4300=cpu == 'vr4300', cpu=cpu)

    def test_its_own_instructions_still_assemble(self):
        for cpu, texts in self.GOOD.items():
            for text in texts:
                mips.assemble_mips(text, self.pc(cpu), vr4300=cpu == 'vr4300', cpu=cpu)

    def test_legality_by_encoding(self):
        self.assertFalse(mips.mips_legal(0x0109100B, 'r3000'))          # movn
        self.assertTrue(mips.mips_legal(0x0109100B, 'ee'))
        self.assertTrue(mips.mips_legal(0x00094102, 'r3000'))           # srl t0, t1, 4
        self.assertFalse(mips.mips_legal(0x00294102, 'vr4300'))         # rotr (srl with rs = 1)
        self.assertTrue(mips.mips_legal(0x00294102, 'allegrex'))
        self.assertTrue(mips.mips_legal(0x42000010, 'r3000'))           # rfe
        self.assertFalse(mips.mips_legal(0x42000010, 'vr4300'))


class F4F6ArmEditors(unittest.TestCase):
    def patch(self, cls, address, text, **extra):
        obj = cls.__new__(cls)
        for k, v in extra.items():
            setattr(obj, k, v)
        return obj._patch_bytes({'address': hex(address), 'text': text, **({'mode': 'hex'} if extra.pop('hex', None)
                                                                          else {})})[2]

    def test_gba_refuses_armv6_typed_or_as_hex(self):
        with self.assertRaises(GbaDebugError):
            self.patch(GbaDebugger, 0x02000000, 'uhadd8 r0, r1, r2')
        obj = GbaDebugger.__new__(GbaDebugger)
        with self.assertRaises(GbaDebugError):
            obj._patch_bytes({'address': '0x2000000', 'text': 'E6710F92', 'mode': 'hex'})
        with self.assertRaises(GbaDebugError):
            obj._patch_bytes({'address': '0x2000000', 'text': 'clz r0, r1'})               # ARMv5 only
        self.assertEqual(obj._patch_bytes({'address': '0x2000000', 'text': 'nop'})[2], bytes.fromhex('0000a0e1'))
        self.assertEqual(obj._patch_bytes({'address': '0x2000000', 'text': 'nop', 'thumb': True})[2],
                         bytes.fromhex('c046'))

    def test_ds_arm9_has_armv5te_and_arm7_does_not(self):
        arm9 = MelonDebugger.__new__(MelonDebugger)
        arm9.cpu = 'arm9'
        self.assertEqual(len(arm9._patch_bytes({'address': '0x2000000', 'text': 'clz r0, r1'})[2]), 4)
        with self.assertRaises(GbaDebugError):
            arm9._patch_bytes({'address': '0x2000000', 'text': 'uhadd8 r0, r1, r2'})
        arm7 = MelonDebugger.__new__(MelonDebugger)
        arm7.cpu = 'arm7'
        with self.assertRaises(GbaDebugError):
            arm7._patch_bytes({'address': '0x2000000', 'text': 'clz r0, r1'})

    def test_azahar_alignment_typed_and_hex(self):
        obj = AzaharDebugger.__new__(AzaharDebugger)
        for args in ({'text': 'mov r0, r0'}, {'text': 'E1A00000', 'mode': 'hex'}):
            with self.assertRaises(AzaharDebugError):
                obj._patch_bytes({'address': '0x100001', **args})
            with self.assertRaises(AzaharDebugError):
                obj._patch_bytes({'address': '0x100002', **args})
        with self.assertRaises(AzaharDebugError):
            obj._patch_bytes({'address': '0x100001', 'text': 'movs r0, #1', 'thumb': True})
        self.assertEqual(obj._patch_bytes({'address': '0x100002', 'text': 'movs r0, #1', 'thumb': True})[2], b'\x01\x20')
        self.assertEqual(obj._patch_bytes({'address': '0x100000', 'text': 'uhadd8 r0, r1, r2'})[2].hex(), '920f71e6')


if __name__ == '__main__':
    unittest.main()
