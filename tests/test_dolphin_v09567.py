"""0.9.5-alpha.67: GameCube / Wii through Dolphin (Find, Watch with exact writers, Code, live edits, patches).
Lab: Flathub Dolphin 2609b, a hand-made disc MLRY01 (tools/dolphin_lab/mkdol.py)."""
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor'), str(ROOT / 'tools' / 'dolphin_lab')]
import malory_dolphin as dol  # noqa: E402
import malory_dolphin_code as code  # noqa: E402
import malory_dolphin_debug as dbg  # noqa: E402

P = 0x7FC2E7600000            # lab: physical view; logical = P + 0x1_8000_0000


def lab_views(wii=False):
    views = [(P, P + 0x2000000, 0), (P + 0xE0000000, P + 0xE0040000, 0x2000000),
             (P + 0x1_8000_0000 + 0x80000000, P + 0x1_8000_0000 + 0x81800000, 0),
             (0x7FC5EA000000, 0x7FC5EC000000, 0)]
    if wii:
        views += [(P + 0x10000000, P + 0x14000000, 0x2040000),
                  (P + 0x1_8000_0000 + 0x90000000, P + 0x1_8000_0000 + 0x94000000, 0x2040000),
                  (0x7FC600000000, 0x7FC604000000, 0x2040000)]
    return views


class Layout(unittest.TestCase):
    def test_gamecube_views(self):
        layout = dol.locate_layout(lab_views())
        self.assertEqual((layout.physical, layout.logical), (P, P + 0x1_8000_0000))
        self.assertEqual((layout.mem1, layout.mem2, layout.ram_view), (0x1800000, 0, 0x7FC5EA000000))

    def test_wii_views(self):
        layout = dol.locate_layout(lab_views(wii=True))
        self.assertEqual((layout.mem2, layout.exram_view), (0x4000000, 0x7FC600000000))

    def test_no_game(self):
        with self.assertRaises(dol.DolphinError):
            dol.locate_layout([])

    def test_identity(self):
        self.assertEqual(dol.disc_identity(b'GALE01\x00\x01'), ('GALE01', '1'))
        self.assertEqual(dol.disc_identity(b'\0' * 8), ('', ''))
        self.assertEqual(dol.homebrew_serial('my game.v2'), 'HB-MY-GAME-V2')


def lab_code():
    import keystone
    import re
    import mkdol
    ks = keystone.Ks(keystone.KS_ARCH_PPC, keystone.KS_MODE_PPC32 + keystone.KS_MODE_BIG_ENDIAN)
    return bytes(ks.asm(re.sub(r'\b[rf](\d+)\b', r'\1', mkdol.SRC), 0x80003100)[0])


class BlockWalk(unittest.TestCase):
    """Dolphin follows b / bl and returns through blr (two follows at most), like PPCAnalyst::Analyze."""

    def test_loop_block_inlines_the_call(self):
        data = lab_code()
        word_at = lambda at: struct.unpack_from('>I', data, at - 0x80003100)[0]
        pcs = [pc for pc, _w in dbg.block_walk(word_at, 0x80003144)]
        # bdnz (conditional, continues), b loop (follow 1), bl bump (follow 2), bump body ... blr ends (no follows left)
        pcs = [pc for pc, _w in dbg.block_walk(word_at, 0x8000315C)]
        self.assertEqual(pcs[:4], [0x8000315C, 0x80003160, 0x80003118, 0x80003164])
        self.assertIn(0x8000316C, pcs)                  # stw r4, 0(r31) inside the inlined bump
        self.assertEqual(pcs[-1], 0x80003178)            # its blr cannot be followed any more

    def test_entry_block_returns_from_the_call(self):
        data = lab_code()
        word_at = lambda at: struct.unpack_from('>I', data, at - 0x80003100)[0]
        pcs = [pc for pc, _w in dbg.block_walk(word_at, 0x80003100)]
        self.assertIn(0x8000316C, pcs)
        self.assertIn(0x8000311C, pcs)                  # back after bl bump through the inlined blr
        self.assertNotIn(0x8000317C, pcs)               # bl copy: no follows left, the block ends there


class FoldedAddresses(unittest.TestCase):
    """0.9.5-alpha.68: when Dolphin knows the base register inside the block it stores to [rbx + <full address>]
    with no offset (EmuCodeBlock::WriteToConstAddress). alpha.67 matched by offset only: "no store matched", or
    worse a ✓ on the wrong offset-0 store. Lab code at 0x80004000 (mkdol.make_iso)."""

    def walk(self):
        import keystone
        import re
        import mkdol
        ks = keystone.Ks(keystone.KS_ARCH_PPC, keystone.KS_MODE_PPC32 + keystone.KS_MODE_BIG_ENDIAN)
        data = bytes(ks.asm(re.sub(r'\b[rf](\d+)\b', r'\1', mkdol.SRC), 0x80004000)[0])
        word_at = lambda at: struct.unpack_from('>I', data, at - 0x80004000)[0]
        return dbg.block_walk(word_at, 0x8000401C)        # the block after bl bump

    def find(self, guest, disp, k=None):
        access = {'disp': disp, 'size': 4, 'write': True}
        return dbg.exact_dolphin_writers(self.walk(), access, guest, 4, k)

    def test_known_base_is_matched_by_address(self):
        self.assertEqual(self.find(0x80400050, 0)[0], [(0x8000403C, 'stw r30, 0x50(r29)')])
        self.assertEqual(self.find(0x80400058, 0)[0], [(0x80004044, 'stwx r30, r29, r27')])

    def test_unknown_base_keeps_its_offset(self):
        # two stores compile to [rbx + reg + 4]; the host store order (host_order) tells them apart
        self.assertEqual(self.find(0x80400064, 4, k=1)[0], [(0x8000404C, 'stwu r30, 4(r26)')])
        self.assertEqual(self.find(0x80400004, 4, k=0)[0], [(0x80004020, 'stw r30, 4(r31)')])
        self.assertEqual(len(self.find(0x80400004, 4)[1]), 2)         # without the order: both, as candidates

    def test_folded_stores_are_not_counted_as_offset_stores(self):
        # stw r30, 0x50(r29) is folded, so it can never be the [rbx + reg + 0x50] store
        verified, candidates = self.find(0x80400050, 0x50)
        self.assertEqual((verified, candidates), ([], []))

    def test_address_tracking(self):
        regs = {29: 0x80400000, 27: 0x58}
        self.assertEqual(dbg.effective_address('stw r30, 0x50(r29)', regs), 0x80400050)
        self.assertEqual(dbg.effective_address('stwx r30, r29, r27', regs), 0x80400058)
        self.assertEqual(dbg.effective_address('stw r30, 0x10(0)', regs), 0x10)
        self.assertIsNone(dbg.effective_address('stw r30, 4(r31)', regs))


class FalseHits(unittest.TestCase):
    """0.9.5-alpha.69: a 4-byte store was matched to 'stfd f20, 0x200(r1)' in another function's prologue."""

    def test_sizes_must_be_equal(self):
        walk = [(0x800945EC, 0xDA810200)]                       # stfd f20, 0x200(r1)
        access = {'disp': 0x200, 'size': 4, 'write': True}
        self.assertEqual(dbg.exact_dolphin_writers(walk, access, 0x80500000, 4, 0), ([], []))
        access8 = {'disp': 0x200, 'size': 8, 'write': True}
        self.assertEqual(dbg.exact_dolphin_writers(walk, access8, 0x80500000, 8, 0)[0],
                         [(0x800945EC, 'stfd f20, 0x200(r1)')])

    def test_no_tick_without_the_host_order(self):
        walk = [(0x80001000, 0x909F0000)]                       # stw r4, 0(r31)
        access = {'disp': 0, 'size': 4, 'write': True}
        self.assertEqual(dbg.exact_dolphin_writers(walk, access, 0x80400000, 4, None),
                         ([], [(0x80001000, 'stw r4, 0(r31)')]))

    def test_hit_outside_the_block_record_is_not_that_block(self):
        d = dbg.DolphinDebug.__new__(dbg.DolphinDebug)
        record = 0x5000

        class Code:
            @staticmethod
            def _records(inst, patterns):
                return {next(iter(patterns.values())): record + 0x20}
        d.code = Code()

        class Svc:
            read_fn = staticmethod(lambda pid, at, n: struct.pack('<QQ', 0x1000, 0x1200))
        d.service = Svc()
        jit = dbg.DolphinJit(1, None)
        jit.flags = 3
        inst = type('I', (), {'pid': 1})()
        self.assertTrue(d._inside(inst, jit, (0x80003100, 0x1000), 0x11FF))
        self.assertFalse(d._inside(inst, jit, (0x80003100, 0x1000), 0x1300))   # a later block's code


class Registers(unittest.TestCase):
    def test_state_fields(self):
        raw = bytearray(dbg.STATE_SIZE)
        struct.pack_into('<I', raw, 0, 0x80003144)
        struct.pack_into('<32I', raw, 0x20, *range(32))
        struct.pack_into('<8Q', raw, 0xA0, 0, 5, 1 << 62, 0, 0, 0, 0, 0x100000000)
        struct.pack_into('<2I', raw, 0x360, 0x8000311C, 7)
        regs = dict(dbg.state_registers(bytes(raw)))
        self.assertTrue(regs['pc'].startswith('0x80003144'))
        self.assertTrue(regs['r31'].startswith('0x0000001F'))
        self.assertTrue(regs['lr'].startswith('0x8000311C'))
        # As Dolphin's ConditionRegister::GetField: 0 -> EQ; 5 -> GT; 1<<62 -> LT (and EQ, GT: low word 0, positive);
        # unset fields read as EQ; 1<<32 -> GT|EQ
        self.assertEqual(regs['cr'], '0x24E22226')


class Jit(unittest.TestCase):
    def test_lookup(self):
        jit = dbg.DolphinJit(1, None)
        jit.entries = [(0x1000, 0x80003100), (0x1234, 0x80003144), (0x12D4, 0x8000311C)]
        self.assertEqual(jit.lookup(0x129C), (0x80003144, 0x1234))
        self.assertIsNone(jit.lookup(0x10))


class Patches(unittest.TestCase):
    def test_ini_merge_keeps_everything_else(self):
        text = ('[Core]\nCPUThread = False\n[OnFrame]\n$Infinite health\n0x80001000:dword:0x60000000\n'
                '$Malory: Old\n0x80002000:dword:0x60000000\n[OnFrame_Enabled]\n$Infinite health\n$Malory: Old\n')
        entries = [{'name': 'Freeze counter', 'address': '0x80004054', 'after': '60000000', 'enabled': True},
                   {'name': 'Off one', 'address': '0x80004058', 'after': '60000000', 'enabled': False}]
        out = code.merge_ini(text, entries)
        self.assertIn('[Core]\nCPUThread = False', out)
        self.assertIn('$Infinite health\n0x80001000:dword:0x60000000', out)
        self.assertNotIn('Malory: Old', out)
        self.assertIn('$Malory: Freeze counter\n0x80004054:dword:0x60000000', out)
        enabled = out.split('[OnFrame_Enabled]')[1].split('[')[0]
        self.assertIn('$Infinite health', enabled)
        self.assertIn('$Malory: Freeze counter', enabled)
        self.assertNotIn('Off one', enabled)
        self.assertIn('$Malory: Off one', out.split('[OnFrame_Disabled]')[1])

    def test_homebrew_cannot_save_but_patch_list_is_empty(self):
        tools = code.DolphinCode(service=None, settings_dir=tempfile.mkdtemp())
        with self.assertRaises(code.CodeError):
            tools._file('HB-LAB')
        self.assertTrue(tools._file('MLRY01').endswith(os.path.join('dolphin-patches', 'MLRY01.json')))


class Dispatcher(unittest.TestCase):
    def test_dispatcher_is_found_from_do_timing(self):
        """Block exits: mov [rbp-0x80], pc; jle do_timing; jmp X (X may be a linked block, never trusted).
        Asm routines: sub [rbp+0x70], edx; jle do_timing <- dispatcher; the next instruction is the one we want."""
        do_timing = 0x9000
        routines_lo = do_timing - 0x1000
        dispatcher = 0x8F00
        mem = {}
        def put(at, data):
            for k, b in enumerate(data):
                mem[at + k] = b
        put(dispatcher - 3, b'\x29\x55\x70')
        put(dispatcher, b'\x0F\x8E' + struct.pack('<i', do_timing - (dispatcher + 6)))
        block = 0x50000
        exit_at = block + 16
        put(exit_at, b'\xC7\x45\x80' + struct.pack('<I', 0x80003118))
        put(exit_at + 7, b'\x0F\x8E' + struct.pack('<i', do_timing - (exit_at + 13)))
        put(exit_at + 13, b'\xE9' + struct.pack('<i', 0x1234))           # linked to some block: ignored

        class Svc:
            read_fn = staticmethod(lambda pid, at, n: bytes(mem.get(at + k, 0x90) for k in range(n)))
        tools = code.DolphinCode(Svc())
        jit = dbg.DolphinJit(1, None)
        jit.entries = [(block, 0x80003100)]
        inst = type('I', (), {'pid': 1})()
        self.assertEqual(tools._dispatcher_of(inst, jit), dispatcher + 6)


if __name__ == '__main__':
    unittest.main()
