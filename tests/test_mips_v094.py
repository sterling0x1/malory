"""MIPS-I helpers for the PlayStation target. Known words are real PS1 BIOS/kernel instructions seen on a Steam Deck
probe (reset vector 3C080013 3508243F; A0 stub 3C080000 250805C4 01000008) or fixed by the MIPS-I encoding."""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import malory_mips as mips  # noqa: E402
from malory_azahar_gdb import AzaharDebugError  # noqa: E402


def pack(*words):
    return b''.join(struct.pack('<I', w) for w in words)


def regs(**values):
    out = {f'r{i}': 0 for i in range(32)}
    for name, value in values.items():
        out[f'r{mips.ABI.index(name)}'] = value
    return out


class Decode(unittest.TestCase):
    def test_real_bios_words(self):
        rows = mips.decode_mips(pack(0x3C080013, 0x3508243F, 0x01000008, 0x250805C4), 0xBFC00000)
        self.assertEqual([r['text'] for r in rows], ['lui t0, 0x13', 'ori t0, t0, 0x243f', 'jr t0', 'addiu t0, t0, 0x5c4'])
        self.assertEqual([r['delay'] for r in rows], [False, False, False, True])
        self.assertEqual(rows[0]['address'], '0xBFC00000')
        self.assertEqual(rows[0]['bytes'], '1300083C')         # memory order, like the ARM rows

    def test_branch_targets_and_delay_slot(self):
        rows = mips.decode_mips(pack(0x0C000100, 0, 0x1000FFFF, 0), 0x80010000)
        self.assertEqual((rows[0]['mnemonic'], rows[0]['target']), ('jal', '0x80000400'))
        self.assertTrue(rows[1]['delay'])
        self.assertEqual((rows[2]['mnemonic'], rows[2]['target']), ('b', '0x80010008'))
        self.assertTrue(rows[3]['delay'])

    def test_ps1_specific_words_capstone_cannot_decode(self):
        rows = mips.decode_mips(pack(0x42000010, 0x4A180001, 0x4A400012, 0x48C80000, 0x40806000, 0xFFFFFFFF), 0x80000000)
        self.assertEqual(rows[0]['text'], 'rfe')
        self.assertEqual(rows[1]['text'], 'rtps sf=1 lm=0')
        self.assertTrue(rows[2]['text'].startswith('mvmva'))
        self.assertEqual(rows[3]['text'], 'ctc2 t0, gte_c0')
        self.assertEqual(rows[4]['text'], 'mtc0 zero, SR')
        self.assertEqual(rows[5]['mnemonic'], '.word')


def enc(op, base, rt, imm):
    return (op << 26) | (base << 21) | (rt << 16) | (imm & 0xFFFF)


class Memory(unittest.TestCase):
    # base register = v0 (2), data register = v1 (3)
    SW, LW, LH, SB = enc(43, 2, 3, 4), enc(35, 2, 3, 4), enc(33, 2, 3, 0), enc(40, 2, 3, 0)
    LWL, LWR, SWL, SWR = enc(34, 2, 3, 3), enc(38, 2, 3, 0), enc(42, 2, 3, 3), enc(46, 2, 3, 1)

    def test_kinds_widths_and_effective_address(self):
        r = regs(v0=0x80010100)
        self.assertEqual(mips.mem_access(self.SW)['kind'], 'store')
        self.assertEqual(mips.mem_access(self.LW)['kind'], 'load')
        self.assertEqual(mips.mem_access(self.SB)['width'], 1)
        self.assertEqual(mips.mem_access(self.LH)['width'], 2)
        self.assertEqual(mips.effective_address(self.SW, r), 0x80010104)
        self.assertEqual(mips.effective_address(enc(35, 2, 3, -4), r), 0x800100FC)          # negative offset
        self.assertIsNone(mips.mem_access(0x00851021))                               # addu is not memory
        self.assertEqual(mips.mem_access(0xC8C80000)['kind'], 'load')                # lwc2
        self.assertEqual(mips.mem_access(0xE8C80000)['kind'], 'store')               # swc2

    def test_unaligned_pairs_touch_the_right_bytes(self):
        self.assertEqual(mips.touched_range(self.LWL, 0x80010103), (0x80010100, 0x80010103))
        self.assertEqual(mips.touched_range(self.LWL, 0x80010101), (0x80010100, 0x80010101))
        self.assertEqual(mips.touched_range(self.LWR, 0x80010101), (0x80010101, 0x80010103))
        self.assertEqual(mips.touched_range(self.SWL, 0x80010102), (0x80010100, 0x80010102))
        self.assertEqual(mips.touched_range(self.SWR, 0x80010102), (0x80010102, 0x80010103))
        self.assertEqual(mips.touched_range(self.SW, 0x80010100), (0x80010100, 0x80010103))

    def test_written_registers(self):
        self.assertEqual(mips.written_regs(0x00851021), {2})            # addu v0,a0,a1
        self.assertEqual(mips.written_regs(self.LW), {3})
        self.assertEqual(mips.written_regs(self.SW), set())
        self.assertEqual(mips.written_regs(0x0C000100), {31})           # jal
        self.assertEqual(mips.written_regs(0x00000000), set())          # nop writes r0 only
        self.assertEqual(mips.written_regs(0x01000008), set())          # jr

    def test_find_access_prefers_the_previous_instruction(self):
        r = regs(v0=0x80010100)
        entries = [(0x80000000, 0x24030001), (0x80000004, self.SW)]      # pc (next) = 0x80000008
        hit = mips.find_access(entries, 0x80000008, r, 'write', 0x80010104, 4)
        self.assertTrue(hit['confirmed'])
        self.assertEqual((hit['address'], hit['skid']), (0x80000004, 0))
        self.assertEqual(hit['ea'], 0x80010104)

    def test_find_access_skips_non_matching_and_respects_clobbered_base(self):
        r = regs(v0=0x80020000)
        entries = [(0x80000000, self.SW), (0x80000004, 0x24420004)]      # sw, then addiu v0,v0,4 changes the base v0
        hit = mips.find_access(entries, 0x80000008, r, 'write', 0x80010104, 4)
        self.assertFalse(hit['confirmed'])
        self.assertIsNone(hit['ea'])                                     # base was modified afterwards: unknown, honest
        self.assertEqual(hit['skid'], 1)

    def test_find_access_kind_and_range(self):
        r = regs(v0=0x80010100)
        self.assertIsNone(mips.find_access([(0x80000000, self.LW)], 0x80000004, r, 'write', 0x80010104, 4))
        miss = mips.find_access([(0x80000000, self.SW)], 0x80000004, r, 'write', 0x80030000, 4)
        self.assertFalse(miss['confirmed'])
        byte = mips.find_access([(0x80000000, self.SB)], 0x80000004, r, 'write', 0x80010100, 4)   # sb inside a 4-byte watch
        self.assertTrue(byte['confirmed'])


class Assemble(unittest.TestCase):
    def test_known_encodings(self):
        self.assertEqual(mips.assemble_mips('lui t0, 0x13', 0), struct.pack('<I', 0x3C080013))
        self.assertEqual(mips.assemble_mips('ori $t0, $t0, 0x243f', 0), struct.pack('<I', 0x3508243F))
        self.assertEqual(mips.assemble_mips('jr t0', 0), struct.pack('<I', 0x01000008))
        self.assertEqual(mips.assemble_mips('jr $ra', 0), struct.pack('<I', 0x03E00008))      # no delay-slot nop appended
        self.assertEqual(mips.assemble_mips('nop', 0), bytes(4))
        self.assertEqual(mips.assemble_mips('rfe', 0), struct.pack('<I', 0x42000010))

    def test_round_trip_through_the_disassembler(self):
        for text in ('addiu v0, v0, 1', 'sw zero, 4(a0)', 'lw v0, 0x10(sp)', 'sll t0, t1, 2', 'move a0, v0',
                     'lbu a1, 0(a0)', 'sh a1, 2(a0)', 'li v0, 5', 'j 0x80010100', 'jal 0x80020000'):
            word = mips.assemble_mips(text, 0x80010000)
            self.assertEqual(len(word), 4, text)
            row = mips.decode_mips(word, 0x80010000)[0]
            if row['mnemonic'] in ('j', 'jal'):
                self.assertEqual(row['target'], '0x' + text.split()[-1][2:].upper().rjust(8, '0'))
            else:
                self.assertEqual(mips.assemble_mips(row['text'], 0x80010000), word, (text, row['text']))

    def test_branches_use_absolute_targets(self):
        for text in ('beq t0, zero, 0x80010020', 'bne a0, a1, 0x80010000', 'beqz v0, 0x80010010', 'bnez v0, 0x80010010',
                     'blez a0, 0x80010010', 'bgtz a0, 0x80010010', 'bltz a0, 0x80010010', 'bgez a0, 0x80010010', 'b 0x80010004'):
            word = mips.assemble_mips(text, 0x80010000)
            row = mips.decode_mips(word, 0x80010000)[0]
            self.assertEqual(row['target'], '0x' + text.split()[-1][2:].upper(), (text, row))

    def test_errors_are_clear(self):
        with self.assertRaises(AzaharDebugError):
            mips.assemble_mips('beq t0, zero, 0x90000000', 0x80010000)        # out of range
        with self.assertRaises(AzaharDebugError):
            mips.assemble_mips('nop; nop', 0)
        with self.assertRaises(AzaharDebugError):
            mips.assemble_mips('bogus t0', 0)


if __name__ == '__main__':
    unittest.main()
