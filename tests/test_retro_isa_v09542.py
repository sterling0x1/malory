"""Wave-1 CPU disassemblers and verified same-span assemblers (malory_retro_isa, 0.9.5-alpha.42).

The assembler's contract: whatever it returns decodes back to exactly the typed instruction, padded with the CPU's
NOP. These tests round-trip every instruction form of the table CPUs and a seeded sample of 68000 / ARM / Thumb.
"""
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_retro_isa as isa  # noqa: E402


def round_trip(test, cpu, samples, address, flags=None, skip=()):
    checked = 0
    for code in samples:
        got = isa.decode(cpu, code + bytes(8), address, flags)
        if not got or got[1].startswith(('DB', '.word')) or any(s in got[1] for s in skip):
            continue
        size, text = got
        encoded = isa.assemble(cpu, text, address, size, flags)
        back = isa.decode(cpu, encoded + bytes(8), address, flags)
        test.assertLessEqual(back[0], size, (cpu, code.hex(), text))    # shortest equivalent encoding
        test.assertTrue(isa._same(text, back[1], cpu, address), (cpu, code.hex(), text, back[1]))
        checked += 1
    return checked


class TableCpus(unittest.TestCase):
    def setUp(self):
        random.seed(42)

    def rnd(self, k):
        return bytes(random.randrange(256) for _ in range(k))

    def test_6502_official_opcodes(self):
        n = round_trip(self, '6502', [bytes([op]) + self.rnd(2) for op in range(256)
                                      if op not in isa.malory_nes_asm._UNOFFICIAL], 0x8123)
        self.assertEqual(n, 151)

    def test_65816_all_opcodes_in_both_widths(self):
        for flags in ({}, {'m16': True, 'x16': True}, {'m16': True}):
            self.assertEqual(round_trip(self, '65816', [bytes([op]) + self.rnd(3) for op in range(256)],
                                        0x808123, flags), 256)

    def test_65816_widths_and_long_addresses(self):
        self.assertEqual(isa.decode('65816', b'\xA9\xE7\x03', 0x8000, {'m16': True}), (3, 'LDA #$03E7'))
        self.assertEqual(isa.decode('65816', b'\xA9\xE7\x03', 0x8000), (2, 'LDA #$E7'))
        self.assertEqual(isa.assemble('65816', 'STA $7E0010', 0x8000, 4), b'\x8F\x10\x00\x7E')
        self.assertEqual(isa.decode('65816', b'\x54\x7E\x7F', 0)[1], 'MVN $7F,$7E')

    def test_sm83_and_z80_every_form(self):
        sm83 = [bytes([op]) + self.rnd(2) for op in range(256) if op != 0x10] + [bytes([0xCB, op]) for op in range(256)]
        self.assertGreater(round_trip(self, 'sm83', sm83, 0x4123), 490)
        z80 = ([bytes([op]) + self.rnd(3) for op in range(256)] + [bytes([0xCB, op]) for op in range(256)] +
               [bytes([0xED, op]) + self.rnd(2) for op in range(256)] +
               [bytes([p, op]) + self.rnd(2) for p in (0xDD, 0xFD) for op in range(256)] +
               [bytes([p, 0xCB]) + self.rnd(1) + bytes([op]) for p in (0xDD, 0xFD) for op in range(256)])
        self.assertGreater(round_trip(self, 'z80', z80, 0x4123), 800)

    def test_readable_forms(self):
        self.assertEqual(isa.decode('sm83', b'\xE0\x44', 0), (2, 'LDH ($FF44),A'))
        self.assertEqual(isa.decode('sm83', b'\xF8\xFB', 0), (2, 'LD HL,SP-$05'))
        self.assertEqual(isa.decode('z80', b'\xDD\x36\xFB\x63', 0), (4, 'LD (IX-$05),$63'))
        self.assertEqual(isa.decode('z80', b'\xFD\xCB\x02\x46', 0), (4, 'BIT 0,(IY+$02)'))
        self.assertEqual(isa.assemble('z80', 'ld (ix-$05), $63', 0, 4), b'\xDD\x36\xFB\x63')
        self.assertEqual(isa.assemble('sm83', 'JR NZ,$4100', 0x4120, 2), b'\x20\xDE')


class CapstoneCpus(unittest.TestCase):
    def test_68000_sample_including_indexed_and_movem(self):
        random.seed(7)
        samples = [random.randrange(65536).to_bytes(2, 'big') + bytes(random.randrange(256) for _ in range(8))
                   for _ in range(400)]
        samples += [bytes.fromhex(h) + bytes(8) for h in ('9cb4f6a1', '48a15565', '4cd80003', '303bf6a1', '33fc00630' + '0ff0010')]
        self.assertGreater(round_trip(self, '68000', samples, 0x1124, skip=('[', '*', 'invalid')), 300)
        self.assertEqual(isa.assemble('68000', 'move.w #$63, $ff0010.l', 0x200, 8), bytes.fromhex('33fc006300ff0010'))
        self.assertEqual(isa.assemble('68000', 'nop', 0x200, 4), bytes.fromhex('4e714e71'))

    def test_gba_arm_and_thumb_are_armv4t(self):
        self.assertEqual(isa.assemble('arm', 'nop', 0x8000000, 4), bytes.fromhex('0000a0e1'))      # mov r0, r0
        self.assertEqual(isa.assemble('thumb', 'nop', 0x8000000, 4), bytes.fromhex('c046c046'))    # mov r8, r8
        self.assertEqual(isa.assemble('thumb', 'bl #0x8000400', 0x8000000, 4), bytes.fromhex('00f0fef9'))
        self.assertEqual(isa.assemble('arm', 'mov r0, #5', 0x8000000, 4), bytes.fromhex('0500a0e3'))
        for cpu, text in (('arm', 'clz r0, r1'), ('arm', 'blx r3'), ('thumb', 'add.w r0, r0, #300'),
                          ('thumb', 'cbz r0, #0x8000010')):
            with self.assertRaises(isa.IsaError, msg=text):
                isa.assemble(cpu, text, 0x8000000, 4)

    def test_fitting_and_padding(self):
        with self.assertRaisesRegex(isa.IsaError, 'needs 3 bytes'):
            isa.assemble('65816', 'LDA $1234', 0x8000, 2)
        with self.assertRaisesRegex(isa.IsaError, 'cannot fill'):
            isa.assemble('68000', 'nop', 0x200, 3)
        self.assertEqual(isa.assemble('z80', 'INC A', 0, 3), b'\x3C\x00\x00')
        with self.assertRaises(isa.IsaError):
            isa.assemble('sm83', 'LD Q,$01', 0, 2)


if __name__ == '__main__':
    unittest.main()


class Wave2Cpus(unittest.TestCase):
    """0.9.5-alpha.43: N64 VR4300 (MIPS III, big-endian) and DS ARM946E-S (ARMv5TE)."""

    def test_mips_round_trip_and_aliases(self):
        self.assertEqual(isa.assemble('mips', 'sw $t1, 0x300($t0)', 0x80001000, 4), bytes.fromhex('ad090300'))
        self.assertEqual(isa.decode('mips', bytes.fromhex('ad090300'), 0x80001000), (4, 'sw t1, 0x300(t0)'))
        self.assertEqual(isa.assemble('mips', 'beq t0, zero, 0x80001020', 0x80001000, 4), bytes.fromhex('11000007'))
        self.assertEqual(isa.assemble('mips', 'j 0x80001000', 0x80001010, 4), bytes.fromhex('08000400'))
        self.assertEqual(isa.assemble('mips', 'nop', 0x80001000, 8), bytes(8))
        for text in ('addiu t1, t1, 1', 'lui t0, 0xa000', 'ld v0, 0x10(sp)', 'lw v0, -8(sp)', 'jal 0x80002000'):
            encoded = isa.assemble('mips', text, 0x80001000, 4)
            self.assertTrue(isa._same(text, isa.decode('mips', encoded, 0x80001000)[1], 'mips'), text)

    def test_arm9_allows_v5te_and_refuses_v6(self):
        self.assertEqual(isa.assemble('arm9', 'clz r0, r1', 0x2000000, 4), bytes.fromhex('110f6fe1'))
        self.assertEqual(isa.assemble('arm9', 'blx r3', 0x2000000, 4), bytes.fromhex('33ff2fe1'))
        self.assertEqual(isa.assemble('thumb9', 'blx #0x2000400', 0x2000000, 4), bytes.fromhex('00f0fee9'))
        self.assertEqual(isa.assemble('arm9', 'nop', 0x2000000, 4), bytes.fromhex('0000a0e1'))
        for cpu, text in (('arm9', 'rev r0, r1'), ('arm9', 'ldrex r0, [r1]'), ('thumb9', 'add.w r0, r0, #300')):
            with self.assertRaises(isa.IsaError, msg=text):
                isa.assemble(cpu, text, 0x2000000, 4)
        with self.assertRaises(isa.IsaError):
            isa.assemble('arm', 'clz r0, r1', 0x8000000, 4)          # the GBA stays ARMv4T
