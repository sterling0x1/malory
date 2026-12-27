"""Keystone-powered single-instruction AArch64 editor tests (offline)."""
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from malory_eden_guest import (
    GuestDebuggerError, _arm64_assembler, _assemble_arm64_patch, _decode_arm64,
)
from malory_eden_native_arm64 import _instruction_word


class FullArm64AssemblerTests(unittest.TestCase):
    def test_offline_engine_is_bundled(self):
        assembler = _arm64_assembler()
        self.assertIn('_malory_bundled_keystone', assembler.__name__)

    def test_wide_instruction_families(self):
        expected = {
            'nop': '1f2003d5',
            'ret': 'c0035fd6',
            'add x0, x0, #1': '00040091',
            'mov x21, x1': 'f50301aa',
            'mul x0, x1, x2': '207c029b',
            'str x21, [x19, #0x18]': '750e00f9',
            'fmov s0, #1.0': '00102e1e',
            'msr tpidr_el0, x1': '41d01bd5',
        }
        for source, machine in expected.items():
            with self.subTest(source=source):
                payload = _assemble_arm64_patch('asm', source, 0x1000)
                self.assertEqual(payload.hex(), machine)
                self.assertEqual(len(payload), 4)

    def test_pc_relative_instructions_use_actual_guest_address(self):
        cases = (
            ('b 0x822DF128', 0x822DF120, '02000014'),
            ('b.eq 0x1010', 0x1000, '80000054'),
            ('tbz x1, #3, 0x2000', 0x1000, '01801836'),
            ('adr x0, 0x1010', 0x1000, '80000010'),
            ('adrp x0, 0x2000', 0x1000, '000000b0'),
        )
        for asm, address, machine in cases:
            with self.subTest(asm=asm):
                self.assertEqual(_assemble_arm64_patch('asm', asm, address).hex(), machine)

    def test_rejects_truncated_pc_relative_offsets(self):
        for instruction in ('b 0x9000000', 'b.eq 0x9000000',
                            'ldr x0, 0x9000000', 'b 0x100000000000'):
            with self.subTest(instruction=instruction):
                with self.assertRaisesRegex(GuestDebuggerError, 'out of range|truncated'):
                    _assemble_arm64_patch('asm', instruction, 0x1000)

    def test_rejects_multiple_instructions_and_invalid_syntax(self):
        for instruction in ('nop; ret', 'nop\nret', '.word 0xD503201F',
                            'label: nop', 'fake x0, x1'):
            with self.subTest(instruction=instruction):
                with self.assertRaises(GuestDebuggerError):
                    _assemble_arm64_patch('asm', instruction, 0x1000)

    def test_hex_word_and_native_cheat_use_same_encoder(self):
        self.assertEqual(_assemble_arm64_patch('hex', 'D503201F', 0x1000),
                         bytes.fromhex('1f2003d5'))
        self.assertEqual(_instruction_word('add x0, x0, #1', 0x1000), 0x91000400)
        self.assertEqual(_instruction_word('D503201F', 0x1000), 0xD503201F)
        self.assertEqual(_instruction_word('b 0x1008', 0x1000), 0x14000002)

    def test_assembled_opcode_disassembles(self):
        instruction = _assemble_arm64_patch('asm', 'sub x0, x0, #5', 0x80010000)
        decoded, engine = _decode_arm64(instruction, 0x80010000)
        self.assertIn('Capstone', engine)
        self.assertEqual(decoded[0]['mnemonic'], 'sub x0, x0, #5')


if __name__ == '__main__':
    unittest.main()
