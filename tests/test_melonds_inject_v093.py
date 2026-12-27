"""Unit tests for the live-patch stub encoder and the cave picker (no emulator needed)."""
import sys
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from malory_azahar_gdb import decode_arm  # noqa: E402
from malory_melonds_inject import (SLOT, CavePicker, InjectError, build_stub, sp_usable,  # noqa: E402
                                       split_units, live_write)


def literal_targets(image, base, thumb):
    """Resolve every `ldr rN, [pc, #x]` in the stub to the literal word it loads."""
    out = []
    for row in decode_arm(image, base, thumb):
        text = row['text']
        if text.startswith('ldr r') and '[pc,' in text:
            offset = int(text.split('#')[1].rstrip(']'), 16)
            at = int(row['address'], 16) if isinstance(row['address'], str) else row['address']
            pc = (at + (4 if thumb else 8)) & (~3 if thumb else ~0)
            out.append(int.from_bytes(image[pc + offset - base:pc + offset - base + 4], 'little'))
    return out


class Units(unittest.TestCase):
    def test_alignment_decides_the_width(self):
        self.assertEqual(split_units(0x02000000, bytes.fromhex('0000a0e1')), [(0x02000000, 4, 0xE1A00000)])
        self.assertEqual(split_units(0x02000002, bytes.fromhex('c046')), [(0x02000002, 2, 0x46C0)])
        self.assertEqual([u[:2] for u in split_units(0x02000001, bytes(7))],
                         [(0x02000001, 1), (0x02000002, 2), (0x02000004, 4)])


class Stubs(unittest.TestCase):
    UNITS = split_units(0x0200000C, bytes.fromhex('0000a0e1')) + split_units(0x02000012, bytes.fromhex('c046'))

    def check(self, thumb):
        base, resume, flag = 0x02100000, 0x02000008, 0x02100000 + SLOT - 4
        image = build_stub(base, self.UNITS, resume, flag, thumb)
        self.assertLessEqual(len(image), SLOT - 4)                              # leaves the flag word untouched
        texts = [row['text'] for row in decode_arm(image, base, thumb)]
        self.assertEqual(texts[0], 'push {r0, r1, r2}')
        self.assertEqual(next(t for t in texts if t.startswith('pop')), 'pop {r0, r1, pc}')
        self.assertIn('str r1, [r0]', texts)
        self.assertIn('strh r1, [r0]', texts)
        self.assertIn('str r0, [sp, #8]', texts)
        loads = literal_targets(image, base, thumb)
        self.assertEqual(loads, [0x0200000C, 0xE1A00000, 0x02000012, 0x46C0,
                                 resume | (1 if thumb else 0), flag] + ([1] if thumb else []))
        return image

    def test_arm_stub(self):
        self.check(False)

    def test_thumb_stub(self):
        image = self.check(True)
        self.assertEqual(len(image) % 4, 0)
        self.assertNotIn('movs r1, #1', [row['text'] for row in decode_arm(image, 0x02100000, True)])

    def test_limits(self):
        with self.assertRaises(InjectError):
            build_stub(0x02100000, [], 0x02000000, 0x02100000, False)
        with self.assertRaises(InjectError):
            build_stub(0x02100000, split_units(0x02000000, bytes(40)), 0x02000000, 0x02100000, False)

    def test_stack_pointer_must_be_in_ram(self):
        self.assertTrue(sp_usable(0x03007F00))
        self.assertFalse(sp_usable(0x03007F02))
        self.assertFalse(sp_usable(0))
        self.assertFalse(sp_usable(0x0B000000))
        self.assertFalse(sp_usable(0x03500000))
        self.assertTrue(sp_usable(0x0380FFFC))
        self.assertTrue(sp_usable(0x02FE3F60))   # mirrored main RAM stack used by real games
        self.assertTrue(sp_usable(0x023FFFF0))
        self.assertFalse(sp_usable(0x03000000 - 2))


class Caves(unittest.TestCase):
    def memory(self):
        data = bytearray(b'\x11' * 0x20000)
        data[0x8000:0x8000 + 0x2000] = bytes(0x2000)           # one 8 KiB hole
        return bytes(data)

    def test_slots_are_inside_the_hole_and_never_reused(self):
        picker, seen = CavePicker(), set()
        for _ in range(10):
            at = picker.pick(self.memory(), 0x02000000)
            self.assertTrue(0x02008000 <= at and at + SLOT <= 0x0200A000, hex(at))
            self.assertEqual(at % 16, 0)
            self.assertNotIn(at, seen)
            seen.add(at)

    def test_rejects_overlap_and_exhaustion(self):
        picker = CavePicker()
        with self.assertRaises(InjectError):
            picker.pick(b'\x22' * 0x10000, 0x02000000)           # no zero run at all
        picker = CavePicker()
        with self.assertRaises(InjectError):
            picker.pick(self.memory(), 0x02000000, reject=[(0x02008000, 0x0200A000)])


class ReclaimSafety(unittest.TestCase):
    """A completed store must not erase its stub before the CPU leaves it."""

    def exercise(self, leaves_stub):
        guest, host, block = 0x02000000, 0x100000, 0x200000
        ram = bytearray(0x20000)
        cpu = bytearray(68)
        struct.pack_into('<I', cpu, 13 * 4, 0x03007F00)
        struct.pack_into('<I', cpu, 15 * 4, 0x02001004)
        struct.pack_into('<I', cpu, 16 * 4, 0x1F)

        def read(_pid, address, length):
            if host <= address and address + length <= host + len(ram):
                return bytes(ram[address - host:address - host + length])
            if block <= address and address + length <= block + len(cpu):
                return bytes(cpu[address - block:address - block + length])
            raise AssertionError('unexpected memory read')

        def write(_pid, address, data):
            if host <= address and address + len(data) <= host + len(ram):
                ram[address - host:address - host + len(data)] = data
            elif block <= address and address + len(data) <= block + len(cpu):
                cpu[address - block:address - block + len(data)] = data
            else:
                raise AssertionError('unexpected memory write')

        class Parked:
            released = False

            def read(self, address, length):
                return read(777, address, length)

            def write(self, address, data):
                write(777, address, data)

            def release(self):
                if self.released:
                    return
                self.released = True
                cave = struct.unpack_from('<I', cpu, 60)[0] - 4
                write(777, host + (cave - guest) + SLOT - 4, (1).to_bytes(4, 'little'))
                if leaves_stub:
                    struct.pack_into('<I', cpu, 60, 0x02001004)

        class FakeBoundary:
            def __init__(self, *args, **kwargs):
                pass

            def run(self, action):
                return action(Parked())

        with patch('malory_melonds_inject.Boundary', FakeBoundary):
            result = live_write(777, block, (guest, host, len(ram)), CavePicker(),
                                [(0x02001000, bytes.fromhex('0000a0e1'))],
                                read_fn=read, write_fn=write, timeout=0.02)
        return result, ram

    def test_reclaims_only_after_return(self):
        result, ram = self.exercise(True)
        self.assertTrue(result['done'])
        self.assertTrue(result['reclaimed'])
        self.assertEqual(ram, bytearray(len(ram)))

    def test_keeps_stub_when_return_is_unobserved(self):
        result, ram = self.exercise(False)
        self.assertTrue(result['done'])
        self.assertFalse(result['reclaimed'])
        self.assertIn('not observed', result['cleanup_note'])
        self.assertNotEqual(ram, bytearray(len(ram)))


if __name__ == '__main__':
    unittest.main()
