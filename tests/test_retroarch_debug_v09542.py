"""RetroArch Debug (0.9.5-alpha.42): writer verification per CPU, and code writes that never land under the PC.

Lab results against the real cores (watch → verified writer, live NOP stops the game's counter, restore, saved patch
re-apply) are recorded in the changelog; these tests pin the logic offline.
"""
import asyncio
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_retroarch_debug as rd  # noqa: E402


class FlatMemory:
    """Guest address == host address over one bytearray."""

    def __init__(self, size=0x10000):
        self.data = bytearray(size)

    def readable(self, address, size, write=False):
        return 0 <= address and address + size <= len(self.data)

    def read(self, address, size):
        return bytes(self.data[address:address + size])

    def u64(self, address):
        return int.from_bytes(self.read(address, 8), 'little')


def profile(cls, memory, **attrs):
    p = cls.__new__(cls)
    p.host_of = lambda m, a: a if memory.readable(a, 1) else None
    for k, v in attrs.items():
        setattr(p, k, v)
    return p


class Writers(unittest.TestCase):
    def test_z80_and_sm83_destinations(self):
        regs = {'BC': 0xFF44, 'DE': 0xC200, 'HL': 0xC010, 'SP': 0xDFF0, 'IX': 0xC000, 'IY': 0xD000}
        self.assertEqual(rd.z80_writes('INC (IY+$10)', regs), [(0xD010, 1)])
        self.assertEqual(rd.z80_writes('LD (IX-$02),A', regs), [(0xBFFE, 1)])
        self.assertEqual(rd.z80_writes('LD ($C123),HL', regs), [(0xC123, 2)])
        self.assertEqual(rd.z80_writes('LD (HL),$05', regs), [(0xC010, 1)])
        self.assertEqual(rd.z80_writes('PUSH BC', regs), [(0xDFF0, 2)])
        self.assertEqual(rd.z80_writes('LD A,(HL)', regs), [])              # a read, not a write
        self.assertIn((0xC010, 1), rd.z80_writes('LD (HL+),A', regs))

    def test_65816_writer_uses_db_and_index(self):
        mem = FlatMemory(0x1000000)
        mem.data[0x00801E:0x008021] = b'\x9D\x10\x00'                  # STA $0010,X at $00:801E
        p = profile(rd.Snes9x, mem)
        regs = {'A': 1, 'X': 0x20, 'Y': 0, 'S': 0x1FF, 'D': 0, 'DB': 0x7E, 'P': 0x30, 'PB': 0, 'PC': 0x8021}
        flags = {'m16': False, 'x16': False}
        self.assertEqual(p.writer(mem, regs, 0x008021, flags, 0x7E0030, 1)[2], 'STA $0010,X')
        self.assertIsNone(p.writer(mem, regs, 0x008021, flags, 0x7E0031, 1))   # 8-bit store: next byte untouched
        self.assertIsNotNone(p.writer(mem, regs, 0x008021, {'m16': True, 'x16': False}, 0x7E0031, 1))

    def test_68000_destination_modes(self):
        p = profile(rd.GenesisPlusGx, FlatMemory())
        regs = {**{f'D{i}': 0 for i in range(8)}, **{f'A{i}': 0 for i in range(8)}, 'A0': 0xFF0010, 'D1': 4}
        self.assertEqual(p._targets('$ff0010.l', regs, 2), [0xFF0010])
        self.assertEqual(p._targets('(a0)+', regs, 2), [0xFF0010, 0xFF000E])     # captured after the increment
        self.assertEqual(p._targets('-$4(a0)', regs, 2), [0xFF000C])
        self.assertEqual(p._targets('$2(a0, d1.w)', regs, 2), [0xFF0016])

    def test_6502_indirect_y_reads_the_zero_page_pointer(self):
        mem = FlatMemory()
        mem.data[0xC000:0xC002] = b'\x91\x20'                          # STA ($20),Y
        mem.data[0x20:0x22] = b'\x00\x03'                              # pointer $0300
        p = profile(rd.Mesen, mem)
        regs = {'PC': 0xC002, 'SP': 0xFD, 'A': 0, 'X': 0, 'Y': 0x10, 'PS': 0}
        self.assertEqual(p.writer(mem, regs, 0xC002, {}, 0x0310, 1)[2], 'STA ($20),Y')
        self.assertIsNone(p.writer(mem, regs, 0xC002, {}, 0x0311, 1))

    def test_arm_store_with_offset_and_thumb(self):
        mem = FlatMemory(0x10000)
        mem.data[0x1000:0x1004] = bytes.fromhex('043080e5')            # str r3, [r0, #4] at 0x1000
        mem.data[0x2000:0x2002] = bytes.fromhex('4380')                # strh r3, [r0, #2] (Thumb) at 0x2000
        p = profile(rd.Mgba, mem)
        regs = {**{f'r{i}': 0 for i in range(13)}, 'sp': 0, 'lr': 0, 'pc': 0, 'r0': 0x3000000}
        self.assertEqual(p.writer(mem, regs, 0x1008, {'cpu': 'arm'}, 0x3000004, 4)[0], 0x1000)
        self.assertIsNone(p.writer(mem, regs, 0x1008, {'cpu': 'arm'}, 0x3000010, 4))
        self.assertEqual(p.writer(mem, regs, 0x2004, {'cpu': 'thumb'}, 0x3000002, 2)[0], 0x2000)


class FakeBridge:
    def __init__(self):
        self.calls = []

    async def request(self, action, args):
        self.calls.append(action)
        return {'ok': True, 'result': {} if action == 'debug_state' else True}


class SafeWrite(unittest.TestCase):
    def test_retries_until_the_pc_is_outside_the_changed_bytes(self):
        dbg = rd.RetroDebug(None, FakeBridge(), asyncio.Lock(), '/tmp')
        dbg.session = type('B', (), {'pid': 1, 'start': '1'})()
        pcs = iter([0x102, 0x104, 0x100])                 # inside, inside, then at the first byte (safe)
        written = []

        def attempt(address, expect, new, *_pinned):
            pc = next(pcs)
            if address < pc < address + len(new):
                return False
            written.append(pc)
            return True
        dbg._write_if_outside = attempt
        dbg._unlock_calls = lambda address, size, *_pinned: []   # no recompiler to unlock (alpha.44 hook)
        rd.random.uniform = lambda a, b: 0
        asyncio.run(dbg._safe_write(0x100, b'\0' * 6, b'\1' * 6))
        self.assertEqual(written, [0x100])
        calls = dbg.bridge.calls
        self.assertEqual(calls.count('debug_pause'), 3)
        self.assertEqual(calls.count('debug_continue'), 3)
        self.assertEqual(calls[-1], 'debug_detach')       # attached for the write, let go after it


if __name__ == '__main__':
    unittest.main()
