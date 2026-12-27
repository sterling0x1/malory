"""0.9.4-alpha.60: PS1 watch attribution when the access is in a branch delay slot.

DuckStation stops after the accessing instruction and reports the NEXT instruction's PC (g_state.pc). In a delay
slot that is the branch target, so pc-4 is unrelated code. Sterling's Deck stops were exactly that shape: 0x8003A06C
(the head of a script interpreter loop: lw a1,(s5) ... srl a3,a1,0x16 / andi a3,a3,0x3fc = jump-table index) and
0x80039F4C (the first instruction of a function, right after another one's jr ra / nop).

These tests run real MIPS code on a small R3000 executor with that stop rule, then attribute the stop from RAM and
the registers only, as Malory does on the Deck. Not a DuckStation run: the stop rule is taken from its source.
"""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from malory_ps1_debug import attribute_stop, transfers_to  # noqa: E402

RAM = 0x200000
ZERO, AT, V0, V1, A0, A1, A2, A3 = 0, 1, 2, 3, 4, 5, 6, 7
S0, S3, S4, S5, S6, SP, FP, RA = 16, 19, 20, 21, 22, 29, 30, 31


# ------------------------------------------------------------------ encoders (MIPS I)
def i_type(op, rs, rt, imm):
    return (op << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def r_type(rs, rt, rd, sh, funct):
    return (rs << 21) | (rt << 16) | (rd << 11) | (sh << 6) | funct


def lw(rt, off, rs): return i_type(0x23, rs, rt, off)
def sw(rt, off, rs): return i_type(0x2B, rs, rt, off)
def sb(rt, off, rs): return i_type(0x28, rs, rt, off)
def sh(rt, off, rs): return i_type(0x29, rs, rt, off)
def addiu(rt, rs, imm): return i_type(9, rs, rt, imm)
def lui(rt, imm): return i_type(0xF, 0, rt, imm)
def ori(rt, rs, imm): return i_type(0xD, rs, rt, imm)
def andi(rt, rs, imm): return i_type(0xC, rs, rt, imm)
def srl(rd, rt, sa): return r_type(0, rt, rd, sa, 2)
def addu(rd, rs, rt): return r_type(rs, rt, rd, 0, 0x21)
def jr(rs): return r_type(rs, 0, 0, 0, 8)
def jalr(rs, rd=RA): return r_type(rs, 0, rd, 0, 9)
def j(target): return (2 << 26) | ((target >> 2) & 0x3FFFFFF)
def jal(target): return (3 << 26) | ((target >> 2) & 0x3FFFFFF)
def beq(rs, rt, at, target): return i_type(4, rs, rt, (target - at - 4) >> 2)
def bne(rs, rt, at, target): return i_type(5, rs, rt, (target - at - 4) >> 2)
NOP = 0


def s16(v):
    return v - 0x10000 if v & 0x8000 else v


class Stop(Exception):
    pass


class R3000:
    """MIPS I subset with delay slots. A watched access stops AFTER its instruction; the reported PC is the next
    instruction to execute (DuckStation's g_state.pc after FetchInstruction), so a delay-slot access reports the
    branch target."""

    def __init__(self):
        self.ram = bytearray(RAM)
        self.r = [0] * 32
        self.watch = None             # (lo, hi, 'write' | 'read')
        self.stop = None

    def put(self, address, *words):
        for i, w in enumerate(words):
            o = (address & 0x1FFFFF) + 4 * i
            self.ram[o:o + 4] = struct.pack('<I', w)

    def word(self, address):
        o = address & 0x1FFFFF
        return struct.unpack('<I', self.ram[o:o + 4])[0]

    def _access(self, ea, width, kind):
        if self.watch and kind == self.watch[2] and ea <= self.watch[1] and self.watch[0] <= ea + width - 1:
            self.stop = ea

    def setr(self, n, v):
        if n:
            self.r[n] = v & 0xFFFFFFFF

    def run(self, pc, limit=500, until=None):
        npc = pc + 4
        while limit:
            if until is not None and pc == until:
                return pc
            limit -= 1
            w = self.word(pc)
            op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
            rd, imm, funct = (w >> 11) & 31, w & 0xFFFF, w & 0x3F
            new = npc + 4
            ea = (self.r[rs] + s16(imm)) & 0xFFFFFFFF
            o = ea & 0x1FFFFF
            if w == 0:
                pass
            elif op == 0 and funct == 0x21:
                self.setr(rd, self.r[rs] + self.r[rt])
            elif op == 0 and funct == 2:
                self.setr(rd, self.r[rt] >> ((w >> 6) & 31))
            elif op == 0 and funct == 8:
                new = self.r[rs]
            elif op == 0 and funct == 9:
                new = self.r[rs]
                self.setr(rd, pc + 8)
            elif op == 2:
                new = (npc & 0xF0000000) | ((w & 0x3FFFFFF) << 2)
            elif op == 3:
                new = (npc & 0xF0000000) | ((w & 0x3FFFFFF) << 2)
                self.setr(RA, pc + 8)
            elif op == 4:
                if self.r[rs] == self.r[rt]:
                    new = (npc + (s16(imm) << 2)) & 0xFFFFFFFF
            elif op == 5:
                if self.r[rs] != self.r[rt]:
                    new = (npc + (s16(imm) << 2)) & 0xFFFFFFFF
            elif op == 9:
                self.setr(rt, self.r[rs] + s16(imm))
            elif op == 0xC:
                self.setr(rt, self.r[rs] & imm)
            elif op == 0xD:
                self.setr(rt, self.r[rs] | imm)
            elif op == 0xF:
                self.setr(rt, imm << 16)
            elif op == 0x23:
                self._access(ea, 4, 'read')
                self.setr(rt, struct.unpack('<I', self.ram[o:o + 4])[0])
            elif op == 0x2B:
                self._access(ea, 4, 'write')
                self.ram[o:o + 4] = struct.pack('<I', self.r[rt])
            elif op == 0x29:
                self._access(ea, 2, 'write')
                self.ram[o:o + 2] = struct.pack('<H', self.r[rt] & 0xFFFF)
            elif op == 0x28:
                self._access(ea, 1, 'write')
                self.ram[o] = self.r[rt] & 0xFF
            else:
                raise AssertionError(f'unsupported 0x{w:08X} at 0x{pc:08X}')
            pc, npc = npc, new
            if self.stop is not None:
                return pc                       # the NEXT instruction (branch target after a delay slot)
        raise AssertionError('no watch stop')

    def regs(self, pc):
        out = {f'r{i}': v for i, v in enumerate(self.r)}
        out['pc'] = pc
        return out


LOOP = 0x8003A06C
FLAG = 0x800AD689            # the byte Sterling watched


def script_vm(m, handlers):
    """The Deck's 0x8003A05C.. loop: fetch a script word, index a jump table, jump to the handler. Each handler
    stores something and jumps back to LOOP with that store in the delay slot."""
    m.put(0x8003A05C, lw(S3, 0x14, S0), lw(S4, 0x10, S0), lw(S3, 0x18, S3), lw(S4, 0x18, S4),
          lw(A1, 0, S5), addiu(S5, S5, 4), sw(S5, 0xC0, S0), lw(A0, 0x5C, FP),
          srl(A3, A1, 0x16), andi(A3, A3, 0x3FC), lui(AT, 0x8006), addu(AT, AT, A3), lw(AT, 0, AT), NOP,
          jr(AT), NOP)
    for n, (address, words) in enumerate(handlers):
        m.put(address, *words)
        m.put(0x80060000 + 4 * n, address)                    # jump table entry n
    m.r[S0], m.r[FP], m.r[S5] = 0x80100000, 0x80100100, 0x80110000


class DelaySlot(unittest.TestCase):
    def attribute(self, m, pc, lo, width=1, mode='write'):
        return attribute_stop(bytes(m.ram), pc, m.regs(pc), mode, lo, lo + width - 1, m.stop)

    def test_script_handler_store_in_the_delay_slot_of_the_jump_back(self):
        m = R3000()
        handler = 0x80041230
        script_vm(m, [(0x80041200, [addiu(V1, ZERO, 7), j(LOOP), NOP]),
                      (handler, [lui(V0, 0x800A), ori(V0, V0, 0xD689), addiu(V1, ZERO, 0x63), j(LOOP), sb(V1, 0, V0)])])
        m.put(0x80110000, 1 << 24)                            # the script says: handler 1
        m.watch = (0x800AD688, 0x800AD68B, 'write')           # Malory arms the aligned word
        pc = m.run(LOOP)
        self.assertEqual(pc, LOOP)                            # what the Deck showed: 0x8003A06C, pc-4 a load
        out = self.attribute(m, pc, FLAG)
        self.assertEqual(out['access']['address'], f'0x{handler + 16:08X}')
        self.assertTrue(out['access']['confirmed'])
        self.assertEqual(out['access']['text'], 'sb v1, (v0)')
        self.assertTrue(out['access']['value_checked'])
        self.assertIn('delay slot of j 0x8003a06c', out['access']['note'])
        self.assertIs(out['relevant'], True)

    def test_function_entry_after_jal_with_store_in_the_delay_slot(self):
        m = R3000()
        func = 0x80039F4C
        m.put(0x80039F3C, addu(V0, V0, A0), lw(V0, 0x40, V0), jr(RA), NOP)   # the previous function's end
        m.put(func, addiu(V0, A0, -0x87C), NOP, jr(RA), NOP)
        caller = 0x80050000
        m.put(caller, lui(V0, 0x800A), ori(V0, V0, 0xD688), addiu(A0, ZERO, 0x140), jal(func), sw(A0, 0, V0), NOP)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(caller)
        self.assertEqual(pc, func)
        out = self.attribute(m, pc, FLAG)
        self.assertEqual(out['access']['address'], f'0x{caller + 16:08X}')
        self.assertTrue(out['access']['confirmed'])
        self.assertIn('jal', out['access']['note'])

    def test_return_with_store_in_the_delay_slot_of_jr_ra(self):
        m = R3000()
        setter, other = 0x80045000, 0x80046000
        m.put(setter, lui(V0, 0x800A), ori(V0, V0, 0xD689), jr(RA), sb(A0, 0, V0))
        m.put(other, jr(RA), sb(A0, 0, A1))                   # same shape, other base register: does not fit
        m.put(0x80050000, addiu(A0, ZERO, 0x55), jal(setter), NOP, addiu(V1, ZERO, 1), NOP)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(0x80050000)
        self.assertEqual(pc, 0x8005000C)
        out = self.attribute(m, pc, FLAG)
        self.assertEqual(out['access']['address'], f'0x{setter + 12:08X}')
        self.assertTrue(out['access']['confirmed'])

    def test_straight_line_store_is_still_pc_minus_4(self):
        m = R3000()
        m.put(0x80050000, lui(V0, 0x800B), addiu(V1, ZERO, 9), sb(V1, -0x2977, V0), NOP, NOP)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(0x80050000)
        out = self.attribute(m, pc, FLAG)
        self.assertEqual(out['access']['address'], '0x80050008')
        self.assertEqual(out['access']['skid'], 0)
        self.assertTrue(out['access']['confirmed'])

    def test_neighbouring_byte_in_a_delay_slot_is_proven_irrelevant(self):
        m = R3000()
        script_vm(m, [(0x80041200, [lui(V0, 0x800A), ori(V0, V0, 0xD688), j(LOOP), sb(V1, 0, V0)])])
        m.put(0x80110000, 0)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(LOOP)
        out = self.attribute(m, pc, FLAG)                     # watched 0x800AD689, it wrote 0x800AD688
        self.assertEqual(out['access']['address'], '0x8004120C')
        self.assertIs(out['relevant'], False)

    def test_a_branch_whose_condition_is_false_is_not_a_candidate(self):
        m = R3000()
        script_vm(m, [(0x80041200, [lui(V0, 0x800A), ori(V0, V0, 0xD689), j(LOOP), sb(V1, 0, V0)])])
        m.put(0x80042000, bne(V0, V0, 0x80042000, LOOP), sb(V1, 0, V0))   # same store, never jumps
        m.put(0x80110000, 0)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(LOOP)
        out = self.attribute(m, pc, FLAG)
        self.assertTrue(out['access']['confirmed'])
        self.assertEqual(out['access']['address'], '0x8004120C')

    def test_identical_handlers_are_listed_not_guessed(self):
        m = R3000()
        body = [lui(V0, 0x800A), ori(V0, V0, 0xD689), addiu(V1, ZERO, 3), j(LOOP), sb(V1, 0, V0)]
        script_vm(m, [(0x80041200, body), (0x80041300, body)])
        m.put(0x80110000, 1 << 24)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(LOOP)
        out = self.attribute(m, pc, FLAG)
        self.assertFalse(out['access']['confirmed'])
        self.assertEqual({c['address'] for c in out['candidates']}, {'0x80041210', '0x80041310'})

    def test_stored_value_must_match_memory(self):
        m = R3000()
        script_vm(m, [(0x80041200, [lui(V0, 0x800A), ori(V0, V0, 0xD689), addiu(V1, ZERO, 3), j(LOOP),
                                    sb(V1, 0, V0)])])
        m.put(0x80042000, j(LOOP), sb(A0, 0, V0))             # same address, different value register
        m.put(0x80110000, 0)
        m.r[A0] = 0x44
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        pc = m.run(LOOP)
        out = self.attribute(m, pc, FLAG)
        self.assertTrue(out['access']['confirmed'])
        self.assertEqual(out['access']['address'], '0x80041210')

    def test_block_granular_stop_store_before_the_jump(self):
        # If DuckStation only stopped at the next block (the store earlier in the handler, a nop in the delay
        # slot), the store is still found, as a likely writer rather than a proven one.
        m = R3000()
        handler = 0x80041200
        script_vm(m, [(handler, [lui(V0, 0x800A), ori(V0, V0, 0xD689), addiu(V1, ZERO, 5), sb(V1, 0, V0),
                                 addiu(A2, ZERO, 1), j(LOOP), NOP])])
        m.put(0x80110000, 0)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        stop = m.run(LOOP)
        self.assertEqual(stop, handler + 16)                  # precise stop: right after the sb
        m.watch, data = None, m.stop
        m.stop = None
        pc = m.run(stop, until=LOOP)                          # a block-granular stop would report the loop head
        out = attribute_stop(bytes(m.ram), pc, m.regs(pc), 'write', FLAG, FLAG, data)
        self.assertEqual(out['access']['address'], f'0x{handler + 12:08X}')
        self.assertFalse(out['access']['confirmed'])
        self.assertIn('likely', out['access']['note'])
        self.assertEqual(out['search']['transfers'], 1)
        self.assertIn('j 0x8003a06c', out['search']['sample'][0])

    def test_base_register_rewritten_after_the_store_is_not_guessed(self):
        m = R3000()
        handler = 0x80041200
        script_vm(m, [(handler, [lui(V0, 0x800A), ori(V0, V0, 0xD689), sb(V1, 0, V0), addiu(V0, ZERO, 0),
                                 j(LOOP), NOP])])
        m.put(0x80110000, 0)
        m.watch = (0x800AD688, 0x800AD68B, 'write')
        stop = m.run(LOOP)
        m.watch, data, m.stop = None, m.stop, None
        pc = m.run(stop, until=LOOP)
        out = attribute_stop(bytes(m.ram), pc, m.regs(pc), 'write', FLAG, FLAG, data)
        self.assertIsNone(out['access'])                      # v0 was overwritten: no way to know, so no claim
        self.assertEqual(out['search']['transfers'], 1)

    def test_ram_is_read_in_pieces_the_reader_accepts(self):
        # alpha.61 on the Deck: "RAM GDB windows only" - DuckStation's reader (process_vm_readv) takes at most 1 MiB
        # per call and the 2 MiB request was refused, so only a small window was searched.
        from malory_ps1_debug import Ps1Debugger
        m = R3000()
        m.put(0x80180000, 0x12345678)

        def peek(address, length):
            if length > 0x100000:
                return None
            o = address & 0x1FFFFF
            return bytes(m.ram[o:o + length])
        dbg = Ps1Debugger(peek=peek)
        image = dbg._ram_image(LOOP)
        self.assertFalse(dbg._ram_partial)
        self.assertEqual(image, bytes(m.ram))

    def test_nothing_fits(self):
        m = R3000()
        regs = {f'r{i}': 0 for i in range(32)}
        out = attribute_stop(bytes(m.ram), LOOP, dict(regs, pc=LOOP), 'write', FLAG, FLAG, FLAG)
        self.assertIsNone(out['access'])

    def test_native_transfer_search_takes_milliseconds(self):
        import time
        m = R3000()
        for at in range(0x80010000, 0x801F0000, 0x40):          # a RAM full of jr ra / sb pairs
            m.put(at, jr(RA), sb(V1, 0, V0))
        regs = {f'r{i}': 0 for i in range(32)}
        regs['r31'] = LOOP
        started = time.monotonic()
        found = transfers_to(bytes(m.ram), 0x80000000, LOOP, regs, 2)
        self.assertGreater(len(found), 1000)
        self.assertLess(time.monotonic() - started, 0.25)


if __name__ == '__main__':
    unittest.main()
