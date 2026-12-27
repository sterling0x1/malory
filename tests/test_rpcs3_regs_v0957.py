"""PS3 register layout from RPCS3-style compiled code, the run-time r1 check, formatting and the store cross-check."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from malory_eden_guest import _arm64_assembler  # noqa: E402
from malory_rpcs3_regs import Layout, format_context, r1_ok, register_evidence, store_fixes  # noqa: E402

G, LR, CTR, CIA = 0x40, 0x480, 0x488, 0x494


def x86(text):
    ks = _arm64_assembler()
    engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)
    return bytes(engine.asm(text)[0])


class FakeMap:
    """Compiled pieces as the code map sees them; read_fn serves their bytes."""

    def __init__(self, pieces):
        self.hosts, self.mem, at = [], {}, 0x10000000
        for code in pieces:
            self.hosts.append(at)
            self.mem[at] = code + b'\x90' * 400
            at += 0x1000

    def read(self, _pid, address, size):
        for host, data in self.mem.items():
            if host <= address < host + len(data):
                return data[address - host:address - host + size]
        raise OSError('unmapped')


def pieces():
    out = []
    for n in range(40):                      # every piece touches some GPRs, like PPU LLVM code
        regs = [1, 3, 4, (n % 30) + 2, 31 - (n % 7)]
        body = '; '.join(f'mov rax, qword ptr [rbp + {G + 8 * r}]; mov qword ptr [rbp + {G + 8 * r}], rcx' for r in regs)
        body += f'; movsd xmm0, qword ptr [rbp + {G + 256 + 8 * (n % 32)}]'
        if n % 2:
            body += f'; mov rax, qword ptr [rbp + {LR}]; mov dword ptr [rbp + {CIA}], eax; jmp rax'      # blr
        elif n % 4 == 0:
            body += f'; mov rdx, qword ptr [rbp + {CTR}]; jmp rdx'                                          # bctr
        body += '; mov qword ptr [rbp + 0x8], rax'                                    # a non-register field
        out.append(x86(body))
    return out


class LayoutTest(unittest.TestCase):
    def test_layout_from_compiled_code(self):
        fake = FakeMap(pieces())
        ev = register_evidence(fake, fake.read, 1, cia=CIA)
        self.assertIn(G, ev['gpr'])
        self.assertEqual(ev['gpr'][0], G, ev)
        self.assertEqual(ev['fpr'], G + 256)
        self.assertEqual((ev['lr'], ev['ctr']), (LR, CTR), 'returns (LR) are more common than bctr (CTR)')

    def test_runtime_check_picks_the_offset_where_r1_is_a_stack_address(self):
        ev = {'gpr': [G - 8, G, G + 8], 'fpr': None, 'lr': LR, 'ctr': None, 'detail': 'x'}
        ctx = bytearray(0x600)
        struct.pack_into('<Q', ctx, G + 8, 0xD0012340)                       # r1
        struct.pack_into('<Q', ctx, G + 16, 0x00890000)                      # r2
        struct.pack_into('<Q', ctx, G + 8 * 5, 0xFFFFFFFFFFFFFFFE)           # r5 = -2
        struct.pack_into('<Q', ctx, LR, 0x00012340)
        layout = Layout(ev, CIA)
        self.assertTrue(layout.confirm([bytes(ctx)]))
        self.assertEqual(layout.gpr, G)
        self.assertFalse(r1_ok(bytes(ctx), G + 8))
        regs = dict(format_context(bytes(ctx), layout, pc=0x10404, fixes={3: (0x20000F00, 32, 'from the hit')}))
        self.assertEqual(regs['pc'], '0x00010404 · 66564')
        self.assertEqual(regs['r1 (sp)'], '0xD0012340 · 3489735488')
        self.assertEqual(regs['r3'], '0x????????20000F00 · low 32 bits: 536874752 · from the hit (upper 32 bits unknown)')
        self.assertEqual(regs['r5'], '0xFFFFFFFFFFFFFFFE · 18446744073709551614 (-2)')
        self.assertEqual(regs['lr'], '0x00012340 · 74560')
        self.assertFalse(Layout(ev, CIA).confirm([bytes(0x600)]), 'no stack pointer anywhere: not confirmed')

    def test_store_fixes(self):
        self.assertEqual(store_fixes('stw r4, 8(r3)', 0x20000F08, bytes.fromhex('000003EC')),
                         {3: (0x20000F00, 32, 'from the hit'), 4: (1004, 32, 'stored value')})
        self.assertEqual(store_fixes('stfs f1, 0(r9)', 0x20000000, b'\x3f\x80\x00\x00'),
                         {9: (0x20000000, 32, 'from the hit')}, 'float store: only the address register')
        self.assertEqual(store_fixes('stwu r1, -0x20(r1)', 0xD0001FE0, b'')[1][0], 0xD0002000)
        self.assertEqual(store_fixes('add r3, r4, r5', 0, b''), {})

    def test_known_bits_by_store_width(self):
        """Only the bits a store wrote are proven; a stale snapshot's upper bits are never shown as exact."""
        ev = {'gpr': [G], 'fpr': None, 'lr': None, 'ctr': None, 'detail': 'x'}
        ctx = bytearray(0x600)
        struct.pack_into('<Q', ctx, G + 8, 0xD0012340)
        struct.pack_into('<Q', ctx, G + 8 * 4, 0xDEADBEEF000003EC)        # snapshot: stale, non-zero upper half
        layout = Layout(ev, CIA)
        layout.confirm([bytes(ctx)])
        cases = [('stb r4, 0(r3)', '000000EC', '0x??????????????EC · low 8 bits: 236 · stored value (upper 56 bits unknown)', 1),
                 ('sth r4, 0(r3)', '000003EC', '0x????????????03EC · low 16 bits: 1004 · stored value (upper 48 bits unknown)', 2),
                 ('stw r4, 0(r3)', '000003EC', '0x????????000003EC · low 32 bits: 1004 · stored value (upper 32 bits unknown)', 4),
                 ('std r4, 0(r3)', '12345678000003EC', '0x12345678000003EC · 1311768464867722220 · stored value', 8)]
        for text, written, want, width in cases:
            data = bytes.fromhex(written)[-width:]
            fixes = store_fixes(text, 0x20000F00, data)
            regs = dict(format_context(bytes(ctx), layout, fixes=fixes))
            self.assertEqual(regs['r4'], want, text)
            self.assertNotIn('DEADBEEF', regs['r4'], 'stale upper bits never merged in')
        regs = dict(format_context(bytes(ctx), layout))
        self.assertTrue(regs['r4'].startswith('0xDEADBEEF000003EC'), 'without a hit: the snapshot, unlabelled')


if __name__ == '__main__':
    unittest.main()
