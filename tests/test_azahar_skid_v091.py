"""v0.9.1-alpha.3: JIT skid correction. Azahar (CPU JIT on) reports a PC a few
instructions after the load/store that hit; locate_access walks back to it."""
import sys, os, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_azahar_gdb import decode_arm, assemble_arm, locate_access, AzaharDebugger

BASE = 0x00100000
DATA = 0x0832A1C4


def code(lines, start=BASE, thumb=False):
    out, at = b'', start
    for text in lines:
        raw = assemble_arm(text, at, thumb)
        out += raw
        at += len(raw)
    return decode_arm(out, start, thumb)


REGS = {f'r{i}': 0 for i in range(13)}
REGS.update({'r0': DATA, 'r1': 0xFFFF, 'r4': 0x08001000, 'r5': 10, 'sp': 0x0FFFFE80, 'lr': 0x00100800, 'pc': 0, 'cpsr': 0x10})
MONEY = ['ldr r1, [r0]', 'sub r1, r1, r5', 'str r1, [r0]', 'ldr r2, [r4]', 'add r3, r2, #1']


class Skid(unittest.TestCase):
    def test_write_watch_reported_on_following_ldr(self):
        rows = code(MONEY)
        pc = int(rows[3]['address'], 16)  # the user saw the next ldr
        hit = locate_access(rows[:4], pc, REGS, 'write', DATA, 4)
        self.assertEqual(hit['text'], 'str r1, [r0]')
        self.assertTrue(hit['confirmed'])
        self.assertEqual(hit['skid'], 1)

    def test_read_watch_reported_on_str(self):
        rows = code(MONEY)
        pc = int(rows[2]['address'], 16)  # the user saw str with sub and ldr before it
        hit = locate_access(rows[:3], pc, REGS, 'read', DATA, 4)
        self.assertEqual(hit['text'], 'ldr r1, [r0]')
        self.assertTrue(hit['confirmed'])
        self.assertEqual(hit['address'], f'0x{BASE:08X}')

    def test_offset_and_register_forms(self):
        rows = code(['mov r6, #4', 'ldr r1, [r4, #0x10]', 'str r1, [r0, r6, lsl #1]', 'nop'])
        regs = dict(REGS, r0=DATA - 8, r6=4)
        hit = locate_access(rows, int(rows[3]['address'], 16), regs, 'write', DATA, 4)
        self.assertTrue(hit['confirmed'], hit)
        regs2 = dict(REGS, r4=DATA - 0x10)
        hit = locate_access(rows, int(rows[3]['address'], 16), regs2, 'read', DATA, 4)
        self.assertEqual(hit['text'], 'ldr r1, [r4, #0x10]')
        self.assertTrue(hit['confirmed'])

    def test_stops_at_block_start(self):
        rows = code(['str r1, [r0]', 'b #0x100100', 'ldr r2, [r4]', 'nop'])
        hit = locate_access(rows, int(rows[3]['address'], 16), dict(REGS, r4=0x09000000), 'write', DATA, 4)
        self.assertIsNone(hit, 'the str before the branch belongs to another block')

    def test_clobbered_base_is_likely_not_confirmed(self):
        rows = code(['str r1, [r0]', 'mov r0, #0', 'nop'])
        hit = locate_access(rows, int(rows[2]['address'], 16), dict(REGS, r0=0), 'write', DATA, 4)
        self.assertEqual(hit['text'], 'str r1, [r0]')
        self.assertFalse(hit['confirmed'])

    def test_wrong_address_rejected_when_another_matches(self):
        rows = code(['str r1, [r0]', 'str r2, [r4]', 'nop'])
        hit = locate_access(rows, int(rows[2]['address'], 16), REGS, 'write', DATA, 4)
        self.assertEqual(hit['text'], 'str r1, [r0]', 'skips the store to r4 (elsewhere)')

    def test_accurate_pc_points_at_the_instruction(self):
        rows = code(MONEY)
        hit = locate_access(rows[:3], int(rows[2]['address'], 16), REGS, 'write', DATA, 4)
        self.assertEqual((hit['text'], hit['skid']), ('str r1, [r0]', 0))

    def test_thumb(self):
        rows = code(['ldr r1, [r0]', 'subs r1, r1, r5', 'str r1, [r0]', 'adds r2, #1'], thumb=True)
        hit = locate_access(rows, int(rows[3]['address'], 16), REGS, 'write', DATA, 4, thumb=True)
        self.assertEqual(hit['text'], 'str r1, [r0]')
        self.assertTrue(hit['confirmed'])

    def test_debugger_hit_record_carries_access(self):
        rows_bytes = b''.join(bytes.fromhex(r['bytes']) for r in code(MONEY))
        d = AzaharDebugger()
        d._read_code = lambda addr, n: rows_bytes[addr - BASE: addr - BASE + n] if addr >= BASE else b'\0' * (BASE - addr) + rows_bytes[:n - (BASE - addr)]
        pc = BASE + 12
        d._read_registers = lambda: dict(REGS, pc=pc)
        d._trace = {'state': 'armed', 'mode': 'write', 'address': f'0x{DATA:08X}', 'length': 4, 'by_pc': {}, 'total': 0}
        record = d._hit_record({'mode': 'watch', 'address': DATA})
        self.assertEqual(record['pc'], f'0x{pc:08X}')
        self.assertEqual(record['access']['address'], f'0x{BASE + 8:08X}')
        self.assertTrue(record['access']['confirmed'])


if __name__ == '__main__':
    unittest.main()


class PatchCheat(unittest.TestCase):
    """v0.9.1-alpha.4: Code patch → guarded Gateway cheat (Eden .rpatch-style verify)."""

    class Mem:
        def __init__(self, data): self.data, self.writes = dict(data), []
        def read(self, a, w): return int.from_bytes(bytes(self.data.get(a + i, 0) for i in range(w)), 'little')
        def write(self, a, w, v):
            self.writes.append((a, w, v))
            for i in range(w): self.data[a + i] = (v >> (8 * i)) & 0xFF

    def _mem(self, address, raw):
        return self.Mem({address + i: b for i, b in enumerate(raw)})

    def test_arm_patch_applies_only_over_original(self):
        from malory_azahar_gdb import patch_gateway
        from malory_azahar_cheats import parse_code, execute
        orig, new = assemble_arm('sub r1, r1, r5', BASE), assemble_arm('mov r1, #0xff00', BASE)
        lines = parse_code(patch_gateway(BASE + 8, orig, new))
        mem = self._mem(BASE + 8, orig)
        execute(lines, mem)
        self.assertEqual(mem.read(BASE + 8, 4), int.from_bytes(new, 'little'))
        execute(lines, mem)
        self.assertEqual(len(mem.writes), 1, 'not rewritten once patched')
        other = self._mem(BASE + 8, b'\x00\x00\xa0\xe1')
        execute(lines, other)
        self.assertEqual(other.writes, [], 'different code (other version) is left alone')

    def test_thumb_patch(self):
        from malory_azahar_gdb import patch_gateway
        from malory_azahar_cheats import parse_code, execute
        orig, new = assemble_arm('subs r1, r1, r5', BASE, True), assemble_arm('movs r1, #0xff', BASE, True)
        lines = parse_code(patch_gateway(BASE + 2, orig, new, True))
        mem = self._mem(BASE + 2, orig)
        execute(lines, mem)
        self.assertEqual(mem.read(BASE + 2, 2), int.from_bytes(new, 'little'))

    def test_debugger_patch_cheat_action(self):
        d = AzaharDebugger()
        orig, new = assemble_arm('sub r1, r1, r5', BASE), assemble_arm('mov r1, #0xff00', BASE)
        d._patches = {BASE + 8: {'original': orig, 'patched': new, 'thumb': False},
                      BASE + 0x20: {'original': orig, 'patched': assemble_arm('nop', BASE), 'thumb': False}}
        one = d.request('patch_cheat', {'address': f'0x{BASE + 8:08X}'})['result']
        self.assertEqual(one['code'].split('\n')[0], f'5{(BASE + 8):07X} {int.from_bytes(orig, "little"):08X}')
        self.assertIn('sub r1, r1, r5 -> mov r1, #0xff00', one['notes'])
        self.assertEqual(one['name'], f'Patch 0x{BASE + 8:08X}: mov r1, #0xff00')
        both = d.request('patch_cheat', {})['result']
        self.assertEqual(len(both['addresses']), 2)
        self.assertEqual(both['code'].count('D0000000 00000000'), 2)
        self.assertFalse(d.request('patch_cheat', {'address': '0x00200000'})['ok'])
