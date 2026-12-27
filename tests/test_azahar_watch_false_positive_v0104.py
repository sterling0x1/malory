"""3DS watchpoints: real store sizes for ✓, and every stop reported with a verdict (alpha.47)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_azahar_gdb import decode_arm, assemble_arm, locate_access, access_range, AzaharDebugger  # noqa: E402

BASE, DATA = 0x00100000, 0x0832A1C4


def code(lines):
    out, at = b'', BASE
    for text in lines:
        raw = assemble_arm(text, at)
        out += raw
        at += len(raw)
    return decode_arm(out, BASE)


REGS = {f'r{i}': 0 for i in range(13)}
REGS.update({'sp': 0x0FFFFE80, 'lr': 0, 'pc': 0, 'cpsr': 0x10})


class Sizes(unittest.TestCase):
    def check(self, line, regs, length=4):
        rows = code([line, 'nop'])
        return locate_access(rows, int(rows[1]['address'], 16), dict(REGS, **regs), 'write', DATA, length)

    def test_word_store_just_before_is_not_a_hit(self):
        hit = self.check('str r1, [r0]', {'r0': DATA - 4})
        self.assertFalse(hit and hit['confirmed'], 'writes DATA-4..DATA-1 only')

    def test_byte_store_beside_is_not_a_hit(self):
        self.assertFalse((self.check('strb r1, [r0]', {'r0': DATA + 4}) or {}).get('confirmed'))
        self.assertTrue(self.check('strb r1, [r0]', {'r0': DATA + 3})['confirmed'])

    def test_halfword_and_double(self):
        self.assertTrue(self.check('strh r1, [r0, #2]', {'r0': DATA})['confirmed'])
        self.assertFalse((self.check('strh r1, [r0]', {'r0': DATA - 2}) or {}).get('confirmed'))
        self.assertTrue(self.check('strd r2, r3, [r0]', {'r0': DATA - 4})['confirmed'], '8 bytes reach the value')

    def test_push_and_stm_ranges(self):
        rows = code(['push {r4, r5, lr}'])
        self.assertEqual(access_range(rows[0], dict(REGS, sp=0x1000), False), (0x1000 - 12, 12))
        rows = code(['stm r0, {r1-r3}'])
        self.assertEqual(access_range(rows[0], dict(REGS, r0=0x2000), False), (0x2000, 12))
        rows = code(['stmdb r0!, {r1, r2}'])
        self.assertEqual(access_range(rows[0], dict(REGS, r0=0x2000), False), (0x2000 - 8, 8))


class Stops(unittest.TestCase):
    def debugger(self, stops, memory):
        d = AzaharDebugger()
        d._socket = object()
        d._state = 'running'
        stops = list(stops)
        d._poll = lambda: stops.pop(0) if stops else None
        d.continued = 0

        def cont():
            d.continued += 1
        d._continue = cont
        d._check_trace_timeout = lambda: None
        d._read_registers = lambda: dict(REGS, pc=BASE + 8, cpsr=0x10)
        d._find_access = lambda *a: None                   # instruction unknown (JIT skid, clobbered base)
        d._gdb_read = lambda address, length: bytes(memory[0])
        d._clear_watch = lambda: None
        d._trace = {'state': 'armed', 'mode': 'write', 'address': f'0x{DATA:08X}', 'length': 4, 'seconds': 60,
                    'after_hit': 'pause', 'total': 0, 'by_pc': {}, 'ignored': 0, 'filtered': 0,
                    'last_bytes': bytes(memory[0])}
        return d

    def test_every_stop_is_reported_even_an_interrupt_signal(self):
        memory = [b'\x64\0\0\0']
        d = self.debugger([{'signal': 2}], memory)
        d._service_trace()
        self.assertEqual(d._trace['state'], 'hit', 'a real hit can arrive with any signal number; never drop it')

    def test_unchanged_value_is_reported_and_marked(self):
        memory = [b'\x64\0\0\0']
        d = self.debugger([{'signal': 5}], memory)
        d._service_trace()
        self.assertEqual((d._trace['state'], d._trace['hit']['verdict']), ('hit', 'same'),
                         'games rewrite unchanged values every frame: still a hit, marked ≠')

    def test_changed_value_is_marked(self):
        memory = [b'\x64\0\0\0']
        d = self.debugger([{'signal': 5}], memory)
        memory[0] = b'\x5a\0\0\0'
        d._service_trace()
        hit = d._trace['hit']
        self.assertEqual((hit['verdict'], hit['value_before'], hit['value_after']), ('changed', 100, 90))

    def test_unreadable_memory_keeps_the_hit(self):
        memory = [b'\x64\0\0\0']
        d = self.debugger([{'signal': 5}], memory)
        d._trace['last_bytes'] = None
        d._service_trace()
        self.assertEqual((d._trace['state'], d._trace['hit']['verdict']), ('hit', 'unknown'))


class Elsewhere(unittest.TestCase):
    def test_stop_on_a_store_to_another_address_is_ignored(self):
        rows = code(['str r1, [r4]', 'nop'])
        data = b''.join(bytes.fromhex(r['bytes']) for r in rows)
        memory = [b'\x64\0\0\0']
        d = Stops().debugger([{'signal': 5}], memory)
        del d._find_access                                   # use the real one
        d._read_code = lambda a, n: (b'\0' * max(0, BASE - a) + data)[max(0, a - BASE):][:n] if a < BASE + len(data) else b'\0' * n
        d._read_registers = lambda: dict(REGS, r4=DATA + 0x100, pc=BASE + 4, cpsr=0x10)
        d._service_trace()
        self.assertEqual((d._trace['state'], d._trace['elsewhere']), ('armed', 1), 'store to DATA+0x100: not our value')

    def test_same_stop_with_a_changed_value_is_kept(self):
        rows = code(['str r1, [r4]', 'nop'])
        data = b''.join(bytes.fromhex(r['bytes']) for r in rows)
        memory = [b'\x64\0\0\0']
        d = Stops().debugger([{'signal': 5}], memory)
        del d._find_access
        d._read_code = lambda a, n: (b'\0' * max(0, BASE - a) + data)[max(0, a - BASE):][:n] if a < BASE + len(data) else b'\0' * n
        d._read_registers = lambda: dict(REGS, r4=DATA + 0x100, pc=BASE + 4, cpsr=0x10)
        memory[0] = b'\x10\0\0\0'
        d._service_trace()
        self.assertEqual((d._trace['state'], d._trace['hit']['verdict']), ('hit', 'changed'), 'a changed value always wins')


class KeepPlayingSpeed(unittest.TestCase):
    """A value written every frame halts Azahar at every write: repeat hits must cost one 'continue' only."""

    def test_repeat_hits_are_counted_without_reads_and_stop_when_nothing_new(self):
        memory = [b'\x64\0\0\0']
        d = Stops().debugger([{'signal': 5}] * 400, memory)
        d._trace['after_hit'] = 'continue'
        d._stop_pc = BASE + 8
        reads = []
        full = d._hit_record
        d._hit_record = lambda hit: reads.append(1) or full(hit)
        for _ in range(400):
            d._service_trace()
            if d._trace['state'] != 'armed':
                break
        self.assertEqual(len(reads), 3, 'only the first 3 hits of an instruction read registers/code/value')
        self.assertEqual(d._trace['state'], 'limit')
        self.assertEqual(d._trace['limit_reason'], 'no_new')
        self.assertEqual(d._trace['by_pc'][f'0x{BASE + 8:08X}']['count'], d._trace['total'])
        self.assertLessEqual(d._trace['total'], 160)


if __name__ == '__main__':
    unittest.main()
