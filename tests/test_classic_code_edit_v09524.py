"""Classic Debug edits: Keystone assembly (forms RegLatch's own encoder rejects), written via /proc/PID/mem."""
import ctypes, mmap, os, subprocess, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_code_edit import CodeEdits, mem_read
from malory_code_store import CodeStore
from malory_session import process_start


class ClassicEdit(unittest.TestCase):
    def setUp(self):
        # Writable+executable page in this process holding 'sub eax, ebx' (29 D8) then 'ret'.
        self.page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        self.page[0:3] = b'\x29\xd8\xc3'
        self.address = ctypes.addressof(ctypes.c_char.from_buffer(self.page))
        self.pid = os.getpid()

    def test_keystone_preview_patch_restore(self):
        edits = CodeEdits(CodeStore(), process_start)
        try:
            pv = edits.preview(self.pid, {'address': hex(self.address), 'mode': 'asm', 'text': 'xor ebx, ebx'})
        except ImportError as exc:
            self.skipTest(f'bundled Keystone not loadable here: {exc}')
        self.assertEqual(pv['before'], '29d8')
        self.assertEqual(pv['after'], '31db')                   # Keystone; not in RegLatch's fixed list
        multi = edits.preview(self.pid, {'address': hex(self.address), 'mode': 'asm', 'text': 'nop; nop'})
        self.assertEqual(multi['after'], '9090')
        with self.assertRaises(ValueError):                      # 3 bytes do not fit a 2-byte instruction
            edits.preview(self.pid, {'address': hex(self.address), 'mode': 'asm', 'text': 'sub eax, 0'})
        edits.patch(self.pid, multi)
        self.assertEqual(mem_read(self.pid, self.address, 2), b'\x90\x90')
        key = 'asm_0x%X' % self.address
        self.assertTrue(edits.holds(self.pid, key))
        again = edits.preview(self.pid, {'address': hex(self.address), 'mode': 'hex', 'text': '31 DB'})
        self.assertEqual(again['before'], '9090')                # revises from the current bytes
        edits.restore(self.pid, key)
        self.assertEqual(mem_read(self.pid, self.address, 2), b'\x29\xd8')


    def test_overlapping_nops_restore_to_original(self):
        # Deck bug (alpha.26): NOP A (29 D8 -> 90 90), NOP the new 1-byte nop at A+1, restore both: 29 90 remained.
        store, start = CodeStore(), str(process_start(self.pid))
        a = self.address
        store.apply(self.pid, start, a, b'\x90\x90')
        store.apply(self.pid, start, a + 1, b'\x90')            # what the second NOP did
        store.restore(self.pid, start, a)
        self.assertEqual(mem_read(self.pid, a, 2), b'\x29\x90')  # A+1's edit is still live
        store.restore(self.pid, start, a + 1)
        self.assertEqual(mem_read(self.pid, a, 3), b'\x29\xd8\xc3')
        # and in the other order
        store.apply(self.pid, start, a, b'\x90\x90'); store.apply(self.pid, start, a + 1, b'\x90')
        store.restore(self.pid, start, a + 1); store.restore(self.pid, start, a)
        self.assertEqual(mem_read(self.pid, a, 3), b'\x29\xd8\xc3')

    def test_editing_inside_an_edit_is_refused(self):
        edits = CodeEdits(CodeStore(), process_start)
        nop = edits.preview(self.pid, {'address': hex(self.address), 'mode': 'hex', 'text': '90 90'})
        edits.patch(self.pid, nop)
        with self.assertRaisesRegex(Exception, 'overlaps'):
            edits.preview(self.pid, {'address': hex(self.address + 1), 'mode': 'hex', 'text': '90'})
        again = edits.preview(self.pid, {'address': hex(self.address), 'mode': 'asm', 'text': 'xor ebx, ebx'})
        self.assertEqual(again['before'], '9090')              # revising the same edit is fine
        edits.restore(self.pid, 'asm_0x%X' % self.address)
        self.assertEqual(mem_read(self.pid, self.address, 2), b'\x29\xd8')


if __name__ == '__main__':
    unittest.main()
