"""Turning a saved PSP patch OFF takes ALL of it out of the running game (alpha.27, user report: "turning the patch off
doesn't remove the asm patch", "with multiple lines ... doesn't work").
- A patch saved from several separate live edits: OFF used to undo only the first edit, the other lines stayed.
- A patch PPSSPP loaded from its cheat file when the game started: PPSSPP's cheat engine rewrites it about every 77 ms
  and only re-reads the file while its Cheats screen is open, so writing the original back once was undone at once.
  Malory now notices, says how to make PPSSPP let go, and keeps putting the original back until it has.
Runs against tests/fake_ppsspp.py (a model of PPSSPP's remote debugger)."""
import os
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import malory_ppsspp_debug as debug  # noqa: E402
import test_ppsspp_v0955 as base  # noqa: E402
from malory_ppsspp_debug import assemble_psp  # noqa: E402


class CheatEngine:
    """PPSSPP's CWCheat engine as it behaves after loading a patch at game start: writes it again every 50 ms."""

    def __init__(self, fake, address, data):
        self.fake, self.address, self.data = fake, address, data
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        while not self.stop.wait(0.05):
            self.fake.put(self.address, self.data)

    def __enter__(self):
        self.fake.put(self.address, self.data)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


CODE = base.CODE


class PatchOff(unittest.TestCase):
    # the fake PPSSPP set-up and helpers of the main PSP tests (not their tests)
    ok, s, d, code = base.PpssppTest.ok, base.PpssppTest.s, base.PpssppTest.d, base.PpssppTest.code

    def setUp(self):
        base.PpssppTest.setUp(self)
        self._timing = debug.TAKE_OUT_EVERY
        debug.TAKE_OUT_EVERY = 0.1

    def tearDown(self):
        debug.TAKE_OUT_EVERY = self._timing
        base.PpssppTest.tearDown(self)

    def test_patch_from_several_live_edits_comes_out_whole(self):
        self.code(CODE + 0x500, 'li v0, 1', 'li v1, 2', 'li a0, 3')
        original = self.fake.get(CODE + 0x500, 12)
        for at in (0x08804500, 0x08804504, 0x08804508):          # three separate live edits, one line each
            self.d('live_apply', address=hex(at), nop=True)
        entry = self.d('patch_save', address='0x08804500', live=True, name='Three NOPs')['patch']
        self.assertEqual(len(bytes.fromhex(entry['after'])), 12)
        off = self.d('patch_toggle', id=entry['id'])
        self.assertIn('Removed from the running game now', off['note'])
        self.assertEqual(self.fake.get(CODE + 0x500, 12), original, 'every line back, not just the first')
        self.assertIn('Applied to the running game now', self.d('patch_toggle', id=entry['id'])['note'])
        self.assertEqual(self.fake.get(CODE + 0x500, 12), bytes(12))
        self.d('patch_delete', id=entry['id'])
        self.assertEqual(self.fake.get(CODE + 0x500, 12), original, 'delete takes every line out too')

    def test_patch_still_written_by_ppsspps_cheat_engine(self):
        self.code(CODE + 0x600, 'li v0, 1', 'li v1, 2')
        original = self.fake.get(CODE + 0x600, 8)
        patched = assemble_psp('li v0, 9', 0) + assemble_psp('li v1, 9', 0)
        entry = self.d('patch_save', address='0x08804600', hex=patched.hex(), name='Nines', apply_now=False)['patch']
        with CheatEngine(self.fake, CODE + 0x600, patched):           # the game started with the patch ON
            off = self.d('patch_toggle', id=entry['id'])
            self.assertIn("PPSSPP's cheat engine is still applying it", off['note'])
            self.assertIn('Cheats', off['note'])
            listed = self.d('patch_list')['patches'][0]
            self.assertTrue(listed.get('taking_out'), 'the row says PPSSPP still applies it')
            self.assertFalse(listed['enabled'])
        # the person opened PPSSPP's Cheats screen: the engine re-read the file and stopped writing the patch
        deadline = time.time() + 3
        while time.time() < deadline and self.fake.get(CODE + 0x600, 8) != original:
            time.sleep(0.05)
        self.assertEqual(self.fake.get(CODE + 0x600, 8), original, 'Malory put the original back once PPSSPP let go')
        while time.time() < deadline and self.d('patch_list')['patches'][0].get('taking_out'):
            time.sleep(0.05)
        self.assertFalse(self.d('patch_list')['patches'][0].get('taking_out'))
        self.assertNotIn('taking_out', open(self.dbg._patch_file('ULUS10041')).read(), 'never stored')

    def test_switching_back_on_stops_taking_it_out(self):
        self.code(CODE + 0x700, 'li v0, 1')
        patched = assemble_psp('li v0, 4', 0)
        entry = self.d('patch_save', address='0x08804700', hex=patched.hex(), name='Four', apply_now=False)['patch']
        with CheatEngine(self.fake, CODE + 0x700, patched):
            self.d('patch_toggle', id=entry['id'])                  # off: PPSSPP keeps writing it
            self.assertTrue(self.d('patch_list')['patches'][0].get('taking_out'))
            self.d('patch_toggle', id=entry['id'])                  # on again
            self.assertFalse(self.d('patch_list')['patches'][0].get('taking_out'))
        time.sleep(0.4)
        self.assertEqual(self.fake.get(CODE + 0x700, 4), patched, 'an ON patch is never taken out')
        self.assertEqual(struct.unpack('<I', patched)[0], self.fake.word(CODE + 0x700))


if __name__ == '__main__':
    unittest.main()
