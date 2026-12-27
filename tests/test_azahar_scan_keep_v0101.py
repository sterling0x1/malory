"""A 3DS scan survives returning to the game: a momentary "no title" must not count as another game."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_azahar import AzaharService as Azahar  # noqa: E402


class KeepScan(unittest.TestCase):
    def setUp(self):
        self.az = Azahar.__new__(Azahar)
        self.az._running_title, self.az._freezes, self.az._code_undo, self.az._pending_revert = None, {}, {}, []
        self.closed = []
        self.az._close_scan = lambda: self.closed.append(True)

    def test_flicker_to_no_title_keeps_the_scan(self):
        self.az._note_title(0x0004000000055D00)
        self.az._freezes[0x10] = {'data': b'\x01'}
        for title in (None, None, 0x0004000000055D00, None, 0x0004000000055D00):
            self.assertFalse(self.az._note_title(title))
        self.assertEqual(self.closed, [], 'scan kept')
        self.assertIn(0x10, self.az._freezes, 'freezes kept')

    def test_a_different_game_still_drops_old_state(self):
        self.az._note_title(0x0004000000055D00)
        self.az._freezes[0x10] = {'data': b'\x01'}
        self.assertTrue(self.az._note_title(0x0004000000030800))
        self.assertEqual(self.closed, [True])
        self.assertEqual(self.az._freezes, {})


if __name__ == '__main__':
    unittest.main()
