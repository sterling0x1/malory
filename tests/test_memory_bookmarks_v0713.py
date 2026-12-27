"""Persistence and input guards for app-scoped browser bookmarks."""
import tempfile
import unittest

from malory_memory_bookmarks import MemoryBookmarks


class BookmarkTests(unittest.TestCase):
    def test_save_load_and_rename_after_reopen(self):
        with tempfile.TemporaryDirectory() as location:
            one = MemoryBookmarks(location)
            first = [{'space': 'host', 'address': '0x00001abc', 'name': 'HP'},
                     {'space': 'backing', 'address': '+0x00ffa', 'name': 'Money'},
                     {'space': 'guest', 'address': '0x81234000', 'name': 'Guest pointer'}]
            saved = one.request('save', 111, first)
            self.assertTrue(saved['ok'])
            self.assertEqual(saved['bookmarks'][1]['address'], '+0xFFA')
            two = MemoryBookmarks(location)
            self.assertEqual(two.request('load', 111)['bookmarks'], saved['bookmarks'])
            self.assertEqual(two.request('load', 222)['bookmarks'], [])
            renamed = [{'space': 'host', 'address': '0x1ABC', 'name': 'Current HP'}]
            self.assertTrue(two.request('save', 111, renamed)['ok'])
            self.assertEqual(one.request('load', 111)['bookmarks'], renamed)
            self.assertTrue(one.request('save', 111, [])['ok'])
            self.assertEqual(two.request('load', 111)['bookmarks'], [])

    def test_emulator_guest_spaces_can_be_bookmarked(self):
        with tempfile.TemporaryDirectory() as location:
            store = MemoryBookmarks(location)
            saved = store.request('save', 5, [{'space': 'gba', 'address': '0x02000000', 'name': 'HP'},
                                              {'space': 'ps1', 'address': '0x80010000', 'name': 'Lives'}])
            self.assertTrue(saved['ok'], saved)
            self.assertEqual([b['space'] for b in saved['bookmarks']], ['gba', 'ps1'])

    def test_validation_rejects_mixed_spaces_and_oversize(self):
        with tempfile.TemporaryDirectory() as location:
            store = MemoryBookmarks(location)
            good = [{'space': 'guest', 'address': '0xF00', 'name': 'A'}]
            self.assertTrue(store.request('save', 100, good)['ok'])
            for bad in ([{'space': 'backing', 'address': '0xF00', 'name': 'Wrong'}],
                        [{'space': 'host', 'address': '+0xF00', 'name': 'Wrong'}],
                        [{'space': 'guest', 'address': '0x123', 'name': ''}],
                        good * 101):
                self.assertFalse(store.request('save', 100, bad)['ok'])
            self.assertFalse(store.request('save', 0, good)['ok'])
            self.assertEqual(store.request('load', 100)['bookmarks'], good)

    def test_duplicate_addresses_normalized_per_space(self):
        with tempfile.TemporaryDirectory() as location:
            store = MemoryBookmarks(location)
            reply = store.request('save', 100, [
                {'space': 'host', 'address': '0x0010', 'name': 'Original'},
                {'space': 'host', 'address': '0x10', 'name': 'Repeated'},
                {'space': 'guest', 'address': '0x10', 'name': 'Guest'}])
            self.assertTrue(reply['ok'])
            self.assertEqual(len(reply['bookmarks']), 2)


if __name__ == '__main__':
    unittest.main()
