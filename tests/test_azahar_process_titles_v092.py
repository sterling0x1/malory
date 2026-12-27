"""The process list carries a read-only game lookup so the header names the game before Bind."""
import unittest
from unittest import mock

import malory_azahar as az


class ProcessTitleTests(unittest.TestCase):
    def make(self):
        import tempfile
        return az.AzaharService(tempfile.mkdtemp())

    def test_listed_emulator_gets_a_title_and_helpers_do_not(self):
        rows = [{'pid': 10, 'name': 'azahar', 'kind': 'azahar', 'starttime': '1'},
                {'pid': 11, 'name': 'azahar.sh', 'kind': 'helper', 'starttime': '2'}]
        game = {'name': 'TEST GAME', 'title_id': '0004000000000001', 'publisher': 'Pub', 'icon': None}
        backend = self.make()
        with mock.patch.object(az, 'find_emulators', return_value=rows), \
             mock.patch.object(az, 'game_files', return_value=('/g.3ds',)), \
             mock.patch.object(az, 'identify_process', return_value={'game': game}) as ident:
            out = backend._do_processes({})
            backend._do_processes({})               # second listing is served from the cache
        by = {p['pid']: p for p in out['processes']}
        self.assertEqual(by[10]['game']['name'], 'TEST GAME')
        self.assertEqual(by[10]['game']['title_id'], '0004000000000001')
        self.assertNotIn('game', by[11])
        self.assertEqual(ident.call_count, 1)

    def test_unreadable_game_is_none_not_an_error(self):
        rows = [{'pid': 10, 'name': 'azahar', 'kind': 'azahar', 'starttime': '1'}]
        backend = self.make()
        with mock.patch.object(az, 'find_emulators', return_value=rows), \
             mock.patch.object(az, 'game_files', side_effect=OSError('gone')):
            out = backend._do_processes({})
        self.assertIsNone(out['processes'][0]['game'])


if __name__ == '__main__':
    unittest.main()
