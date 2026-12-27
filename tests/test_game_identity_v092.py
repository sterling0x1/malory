"""No emulator attachment needed: read-only loaded Switch ROM detection."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from malory_game_identity import switch_game_from_paths, detect_switch_game  # noqa: E402


class GameIdentityTests(unittest.TestCase):
    def test_open_switch_container_has_human_readable_title(self):
        title = switch_game_from_paths([
            'socket:[2001]', '/run/user/1000/eden/cache.bin',
            '/games/Pokemon Legends Z-A [0100ABCD12345678].xci',
            '/games/homebrew.nro',
        ])
        self.assertEqual(title['name'], 'Pokemon Legends Z-A [0100ABCD12345678]')
        self.assertEqual(title['source'], 'open-game-file')

    def test_multiple_open_containers_are_ambiguous(self):
        self.assertIsNone(switch_game_from_paths([
            '/roms/Game A.nsp', '/roms/Game B.xci']))

    def test_do_not_guess_from_emulator_executable_or_cache(self):
        self.assertIsNone(switch_game_from_paths([
            '/usr/bin/eden', '/tmp/gamefile.bin', '/cache/shader.nca']))
        self.assertIsNone(detect_switch_game(0))


if __name__ == '__main__':
    unittest.main()
