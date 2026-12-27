"""Every platform's process list names the loaded game BEFORE Bind (read-only lookups only)."""
import unittest
from unittest import mock

import malory_mgba as mg
import malory_mgba_direct as direct
import malory_mgba_rom as rom
import malory_vbam as vb


def header(title=b'RRPLUSTEST', code=b'RRPT'):
    buf = bytearray(0xC0)
    buf[4:20] = rom.ROM_PREFIX
    buf[0xA0:0xAC] = title.ljust(12, b'\0')
    buf[0xAC:0xB0] = code
    buf[0xB2] = 0x96
    buf[0xBD] = (-sum(buf[0xA0:0xBD]) - 0x19) & 0xFF
    return bytes(buf)


class GbaProcessTitles(unittest.TestCase):
    def listing(self, emulator, reads, locate):
        backend = mg.MGBA(emulator=emulator)
        rows = [{'pid': 7, 'start': '1', 'name': 'x'}]
        with mock.patch.object(mg, 'running_vbam_details', return_value=rows), \
             mock.patch.object(mg, 'running_mgba_details', return_value=rows), \
             mock.patch.object(direct, 'maps_for', return_value=[]), \
             mock.patch.object(direct, 'read_process', side_effect=reads) as read, \
             mock.patch.object(rom, 'locate_native_ram', return_value=mock.Mock(rom_base=0x7F000000)), \
             mock.patch.object(vb, 'locate_vbam_ram', return_value=mock.Mock(rom=0x7F100000)):
            first = backend._perform('processes', {})['processes'][0]
            second = backend._perform('processes', {})['processes'][0]
        return first, second, read

    def test_mgba_and_vbam_rows_carry_the_cartridge_title(self):
        for emulator in ('mgba', 'vbam'):
            first, second, read = self.listing(emulator, [header(), header()], None)
            self.assertEqual((first['game']['name'], first['game']['product_code']), ('RRPLUSTEST', 'RRPT'), emulator)
            self.assertEqual(second['game']['name'], 'RRPLUSTEST')
            self.assertEqual(read.call_count, 2)       # second listing only re-reads the header

    def test_no_rom_means_no_title_not_an_error(self):
        first, _, _ = self.listing('mgba', [OSError('gone'), OSError('gone')], None)
        self.assertIsNone(first['game'])


class EdenProcessTitles(unittest.TestCase):
    def rows(self, found):
        import malory_eden as eden
        service = eden.EdenService(processes_fn=lambda: [(123, 'start')])
        with mock.patch.object(eden, 'detect_switch_game', return_value=found):
            return service.request('processes', {})['result']['processes']

    def test_eden_rows_use_the_open_game_file(self):
        game = {'name': 'Some Game', 'file': 'Some Game.nsp', 'source': 'open-game-file'}
        row = self.rows(game)[0]
        self.assertEqual((row['pid'], row['game']['name']), (123, 'Some Game'))

    def test_eden_without_an_open_game_file_stays_unidentified(self):
        self.assertIsNone(self.rows(None)[0]['game'])


if __name__ == '__main__':
    unittest.main()
