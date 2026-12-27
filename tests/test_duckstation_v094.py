"""DuckStation (PS1) scanner adapter.

Evidence levels: the layout test uses the /proc/PID/maps pattern captured from a REAL Steam Deck run of DuckStation
0.1-12614-gce8a79b27 (AppImage via EmuDeck, Crash Bandicoot 2): addresses and fragment pattern are copied from that
probe output. Everything else uses a fake process image. None of this proves behaviour on other DuckStation builds.
"""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import malory_duckstation as rd  # noqa: E402
from malory_duckstation import DuckError, DuckStation, find_layout, locate_instance  # noqa: E402

INODE = '6385'
MEMFD = '/memfd: (deleted)'
# (file offset, size, protected?) of the write-protected patchwork seen on the Deck for a 2 MiB view
PATTERN = [(0, 0x1000, 0), (0x1000, 0x6000, 1), (0x7000, 0xA000, 0), (0x11000, 0x24000, 1), (0x35000, 0x1000, 0),
           (0x36000, 0x5000, 1), (0x3B000, 0x1000, 0), (0x3C000, 0x1F000, 1), (0x5B000, 0x9A000, 0),
           (0xF5000, 0x1000, 1), (0xF6000, 0x4F000, 0), (0x145000, 0x2000, 1), (0x147000, 0x3A000, 0),
           (0x181000, 0x2000, 1), (0x183000, 0x2000, 0), (0x185000, 0x3000, 1), (0x188000, 0x78000, 0)]
DECK = dict(unprot=0x7F1F54FFE000, ram=0x7F1F55FFE000, bios=0x7F1F5C6F9000, lut=0x7F1F42000000, arena=0x7F1E42000000)


def rows_like(mapping, fragments, total, inode=INODE, name=MEMFD):
    out = []
    for off, size, prot in fragments:
        if off >= total:
            break
        size = min(size, total - off)
        out.append((mapping + off, mapping + off + size, 'r--s' if prot else 'rw-s', off, name, inode))
    return out


def deck_rows(extra=()):
    rows = [(0x7F1DC0000000, 0x7F1DC4000000, 'rw-s', 0, '/memfd:pulseaudio (deleted)', '401'),
            (0x7F1E4169F000, 0x7F1E418D8000, 'rw-s', 0, '/memfd:wayland-shm (deleted)', '7384')]
    for view in (0, 0x80000000, 0xA0000000, 0x80600000):
        rows += rows_like(DECK['arena'] + view, PATTERN, 0x200000)
    rows += [(DECK['lut'], DECK['lut'] + 0x6000000, 'rw-s', 0x1080000, MEMFD, INODE),
             (DECK['unprot'], DECK['unprot'] + 0x1000000, 'rw-s', 0, MEMFD, INODE)]
    ram = rows_like(DECK['ram'], PATTERN[:-1], 0x1000000)
    ram.append((DECK['ram'] + 0x188000, DECK['ram'] + 0x1000000, 'rw-s', 0x188000, MEMFD, INODE))
    rows += ram
    rows.append((DECK['bios'], DECK['bios'] + 0x80000, 'rw-s', 0x1000000, MEMFD, INODE))
    rows += list(extra)
    return sorted(rows)


class FakePS1:
    """Process image: RAM window + BIOS at the host addresses the Deck probe showed."""

    def __init__(self, serial=b'SCUS_941.54', pid=777, booted=True, rows=None):
        self.pid = pid
        self.ram = bytearray(rd.RAM_WINDOW)
        self.bios = bytearray(rd.BIOS_SIZE)
        self.rows = rows if rows is not None else deck_rows()
        self.overwrite = False
        self.disc = '/run/media/deck/SD/roms/psx/Crash Bandicoot 2 - Cortex Strikes Back (USA).bin'
        if booted:
            self.boot(serial)

    def boot(self, serial=b'SCUS_941.54'):
        self.bios[0:8] = (0x3C080013).to_bytes(4, 'little') + (0x3508243F).to_bytes(4, 'little')
        self.ram[0xA0:0xB0] = ((0x3C080000).to_bytes(4, 'little') + (0x250805C4).to_bytes(4, 'little')
                               + (0x01000008).to_bytes(4, 'little') + bytes(4))
        if serial:
            text = b'BOOT = cdrom:\\' + serial + b';1\r\n'
            self.ram[0x4000:0x4000 + len(text)] = text

    def word(self, address, value, width=4):
        at = address & 0x1FFFFF
        self.ram[at:at + width] = value.to_bytes(width, 'little')

    def read(self, pid, address, length):
        if pid != self.pid:
            raise rd.DirectUnavailable('bad pid')
        if DECK['unprot'] <= address and address + length <= DECK['unprot'] + rd.RAM_WINDOW:
            at = address - DECK['unprot']
            return bytes(self.ram[at:at + length])
        if DECK['bios'] <= address and address + length <= DECK['bios'] + rd.BIOS_SIZE:
            at = address - DECK['bios']
            return bytes(self.bios[at:at + length])
        raise rd.DirectUnavailable('unmapped read')

    def write(self, pid, address, data):
        at = address - DECK['unprot']
        if 0 <= at < rd.RAM_WINDOW and not self.overwrite:
            self.ram[at:at + len(data)] = data


def scanner_for(fake):
    ds = DuckStation(extra_names=('fake',), read_fn=fake.read, write_fn=fake.write)
    return ds, [patch.object(rd, 'running_duckstation', lambda extra=(), maps_fn=None: [(fake.pid, '9')]),
                patch.object(rd, 'running_duckstation_details',
                             lambda extra=(): [{'pid': fake.pid, 'start': '9', 'name': 'DuckStation.AppImage'}]),
                patch.object(rd, '_parse_maps', lambda pid: fake.rows),
                patch.object(rd, '_disc_file', lambda pid: fake.disc)]


class Layout(unittest.TestCase):
    def test_real_deck_maps_are_understood(self):
        lay = find_layout(deck_rows())
        self.assertEqual(lay.base, DECK['unprot'])              # the one contiguous, always-writable mapping
        self.assertEqual(lay.protected, DECK['ram'])            # the patchwork one
        self.assertEqual(lay.bios, DECK['bios'])
        self.assertEqual(len(lay.views), 4)                     # KUSEG, KSEG0, KSEG1 and the 0x80600000 mirror
        self.assertIn(1, lay.code_pages)                        # 0x1000-0x6FFF were write-protected = translated code
        self.assertNotIn(0, lay.code_pages)

    def test_decoys_and_missing_pieces_are_refused(self):
        noise = [r for r in deck_rows() if 'wayland' in r[4] or 'pulse' in r[4]]
        with self.assertRaises(DuckError):
            find_layout(noise)
        no_bios = [r for r in deck_rows() if r[3] != 0x1000000]
        with self.assertRaises(DuckError):
            find_layout(no_bios)

    def test_two_memory_objects_are_ambiguous(self):
        other = [(a + 0x100000000, b + 0x100000000, p, o, n, '9999') for a, b, p, o, n, i in deck_rows() if i == INODE]
        with self.assertRaises(DuckError):
            find_layout(deck_rows() + other)

    def test_exported_shared_memory_name_is_accepted(self):
        rows = [(a, b, p, o, '/dev/shm/duckstation_123' if n == MEMFD else n, i) for a, b, p, o, n, i in deck_rows()]
        self.assertEqual(find_layout(rows).base, DECK['unprot'])

    def test_without_code_pages_the_lower_mapping_wins(self):
        rows = [(a, b, 'rw-s', o, n, i) for a, b, p, o, n, i in deck_rows()]
        rows = [r for r in rows if not (DECK['ram'] <= r[0] < DECK['ram'] + 0x1000000)]
        rows.append((DECK['ram'], DECK['ram'] + 0x1000000, 'rw-s', 0, MEMFD, INODE))
        self.assertEqual(find_layout(sorted(rows)).base, DECK['unprot'])


class Identity(unittest.TestCase):
    def locate(self, fake):
        with patch.object(rd, '_parse_maps', lambda pid: fake.rows), patch.object(rd, '_disc_file', lambda pid: fake.disc):
            return locate_instance(fake.pid, fake.read)

    def test_booted_game_is_identified(self):
        inst = self.locate(FakePS1())
        self.assertEqual((inst.serial, inst.title, inst.ram_size), ('SCUS_941.54', 'Crash Bandicoot 2 - Cortex Strikes Back (USA)', rd.RAM_2MB))

    def test_not_booted_states_say_what_is_missing(self):
        with self.assertRaisesRegex(DuckError, 'BIOS is not loaded'):
            self.locate(FakePS1(booted=False))
        fake = FakePS1(booted=False)
        fake.bios[0:8] = (0x3C080013).to_bytes(4, 'little') + (0x3508243F).to_bytes(4, 'little')
        with self.assertRaisesRegex(DuckError, 'no PS1 game has booted'):
            self.locate(fake)

    def test_serial_missing_falls_back_to_disc_name(self):
        inst = self.locate(FakePS1(serial=b''))
        self.assertEqual((inst.serial, inst.code), ('', inst.title))

    def test_eight_megabyte_ram_is_detected_from_data_beyond_2mib(self):
        fake = FakePS1()
        fake.ram[0x300000] = 7
        self.assertEqual(self.locate(fake).ram_size, rd.RAM_8MB)

    def test_multi_bin_track_suffix_is_removed(self):
        self.assertEqual(rd._title_from('/x/Game (Track 1).bin'), 'Game')
        self.assertEqual(rd._title_from(''), '')

    def test_address_mapping_and_mirrors(self):
        inst = self.locate(FakePS1())
        self.assertEqual(inst.address_to_index(0x80000100, 4), 0x100)
        self.assertEqual(inst.address_to_index(0xA0000100, 4), 0x100)       # uncached alias
        self.assertEqual(inst.address_to_index(0x00000100, 4), 0x100)       # KUSEG
        self.assertEqual(inst.address_to_index(0x80200100, 4), 0x100)       # 2 MiB RAM repeats
        self.assertEqual(inst.index_to_address(0x100), 0x80000100)
        for bad in (0x1F800000, 0x80800000, 0xC0000000):
            with self.assertRaises(ValueError):
                inst.address_to_index(bad, 4)
        with self.assertRaisesRegex(ValueError, 'aligned'):
            inst.address_to_index(0x80000101, 4)


class ScannerUnit(unittest.TestCase):
    def setUp(self):
        self.fake = FakePS1()
        self.ds, patches = scanner_for(self.fake)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def ok(self, action, **args):
        reply = self.ds.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def bad(self, action, **args):
        reply = self.ds.request(action, args)
        self.assertFalse(reply['ok'], reply)
        return reply['error']

    def test_status_and_processes(self):
        status = self.ok('status')
        self.assertEqual((status['code'], status['console'], status['ram_mib']), ('SCUS_941.54', 'PS1', 2))
        self.assertEqual(status['rom_code'], 'SCUS_941.54')
        self.assertIn('Crash Bandicoot 2', status['game'])
        procs = self.ok('processes')['processes']
        self.assertEqual(procs[0]['game']['product_code'], 'SCUS_941.54')

    def test_exact_scan_reports_kseg0_addresses(self):
        self.fake.word(0x80010000, 0x12345678)
        self.fake.word(0x80123450, 0x12345678)
        result = self.ok('first', bits=32, mode='exact', value='0x12345678')
        self.assertEqual(result['count'], 2)
        self.assertEqual([r['address'] for r in result['rows']], ['0x80010000', '0x80123450'])
        self.assertIn('BIOS reset vector', result['diagnostics'])

    def test_exact_refinement_77_to_83_keeps_only_updated_addresses(self):
        for i in range(9):
            self.fake.word(0x80010000 + i * 4, 77)
        self.assertEqual(self.ok('first', bits=32, mode='exact', value=77)['count'], 9)
        self.fake.word(0x80010010, 83)
        refined = self.ok('next', bits=32, mode='exact', value=83)
        self.assertEqual(refined['count'], 1)
        self.assertEqual(refined['rows'][0]['address'], '0x80010010')
        self.assertEqual(refined['rows'][0]['value'], 83)

    def test_auto_type_searches_all_widths_and_refines_and_edits(self):
        self.fake.ram[0x19000:0x19004] = b'\x64\x12\x34\x56'          # u8 100
        self.fake.ram[0x19100:0x19102] = (100).to_bytes(2, 'little')     # u16 100
        self.fake.word(0x80019200, 100)                                  # u32 100
        first = self.ok('first', bits=0, mode='exact', value=100)
        found = {(r['address'], r['bits']) for r in first['rows']}
        self.assertIn(('0x80019000', 8), found)
        self.assertIn(('0x80019100', 16), found)
        self.assertIn(('0x80019200', 32), found)
        self.fake.ram[0x19000] = 90
        self.fake.ram[0x19100:0x19102] = (120).to_bytes(2, 'little')
        dec = self.ok('next', bits=0, mode='decreased')
        self.assertEqual([(r['address'], r['bits'], r['value']) for r in dec['rows']
                          if r['address'] == '0x80019000'], [('0x80019000', 8, 90)])
        self.assertNotIn('0x80019100', [r['address'] for r in dec['rows']])
        edit = self.ok('edit', bits=8, address='0x80019000', value=250)
        self.assertTrue(edit['verified'])
        self.assertEqual(self.fake.ram[0x19000], 250)
        self.assertIn('Value type', self.bad('next', bits=32, mode='exact', value=1))
        self.assertIn('Auto supports', self.bad('first', bits=0, mode='xor', value=100))
        baseline = self.ok('first', bits=0, mode='unknown')
        self.assertEqual(baseline['count'], rd.RAM_2MB * 7 // 4)
        self.fake.ram[0x19000] = 20
        changed = self.ok('next', bits=0, mode='changed')
        self.assertEqual([(r['address'], r['bits']) for r in changed['rows']],
                         [('0x80019000', bits) for bits in (8, 16, 32)])
        self.assertEqual(self.ok('undo')['count'], baseline['count'])

    def test_undo_steps_back_through_refinements_and_first_scan_clears_it(self):
        for i in range(9):
            self.fake.word(0x80010000 + i * 4, 77)
        self.assertEqual(self.ok('first', bits=32, mode='exact', value=77)['count'], 9)
        self.assertIn('Nothing to undo', self.bad('undo'))
        self.fake.word(0x80010010, 83)
        self.fake.word(0x80010014, 83)
        self.assertEqual(self.ok('next', bits=32, mode='exact', value=83)['count'], 2)
        self.fake.word(0x80010014, 90)
        self.assertEqual(self.ok('next', bits=32, mode='exact', value=83)['count'], 1)
        back = self.ok('undo')
        self.assertEqual((back['count'], back['undo_depth']), (2, 1))
        self.assertEqual(self.ok('undo')['count'], 9)
        self.assertIn('Nothing to undo', self.bad('undo'))
        # refining after an undo continues from the restored candidates
        self.assertEqual(self.ok('next', bits=32, mode='exact', value=83)['count'], 1)
        self.ok('first', bits=32, mode='exact', value=77)
        self.assertIn('Nothing to undo', self.bad('undo'), 'a new first scan starts a fresh history')

    def test_small_byte_value_can_be_absent_from_a_word_scan(self):
        # A byte-sized game counter can sit next to unrelated nonzero state.
        self.fake.ram[0x19000:0x19004] = b'\x4d\x12\x34\x56'
        self.assertEqual(self.ok('first', bits=32, mode='exact', value=77)['count'], 0)
        byte_scan = self.ok('first', bits=8, mode='exact', value=77)
        self.assertIn('0x80019000', [row['address'] for row in byte_scan['rows']])

    def test_xor_77_to_83_matches_when_one_guest_byte_changes(self):
        key = 0xA5
        at = 0x14000
        self.fake.ram[at:at + 4] = bytes([77 ^ key, 0x11, 0x22, 0x33])
        self.assertTrue(self.ok('first', bits=8, mode='xor', value=77)['awaiting'])
        self.fake.ram[at] = 83 ^ key
        rows = self.ok('next', bits=8, mode='xor', value=83)['rows']
        self.assertIn('0x80014000', [row['address'] for row in rows])

    def test_unknown_then_filters(self):
        self.fake.word(0x80010000, 10)
        self.fake.word(0x80010004, 50)
        self.ok('first', bits=32, mode='unknown')
        self.fake.word(0x80010000, 11)
        self.fake.word(0x80010004, 49)
        self.assertEqual(self.ok('next', bits=32, mode='changed')['count'], 2)
        self.fake.word(0x80010000, 12)
        rows = self.ok('next', bits=32, mode='increased')['rows']
        self.assertEqual([r['address'] for r in rows], ['0x80010000'])

    def test_xor_scan(self):
        key = 0xA5A5A5A5
        self.fake.word(0x80020000, 1000 ^ key)
        self.assertTrue(self.ok('first', bits=32, mode='xor', value=1000)['awaiting'])
        self.fake.word(0x80020000, 1337 ^ key)
        found = self.ok('next', bits=32, mode='xor', value=1337)
        self.assertEqual((found['count'], found['rows'][0]['address'], found['rows'][0]['value']), (1, '0x80020000', 1337))

    def test_edit_through_any_alias_is_verified_and_lands_in_ram(self):
        self.fake.word(0x80010000, 1)
        self.ok('first', bits=32, mode='exact', value=1)
        for alias in ('0x80010000', '0xA0010000', '0x00010000'):
            self.assertTrue(self.ok('edit', address=alias, value=99, bits=32)['verified'])
        self.assertEqual(int.from_bytes(self.fake.ram[0x10000:0x10004], 'little'), 99)

    def test_edit_on_a_code_page_carries_a_warning(self):
        self.fake.word(0x80001100, 5)                         # RAM page 1 is write-protected in the Deck pattern
        self.ok('first', bits=32, mode='exact', value=5)
        self.assertIn('translated as code', self.ok('edit', address='0x80001100', value=6, bits=32)['note'])
        self.fake.word(0x80000100, 5)                         # page 0 is plain data
        self.ok('first', bits=32, mode='exact', value=5)
        self.assertNotIn('note', self.ok('edit', address='0x80000100', value=6, bits=32))

    def test_edit_is_honest_when_the_game_overwrites(self):
        self.fake.word(0x80010000, 1)
        self.ok('first', bits=32, mode='exact', value=1)
        self.fake.overwrite = True
        self.assertIn('did not keep', self.bad('edit', address='0x80010000', value=7, bits=32))

    def test_edit_validation(self):
        self.assertIn('Start a scan', self.bad('edit', address='0x80010000', value=1, bits=32))
        self.fake.word(0x80010000, 1)
        self.ok('first', bits=32, mode='exact', value=1)
        self.assertIn('aligned', self.bad('edit', address='0x80010001', value=1, bits=32))
        self.assertIn('inside', self.bad('edit', address='0x1F800000', value=1, bits=32))
        self.assertIn('outside', self.bad('edit', address='0x80010000', value=1 << 32, bits=32))

    def test_disc_change_resets_the_session(self):
        self.fake.word(0x80010000, 5)
        self.ok('first', bits=32, mode='exact', value=5)
        self.fake.boot(b'SCUS_944.44')
        self.fake.ram[0x4000:0x4030] = bytes(0x30)
        self.fake.boot(b'SCUS_944.44')
        self.assertIn('game changed', self.bad('next', bits=32, mode='changed'))
        self.assertEqual(self.ok('status')['code'], 'SCUS_944.44')

    def test_ram_peeker_sees_translated_pages_and_writes_directly(self):
        self.fake.word(0x80010000, 1)
        peek = rd.RamPeeker(self.ds)
        self.assertIsNone(peek(0x80010000, 4), 'nothing is read before Find binds a process')
        self.ok('select-process', pid=self.fake.pid)                 # what binding in Find does
        self.assertEqual(peek(0x80010000, 4), (1).to_bytes(4, 'little'))
        self.assertTrue(peek.translated(0x80001008))               # Deck maps: 0x1000-0x6FFF write-protected
        self.assertFalse(peek.translated(0x8010CCD4))
        self.assertFalse(peek.translated(0xA010CCD4), 'KSEG1 alias of the same page')
        self.assertTrue(peek.poke(0x8010CCD4, bytes(4)))
        self.assertEqual(peek(0x8010CCD4, 4), bytes(4))
        unprotected = [r if not r[2].startswith('r--') else (r[0], r[1], 'rw-s', *r[3:]) for r in self.fake.rows]
        with patch.object(rd, '_parse_maps', lambda pid: unprotected):
            self.assertIsNone(peek.translated(0x8010CCD4), 'no protection seen anywhere: cannot tell')

    def test_flickering_title_or_serial_does_not_silently_reset_the_scan(self):
        # The title falls back to the serial and the serial is read from RAM, so both can flicker while the
        # game runs. A status poll in between must not drop the session ("Start a scan before editing").
        self.fake.word(0x80010000, 1)
        self.ok('first', bits=32, mode='exact', value=1)
        real_disc = self.fake.disc
        self.fake.disc = ''                                     # disc handle closed for a moment: title -> serial
        self.ok('status')
        self.fake.ram[0xB0:0xD0] = bytes(0x20)                  # boot string overwritten: serial unreadable
        self.fake.disc = real_disc
        self.ok('status')
        self.assertTrue(self.ok('edit', address='0x80010000', value=99, bits=32)['verified'])

    def test_not_booted_gives_a_helpful_error_not_a_scan(self):
        self.fake.ram[0xA0:0xB0] = bytes(16)
        self.assertIn('no PS1 game has booted', self.bad('first', bits=32, mode='unknown'))
        self.assertIsNone(self.ok('processes')['processes'][0]['game'])


class Wrappers(unittest.TestCase):
    def test_only_the_process_that_owns_the_memory_object_is_listed(self):
        def maps(pid):
            return deck_rows() if pid == 13090 else [(0x1000, 0x2000, 'r-xp', 0, '/usr/bin/bash', '5')]
        with patch.object(rd.os, 'listdir', lambda p: ['13090', '12815', '13095']), \
                patch('builtins.open') as op, patch.object(rd.os, 'readlink', side_effect=OSError), \
                patch.object(rd, 'start_time', lambda pid: str(pid)):
            def fake_open(path, *a, **k):
                import io
                name = str(path)
                if name.endswith('/cmdline'):
                    return io.BytesIO(b'/home/deck/Applications/DuckStation.AppImage\0') if '13' in name else io.BytesIO(b'bash\0duckstation.sh\0')
                return io.StringIO('AppRun\n')
            op.side_effect = fake_open
            found = rd.running_duckstation(maps_fn=maps)
        self.assertEqual([p for p, _ in found], [13090])


if __name__ == '__main__':
    unittest.main()
