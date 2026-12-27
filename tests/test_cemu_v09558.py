"""0.9.5-alpha.58: Cemu (Wii U) Find on any Cemu build: the base from the log only when the memory map agrees,
else from the map alone (fixed Cemu areas, merged mappings allowed); game identity from Cemu's log and title list
cache; only game areas scanned; Wii U title ids as the Library key. Lab: tools/cemu_lab (Cemu 2.2 and 2.6)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_cemu as cemu  # noqa: E402

BASE = 0x7F435C000000
# The lab layout (Cemu 2.6, homebrew ELF): adjacent areas with the same protection are merged
LAB = [(0x10000, 0xF0000, 'rw-p'), (0x100000, 0x700000, '---p'), (0x800000, 0x800000, 'rw-p'),
       (0x1000000, 0x800000, '---p'), (0x1800000, 0x400000, 'rw-p'), (0x1C00000, 0x400000, '---p'),
       (0x2000000, 0x4E000000, 'rw-p'), (0x50000000, 0x90000000, '---p'), (0xE0000000, 0x4000000, 'rw-p'),
       (0xE4000000, 0x4000000, '---p'), (0xE8000000, 0x2000000, 'rw-p'), (0xEA000000, 0xA000000, '---p'),
       (0xF4000000, 0x6000000, 'rw-p'), (0xFA000000, 0x5C00000, '---p'), (0xFFC00000, 0x5000, 'rw-p'),
       (0xFFC05000, 0x3FB000, '---p'), (0xFFFFF000, 0x22000, 'rw-p')]


def rows(base=BASE, extra=()):
    out = [(base + a, base + a + n, p, '') for a, n, p in LAB]
    return out + list(extra)


LOG = """[13:39:32.831] ------- Init Cemu 2.6 -------
[13:39:32.831] Init Wii U memory space (base: 0x00007f435c000000)
[13:39:35.862] ------- Loaded title -------
[13:39:35.862] TitleId: 00050000-10145d00
[13:39:35.862] TitleVersion: v208
[13:39:35.862] RPX hash (updated): 238aa4d6
"""


class Base(unittest.TestCase):
    def test_logged_base_used_when_the_map_agrees(self):
        info = cemu.parse_log(LOG)
        self.assertEqual((info['base'], info['title_id'], info['version'], info['rpx_hash']),
                         (BASE, '0005000010145D00', '208', '238aa4d6'))
        self.assertEqual(cemu.locate_base(rows(), info['base']), BASE)

    def test_map_alone_finds_the_base_and_a_stale_log_is_ignored(self):
        self.assertEqual(cemu.locate_base(rows(), None), BASE)
        self.assertEqual(cemu.locate_base(rows(), BASE + 0x1000000), BASE)    # an old session's base

    def test_unrelated_big_mappings_do_not_fit(self):
        junk = [(0x7F0000000000, 0x7F0100000000, 'rw-p', ''), (0x7F00F4000000, 0x7F00F6000000, 'rw-p', '')]
        with self.assertRaises(cemu.CemuError):
            cemu.locate_base(junk, None)
        self.assertEqual(cemu.locate_base(rows() + junk, None), BASE)

    def test_thousands_of_mappings_stay_fast(self):
        # alpha.59 (Deck report): with a real game Cemu has thousands of mappings; the first map-only search was
        # quadratic (8 000 extra mappings: 14 s of CPU per call) and starved every other backend's discovery.
        import time
        extra = [(0x100000000000 + i * 0x2000, 0x100000000000 + i * 0x2000 + 0x1000, 'rw-p', '') for i in range(50000)]
        start = time.monotonic()
        self.assertEqual(cemu.locate_base(rows() + extra, None), BASE)
        self.assertEqual(cemu.locate_base(rows() + extra, BASE), BASE)
        self.assertLess(time.monotonic() - start, 1.0)

    def test_two_cemu_windows_are_refused(self):
        with self.assertRaises(cemu.CemuError):
            cemu.locate_base(rows() + rows(BASE + (1 << 36)), None)


class Identity(unittest.TestCase):
    def test_title_name_from_the_title_list_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, 'log.txt')
            Path(log).write_text(LOG)
            Path(tmp, 'title_list_cache.xml').write_text(
                '<?xml version="1.0"?><title_list><title titleId="0005000010145d00" version="208">'
                '<name>Super Mario 3D World</name></title></title_list>')
            self.assertEqual(cemu.title_name(log, '0005000010145D00'), 'Super Mario 3D World')
            self.assertEqual(cemu.title_name(log, '0005000010101E00'), '')


class Service(unittest.TestCase):
    def service(self):
        inst = cemu.Instance(5, 99, BASE, '0005000010145D00', 'Super Mario 3D World', '208', '238aa4d6')
        memory = {}
        svc = cemu.CemuService(settings_dir=tempfile.mkdtemp(), running_fn=lambda: [(5, 99)],
                               locate_fn=lambda pid: inst, maps_fn=lambda pid: rows(),
                               read_fn=lambda pid, at, n: bytes(memory.get(at + i, 0) for i in range(n)),
                               write_fn=lambda pid, at, data: memory.update({at + i: b for i, b in enumerate(data)}))
        return svc, memory

    def test_scans_only_game_areas(self):
        svc, _ = self.service()
        spans = svc._regions(svc.instance())
        self.assertEqual(spans, [(0x800000, 0x1000000), (0x10000000, 0x50000000), (0xF4000000, 0xF6000000)])
        self.assertEqual((cemu.region_name(0x10001000), cemu.region_name(0xF4000010), cemu.region_name(0x02000000)),
                         ('MEM2', 'MEM1', 'TEXT'))

    def test_big_endian_edit_freeze_library_and_messages(self):
        svc, memory = self.service()
        reply = svc.request('edit', {'address': '0x10000010', 'type': 3, 'value': '305419896'})
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(bytes(memory[BASE + 0x10000010 + i] for i in range(4)), bytes.fromhex('12345678'))
        saved = svc.request('cheat_save', {'address': '0x10000010', 'type': 3, 'value': '7', 'name': 'Lives'})
        self.assertEqual(saved['result']['serial'], '0005000010145D00')
        self.assertTrue(os.path.exists(os.path.join(svc.cheat_dir, '0005000010145D00.json')))
        self.assertIn('Wii U', svc.request('browser-read', {'address': '0x10000010', 'length': 4})['result']['region'])
        self.assertEqual(svc.request('select-process', {'pid': 9})['error'], 'That process is not a running Cemu emulator')
        bad = svc.request('edit', {'address': 'nope', 'type': 3, 'value': '1'})
        self.assertIn('Wii U address', bad['error'])
        from unittest.mock import patch
        with patch.object(cemu, 'log_path', lambda pid: '/x/log.txt'), patch.object(cemu, 'read_log', lambda p, n=0: LOG), \
                patch.object(cemu, 'title_name', lambda p, t: 'Super Mario 3D World'):
            game = svc._game_of(5)        # listing reads the log only, never the memory map (alpha.60)
        self.assertEqual((game['name'], game['title_id'], game['version']), ('Super Mario 3D World', '0005000010145D00', 'v208'))


if __name__ == '__main__':
    unittest.main()
