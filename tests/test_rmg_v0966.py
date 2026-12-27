"""N64 in RMG (alpha.29), against tests/fixtures/n64/fake_rmg.c: a model of mupen64plus's memory layout (RDRAM as
host-native 32-bit words, the boot fingerprint at 0x80000300, the ROM in the same word order), NOT RMG itself.
Covers finding RAM (and not a stale copy), naming the game from the ROM whose boot code matches RAM, scans of every
supported width with N64 addresses, edits, Keep, saved values applied in the background, GameShark text, Memory in
N64 byte order, a 4 MiB game, the Library and the unified Find route."""
import asyncio
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_library_all as library_all  # noqa: E402
import malory_rmg as rmg  # noqa: E402
from malory_mgba_direct import read_process, start_time  # noqa: E402
from malory_target_core import TargetRegistry  # noqa: E402

SOURCE = os.path.join(ROOT, 'tests', 'fixtures', 'n64', 'fake_rmg.c')
SM64 = '635A2BFF-8B022326'


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class RmgTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        cls.exe = os.path.join(cls.build, 'RMG')                    # comm "RMG", like the real one
        subprocess.run(['cc', '-O1', '-o', cls.exe, SOURCE], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def setUp(self, mib=8):
        self.game = subprocess.Popen([self.exe, str(mib)], stdout=subprocess.PIPE, text=True)
        self.rdram, self.rom, self.stale = (int(x, 16) for x in self.game.stdout.readline().split()[:3])
        try:
            read_process(self.game.pid, self.rdram, 4)
        except Exception as exc:                                  # noqa: BLE001
            self.game.kill()
            self.skipTest(f'process memory not readable here: {exc}')
        self.dir = tempfile.mkdtemp()
        rmg.forget(self.game.pid)
        started = start_time(self.game.pid)
        self.svc = rmg.RmgService(settings_dir=self.dir, running_fn=lambda: [(self.game.pid, started)])

    def tearDown(self):
        self.svc.close()
        self.game.kill()
        self.game.wait()
        rmg.forget(self.game.pid)
        shutil.rmtree(self.dir, True)

    def ok(self, action, **args):
        reply = self.svc.request(action, args)
        self.assertTrue(reply['ok'], reply.get('error'))
        return reply['result']

    def n64_word(self, address):
        return struct.unpack('<I', read_process(self.game.pid, self.rdram + (address & 0x1FFFFFFF), 4))[0]

    # ------------------------------------------------------------------ finding the game
    def test_finds_live_ram_and_names_the_game(self):
        self.assertEqual(rmg.emulator_of(self.game.pid), 'RMG')
        self.assertEqual(len(rmg.rdram_candidates(self.game.pid)), 2, 'live RAM + the stale copy both fingerprint')
        status = self.ok('status')
        self.assertEqual(int(status['base'], 16), self.rdram, 'the copy that changes, not the stale one')
        self.assertEqual((status['rom_title'], status['rom_code'], status['game_id'], status['ram_mib']),
                         ('SUPER MARIO 64', 'NSME', SM64, 8))
        self.assertEqual(status['identity_source'], 'memory', 'the ROM whose boot code matches RAM (not the other '
                                                              'game header in memory)')
        self.assertEqual(status['game']['console'], 'N64')

    def test_probe_reports_each_step(self):
        steps = {s['step']: s for s in self.ok('probe')['steps']}
        self.assertTrue(steps['N64 RAM']['ok'])
        self.assertIn('8 MiB · words byte order · found by boot code, the only one that changes',
                      steps['N64 RAM']['detail'])
        self.assertEqual(len(steps['Found from the ROM boot code']['detail'].split(',')), 2, 'live + stale copy')
        self.assertNotIn('Boot fingerprint (0x80000300)', steps, 'not searched: the boot code found RAM')
        self.assertIn('SUPER MARIO 64 · NSME · CRC ' + SM64, steps['ROM in memory']['detail'])
        self.assertIn('SUPER MARIO 64', steps['Game']['detail'])

    # ------------------------------------------------------------------ scans
    def test_every_width_lands_on_the_n64_address(self):
        cases = ((3, '1234', '0x80100000'), (2, str(0x1234), '0x80100012'), (1, '127', '0x80100021'),
                 (5, '2.5', '0x80100050'))
        for type_id, value, address in cases:
            rows = self.ok('first', type=type_id, mode='exact', value=value)['rows']
            self.assertIn(address, [r['address'] for r in rows], (type_id, rows))
        auto = self.ok('first', type=7, mode='exact', value=str(0x1234))['rows']
        self.assertIn(('0x80100012', 16), [(r['address'], r.get('bits')) for r in auto])

    def test_unknown_then_changed_finds_the_frame_counter(self):
        self.ok('first', type=3, mode='unknown')
        for _ in range(4):
            time.sleep(0.05)
            page = self.ok('next', op='changed')
            if page['count'] < 5:
                break
        self.assertIn('0x80100040', [r['address'] for r in page['rows']])

    def test_64_bit_is_refused_clearly(self):
        reply = self.svc.request('first', {'type': 4, 'mode': 'exact', 'value': '1'})
        self.assertFalse(reply['ok'])
        self.assertIn('64-bit values are not supported yet', reply['error'])

    # ------------------------------------------------------------------ edits, Keep, saved values
    def test_edit_writes_n64_order(self):
        self.ok('first', type=2, mode='exact', value=str(0x1234))
        self.ok('edit', address='0x80100012', value=str(0xBEEF), type=2)
        self.assertEqual(self.n64_word(0x80100010) & 0xFFFF, 0xBEEF, 'the low half of the N64 word at 0x80100010')
        self.ok('edit', address='0x80100021', value='9', type=1)
        self.assertEqual((self.n64_word(0x80100020) >> 16) & 0xFF, 9, 'N64 byte 1 of the word')

    def test_keep_holds_a_value_the_game_resets(self):
        self.ok('freeze', address='0x80100030', type=3, value='555')
        time.sleep(0.4)
        seen = {self.n64_word(0x80100030) for _ in range(20) if not time.sleep(0.01)}
        self.assertIn(555, seen, 'kept against the game resetting it to 100')
        self.ok('unfreeze', address='0x80100030')

    def test_saved_value_applies_and_exports(self):
        saved = self.ok('cheat_save', address='0x80100030', type=3, value='777', name='Lives')
        path = os.path.join(self.dir, 'rmg-cheats', SM64 + '.json')
        with open(path) as f:
            stored = json.load(f)
        self.assertEqual((stored[0]['name'], stored[0]['game'], stored[0]['address']),
                         ('Lives', 'SUPER MARIO 64', '0x80100030'))
        time.sleep(0.4)
        self.assertIn(777, {self.n64_word(0x80100030) for _ in range(20) if not time.sleep(0.01)})
        self.assertEqual(self.ok('gameshark')['text'], '# Lives\n81100030 0000\n81100032 0309')
        self.ok('cheat_toggle', id=saved['cheat']['id'])
        groups = library_all.overview(type('C', (), {'list': lambda s: []})(), type('S', (), {'list': lambda s: []})(),
                                      type('T', (), {'titles': lambda s: []})(), os.path.join(self.dir, 'none.json'),
                                      ps3_dir=self.dir)['groups']
        n64 = next(g for g in groups if g['platform'] == 'n64')
        self.assertEqual((n64['platform_name'], n64['game'], n64['key'], n64['items'][0]['name']),
                         ('N64', 'SUPER MARIO 64', SM64, 'Lives'))

    # ------------------------------------------------------------------ Memory
    def test_memory_reads_and_writes_in_n64_byte_order(self):
        page = self.ok('browser-read', address='0x80100000', length=0x24)
        self.assertEqual(page['bytes'][:4], [0x00, 0x00, 0x04, 0xD2], '1234 big-endian')
        self.assertEqual(page['bytes'][0x12:0x14], [0x12, 0x34])
        self.assertEqual(page['bytes'][0x21], 0x7F)
        self.ok('browser-write', address='0x80100021', starttime=page['starttime'], game=page['game'], expected_hex='7F00', new_hex='ABCD')
        self.assertEqual(self.ok('browser-read', address='0x80100020', length=4)['bytes'], [0x00, 0xAB, 0xCD, 0x00])
        uncached = self.ok('browser-read', address='0xA0100000', length=4)
        self.assertEqual((uncached['address'], uncached['bytes']), ('0x80100000', [0, 0, 4, 0xD2]))


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class SmallRam(RmgTest):
    def setUp(self):
        super().setUp(mib=4)

    def test_finds_live_ram_and_names_the_game(self):
        self.assertEqual(self.ok('status')['ram_mib'], 4)
        reply = self.svc.request('browser-read', {'address': '0x80400000', 'length': 4})
        self.assertFalse(reply['ok'])
        self.assertIn('Past the end of N64 RAM (4 MiB', reply['error'])

    # the 8 MiB checks above are not repeated
    test_probe_reports_each_step = test_every_width_lands_on_the_n64_address = None
    test_unknown_then_changed_finds_the_frame_counter = test_64_bit_is_refused_clearly = None
    test_edit_writes_n64_order = test_keep_holds_a_value_the_game_resets = None
    test_saved_value_applies_and_exports = test_memory_reads_and_writes_in_n64_byte_order = None


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class Layouts(unittest.TestCase):
    """alpha.30 (Deck Probe: no fingerprint found in native-word order): RAM is found whatever the emulator's byte order,
    with or without the boot fingerprint (then from the running ROM's boot code), and the ROM in any dump order."""

    def run_layout(self, *args):
        game = subprocess.Popen([RmgTest.exe, *args], stdout=subprocess.PIPE, text=True)
        rdram = int(game.stdout.readline().split()[0], 16)
        try:
            rmg.forget(game.pid)
            svc = rmg.RmgService(settings_dir=tempfile.mkdtemp(), running_fn=lambda: [(game.pid, start_time(game.pid))])
            try:
                status = svc.request('status', {})['result']
                u16 = svc.request('first', {'type': 2, 'mode': 'exact', 'value': str(0x1234)})['result']['rows']
                u8 = svc.request('first', {'type': 1, 'mode': 'exact', 'value': '127'})['result']['rows']
                svc.request('edit', {'address': '0x80100012', 'value': '4096', 'type': 2})
                page = svc.request('browser-read', {'address': '0x80100010', 'length': 4})['result']['bytes']
                return status, rdram, [r['address'] for r in u16], [r['address'] for r in u8], page
            finally:
                svc.close()
        finally:
            game.kill()
            game.wait()

    @classmethod
    def setUpClass(cls):
        RmgTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        RmgTest.tearDownClass()

    def test_every_layout(self):
        found_by = 'boot code, the only one that changes'
        for args, order, mib in ((('8', 'big', 'fp', 'big'), 'big', 8),
                                 (('8', 'words', 'nofp', 'words'), 'words', 4),
                                 (('8', 'big', 'nofp', 'v64'), 'big', 4),
                                 (('4', 'words', 'fp', 'big'), 'words', 4)):
            status, rdram, u16, u8, page = self.run_layout(*args)
            self.assertEqual((int(status['base'], 16), status['byte_order'], status['found_by'], status['ram_mib'],
                              status['rom_title']), (rdram, order, found_by, mib, 'SUPER MARIO 64'), args)
            self.assertEqual((u16, u8), (['0x80100012'], ['0x80100021']), args)
            self.assertEqual(page, [0, 0, 0x10, 0], f'{args}: 4096 written at 0x80100012, read in N64 order')


    def test_cic6103_game_loads_its_boot_code_1_mib_lower(self):
        """Deck (alpha.31): Paper Mario (CIC-6103) came out 1 MiB off. Known chip from the IPL3 CRC32."""
        ipl3 = b''.join(struct.pack('>I', 0x27BD0000 | (i * 104729 & 0xFFFF)) for i in range(0x40, 0x1000, 4))
        crc = zlib.crc32(ipl3) & 0xFFFFFFFF
        saved = dict(rmg.CIC_BY_CRC)
        rmg.CIC_BY_CRC[crc] = ('6103', 0x100000)            # the fixture's stand-in for the real 6103 IPL3
        try:
            status, rdram, u16, u8, _page = self.run_layout('8', 'words', 'nofp', 'words', '0', 'cic6103')
        finally:
            rmg.CIC_BY_CRC.clear()
            rmg.CIC_BY_CRC.update(saved)
        self.assertEqual(int(status['base'], 16), rdram, 'not 1 MiB off')
        self.assertEqual((u16, u8), (['0x80100012'], ['0x80100021']))

    def test_unknown_chip_found_by_where_osmemsize_is(self):
        status, rdram, u16, _u8, _page = self.run_layout('8', 'words', 'fp', 'words', '0', 'cic6103')
        self.assertEqual((int(status['base'], 16), status['ram_mib'], u16), (rdram, 8, ['0x80100012']))

    def test_a_copy_that_follows_the_ram_is_not_chosen(self):
        """Deck (alpha.31): two live copies of RAM. One copied from the other each frame follows it; the real one leads."""
        status, rdram, u16, _u8, _page = self.run_layout('8', 'words', 'fp', 'words', '0', 'copy')
        self.assertEqual(int(status['base'], 16), rdram)
        self.assertIn('the one the other copies follow', status['found_by'])
        self.assertEqual(u16, ['0x80100012'])


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class Speed(unittest.TestCase):
    """alpha.31 (Deck: "it takes forever to even get those 3"): the process list never searches RMG's memory, and the
    search starts with the blocks N64 RAM and ROMs fit in, so big graphics buffers do not slow it down."""

    @classmethod
    def setUpClass(cls):
        RmgTest.setUpClass()

    @classmethod
    def tearDownClass(cls):
        RmgTest.tearDownClass()

    def test_big_buffers_do_not_slow_finding_the_game(self):
        game = subprocess.Popen([RmgTest.exe, '8', 'words', 'fp', 'words', '768'], stdout=subprocess.PIPE, text=True)
        game.stdout.readline()
        try:
            rmg.forget(game.pid)
            searched = []
            svc = rmg.RmgService(running_fn=lambda: [(game.pid, start_time(game.pid))],
                                 locate_fn=lambda pid: searched.append(pid) or rmg.locate_instance(pid))
            started = time.monotonic()
            listed = svc.request('processes', {})['result']['processes']
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual((searched, listed[0]['game']), ([], None), 'listing processes never searches memory')
            started = time.monotonic()
            status = svc.request('status', {})['result']
            self.assertLess(time.monotonic() - started, 2.0, 'quick search: the 768 MiB block is not read')
            self.assertEqual(status['rom_title'], 'SUPER MARIO 64')
            listed = svc.request('processes', {})['result']['processes']
            self.assertEqual(listed[0]['game']['name'], 'SUPER MARIO 64', 'named once found')
            self.assertFalse(rmg.survey(game.pid, quick=True).get('quick') is False)
            svc.close()
        finally:
            game.kill()
            game.wait()


@unittest.skipUnless(shutil.which('cc'), 'needs a C compiler')
class Instant(unittest.TestCase):
    """alpha.32 (Deck: "memory search took seconds... should be instant"): mupen64plus keeps pointers to RAM and the ROM,
    each with its size, in its own statics, so Malory reads them there and searches nothing. The fixture is linked
    against a stand-in libmupen64plus.so (fake_core.c) holding those pointers, a decoy pointer + 8 MiB, and 64 MiB of
    .bss like the Deck's core, with 768 MiB of other memory around. alpha.33 (Deck: 453 ms, the 64 MiB read in
    Python): native pair search, stop at the first region that works, remembered place for the next start."""

    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        here = os.path.join(ROOT, 'tests', 'fixtures', 'n64')
        subprocess.run(['cc', '-O1', '-fPIC', '-shared', '-o', os.path.join(cls.build, 'libmupen64plus.so'),
                        os.path.join(here, 'fake_core.c')], check=True)
        cls.exe = os.path.join(cls.build, 'RMG')
        subprocess.run(['cc', '-O1', '-o', cls.exe, SOURCE, '-Wl,--no-as-needed', '-L' + cls.build, '-lmupen64plus',
                        '-Wl,-rpath,' + cls.build], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def run_game(self, *args):
        game = subprocess.Popen([self.exe, *args], stdout=subprocess.PIPE, text=True)
        self.addCleanup(game.wait)
        self.addCleanup(game.kill)
        rdram = int(game.stdout.readline().split()[0], 16)
        rmg.forget(game.pid)
        self.addCleanup(rmg.forget, game.pid)
        return game, rdram

    def test_ram_and_rom_from_the_core_without_a_search(self):
        for args in (('8', 'words', 'fp', 'words', '768'),
                     ('8', 'words', 'nofp', 'words', '768', 'cic6103,copy'),   # no fingerprint, a copy that follows
                     ('8', 'big', 'nofp', 'v64', '768', 'membase'),
                     ('4', 'words', 'fp', 'big', '768')):
            game, rdram = self.run_game(*args)
            rmg._HINTS.clear()
            started = time.monotonic()
            seen = rmg.survey(game.pid)
            took = time.monotonic() - started
            self.assertEqual(seen['stages'], ["no search: the core's RAM pointer"], args)
            self.assertEqual([b for b, _s, _o in seen['boot']], [rdram], f'{args}: not the decoy, stale copy or copy')
            self.assertLess(took, 0.05, f'{args}: {took * 1000:.0f} ms')
            inst = rmg.locate_instance(game.pid)
            self.assertEqual((inst.base, inst.size >> 20, inst.found_by, inst.title, inst.source),
                             (rdram, int(args[0]), "the core's RAM pointer (remembered place)", 'SUPER MARIO 64',
                              'memory'), f'{args}: the second look reads the place the first one found')

    def test_next_start_reads_the_remembered_place(self):
        game, rdram = self.run_game('8', 'words', 'fp', 'words', '0')
        rmg._HINTS.clear()
        self.assertEqual(rmg.survey(game.pid)['stages'], ["no search: the core's RAM pointer"])
        game.kill()
        again, rdram2 = self.run_game('4', 'big', 'nofp', 'v64', '0', 'membase')    # another start, other layout
        started = time.monotonic()
        seen = rmg.survey(again.pid)
        self.assertLess(time.monotonic() - started, 0.02)
        self.assertEqual((seen['stages'], [b for b, _s, _o in seen['boot']]),
                         (["no search: the core's RAM pointer (remembered place)"], [rdram2]))
        rmg._HINTS[next(iter(rmg._HINTS))] = (0, None)                               # a wrong place: checked, not trusted
        rmg.forget(again.pid)
        self.assertEqual(rmg.survey(again.pid)['stages'], ["no search: the core's RAM pointer"])

    def test_probe_says_nothing_was_searched(self):
        game, rdram = self.run_game('8', 'words', 'nofp', 'words', '768')
        steps = {s['step']: s for s in rmg.probe(game.pid)}
        self.assertIn("nothing searched: the core's RAM pointer", steps['Memory searched']['detail'])
        self.assertEqual(steps['Found without a search']['detail'], f'0x{rdram:X} 8 MiB words')
        self.assertIn('8 MiB · words byte order · found by the core\'s RAM pointer', steps['N64 RAM']['detail'])

    def test_falls_back_to_the_search_when_the_core_holds_no_pointer(self):
        game, rdram = self.run_game('8', 'words', 'fp', 'words', '0')
        regions = rmg.core_region(rmg.maps(game.pid))
        self.assertTrue(regions)
        inst = rmg.locate_instance(game.pid, maps_fn=lambda pid: [r for r in rmg.maps(pid)
                                                                  if 'mupen64plus' not in r[3]])
        self.assertEqual((inst.base, inst.found_by), (rdram, 'boot code, the only one that changes'))


class Units(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(rmg.n64_offset('0x80123456'), 0x123456)
        self.assertEqual(rmg.n64_offset('0xA0123456'), 0x123456)
        self.assertEqual(rmg.n64_offset('0x00123456'), 0x123456)
        with self.assertRaises(ValueError):
            rmg.n64_offset('0x90000000')
        with self.assertRaises(ValueError):
            rmg.n64_offset('0x80100001', width=2)
        self.assertEqual([rmg.host_offset(0x13, w) for w in (1, 2)], [0x10, 0x11])
        self.assertEqual(rmg.host_offset(0x12, 2), 0x10)

    def test_rom_file_in_every_dump_order(self):
        be = bytearray(64)
        be[0:4] = b'\x80\x37\x12\x40'
        struct.pack_into('>IIII', be, 8, 0x80000400, 0x1444, 0x635A2BFF, 0x8B022326)
        be[0x20:0x34] = b'SUPER MARIO 64      '
        be[0x3B:0x3F] = b'NSME'
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        dumps = {'a.z64': bytes(be), 'a.v64': b''.join(be[i:i + 2][::-1] for i in range(0, 64, 2)),
                 'a.n64': b''.join(be[i:i + 4][::-1] for i in range(0, 64, 4))}
        for name, data in dumps.items():
            with open(os.path.join(folder, name), 'wb') as f:
                f.write(data)
            head = rmg.rom_file_header(os.path.join(folder, name))
            self.assertEqual((head['name'], head['code'], head['game_id']), ('SUPER MARIO 64', 'NSME', SM64), name)

    def test_unified_find_route(self):
        seen = []

        async def scan(action, args):
            seen.append((action, args))
            return {'ok': True, 'result': {'rows': [], 'count': 0, 'page': 1, 'pages': 1}}
        reg = TargetRegistry(start_probe=lambda pid: '1')
        reg.register('rmg', scan=scan)
        spec = next(t for t in reg.catalog()['targets'] if t['id'] == 'rmg')
        self.assertEqual((spec['system'], spec['debugger']), ('N64', False))
        asyncio.run(reg.call('rmg', 'scan', 'first', {'value_type': 'u16', 'mode': 'exact', 'value': '5'}, unified=True))
        asyncio.run(reg.call('rmg', 'scan', 'first', {'value_type': 'auto', 'mode': 'exact', 'value': '5'}, unified=True))
        self.assertEqual([(a, x['type']) for a, x in seen], [('first', 2), ('first', 7)])


if __name__ == '__main__':
    unittest.main()
