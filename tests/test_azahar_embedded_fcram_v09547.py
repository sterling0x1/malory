"""Azahar FCRAM inside a larger block (0.9.5-alpha.47, Steam Deck report 3 Dec 2026).

The Deck showed "no 256 MiB FCRAM block (largest block 274 MiB)": FCRAM no longer has a 256 MiB allocation of its
own. The fixture puts FCRAM at a page offset inside one 274 MiB anonymous block; discovery must find the offset from
the page table and everything (scan, edit, browser) must work as before.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, 'tests')]
import malory_azahar as A  # noqa: E402
from test_azahar_v090 import CC, Fixture, _build  # noqa: E402


class EmbeddedFixture(Fixture):
    def __init__(self, path, offset):
        self.proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     env=dict(os.environ, AZ_FCRAM_OFFSET=hex(offset)))
        assert self.proc.stdout.readline().strip() == 'ready'
        info = self.cmd('info').split()
        self.fcram, self.table, self.pid = int(info[1], 16), int(info[3], 16), int(info[5])


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class EmbeddedFcram(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='rp-azahar-embedded-')
        cls.fixture_path, cls.simd, cls.ref = _build(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def check(self, offset):
        fx = EmbeddedFixture(self.fixture_path, offset)
        svc = A.AzaharService(os.path.join(self.tmp, f'scratch{offset}'), library=self.simd)
        svc._selected = fx.pid
        try:
            status = svc.request('diagnose', {})
            self.assertTrue(status['ok'], status)
            status = status['result']
            self.assertEqual(status['fcram'], f'0x{fx.fcram:X}')
            self.assertIn('inside a larger block', status['fcram_method'])
            self.assertEqual(status['page_table'], f'0x{fx.table:X}')
            first = svc.request('first', {'type': 3, 'mode': 'exact', 'value': '1234'})
            self.assertTrue(first['ok'], first)
            self.assertIn('0x08000100', [r['address'] for r in first['result']['rows']])
            page = svc.request('browser-read', {'address': '0x08000100', 'length': 4})['result']
            reply = svc.request('browser-write', {'address': '0x08000100', 'starttime': page['starttime'],
                                                  'game': page['game'], 'expected_hex': 'D2040000',
                                                  'new_hex': '39300000'})
            self.assertTrue(reply['ok'], reply)
            self.assertEqual(fx.get(0x08000100, 4), 12345)
        finally:
            svc.close()
            fx.close()

    def test_fcram_at_the_start_of_the_block(self):
        self.check(0)

    def test_fcram_at_an_offset_inside_the_block(self):
        self.check(0x01200000)

    def test_fcram_at_the_end_of_the_block(self):
        self.check((274 << 20) - 0x10000000)


if __name__ == '__main__':
    unittest.main()


class TitleWithoutMemory(unittest.TestCase):
    """The bound card names the game even while 3DS memory is not found (the finder already could)."""

    def test_status_names_the_game_when_discovery_fails(self):
        from unittest import mock
        svc = A.AzaharService.__new__(A.AzaharService)
        svc._selected, svc._target = 916166, None
        svc._peek_cache = {}

        def fail(*_a, **_k):
            raise A.AzaharError('no 256 MiB FCRAM block')
        svc._discover = fail
        proc = {'pid': 916166, 'starttime': '1', 'kind': 'azahar', 'name': 'AppRun.wrapped'}
        with mock.patch.object(A, 'find_emulators', return_value=[proc]), \
                mock.patch.object(A, 'identify_process',
                                  return_value={'game': {'name': 'Pokémon Ultra Sun', 'title_id': '00040000001B5000'}}), \
                mock.patch.object(A, 'game_files', return_value=()):
            status = svc._do_status({})
            self.assertEqual(status['game']['name'], 'Pokémon Ultra Sun')
            self.assertFalse(status['memory'])
            with self.assertRaises(A.AzaharError):
                svc._do_status({'force': True})          # an explicit connect still reports the failure


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class SplitFcram(unittest.TestCase):
    """Azahar 2126.2 on the Deck: FCRAM is one glibc allocation, but the kernel lists it as two 128 MiB mappings."""

    def test_split_mappings_are_joined(self):
        tmp = tempfile.mkdtemp(prefix='rp-azahar-split-')
        try:
            path, simd, _ref = _build(tmp)
            proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                    env=dict(os.environ, AZ_SPLIT_FCRAM='1'))
            fx = Fixture.__new__(Fixture)
            fx.proc = proc
            self.assertEqual(proc.stdout.readline().strip(), 'ready')
            info = fx.cmd('info').split()
            fx.fcram, fx.table, fx.pid = int(info[1], 16), int(info[3], 16), int(info[5])
            sizes = [e - s for s, e, p, n in A._maps(fx.pid) if s <= fx.fcram + 0x0C000000 < e or s <= fx.fcram < e]
            self.assertTrue(all(size < A.FCRAM_SIZE for size in sizes), f'fixture did not split FCRAM: {sizes}')
            svc = A.AzaharService(os.path.join(tmp, 'scratch'), library=simd)
            svc._selected = fx.pid
            try:
                status = svc.request('diagnose', {})
                self.assertTrue(status['ok'], status)
                self.assertEqual(status['result']['fcram'], f'0x{fx.fcram:X}')
                self.assertEqual(status['result']['fcram_method'], 'glibc chunk header')
            finally:
                svc.close()
                fx.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class NewerGlibcHeader(unittest.TestCase):
    """Steam Deck memory map (3 Dec 2026): the FCRAM block starts with size word 0x10000FF2, not 0x10001002."""

    def test_header_without_the_chunk_header_size(self):
        tmp = tempfile.mkdtemp(prefix='rp-azahar-glibc-')
        try:
            path, simd, _ref = _build(tmp)
            proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                    env=dict(os.environ, AZ_HEADER_WORD='0x10000FF2', AZ_SPLIT_FCRAM='1'))
            fx = Fixture.__new__(Fixture)
            fx.proc = proc
            self.assertEqual(proc.stdout.readline().strip(), 'ready')
            info = fx.cmd('info').split()
            fx.fcram, fx.table, fx.pid = int(info[1], 16), int(info[3], 16), int(info[5])
            svc = A.AzaharService(os.path.join(tmp, 'scratch'), library=simd)
            svc._selected = fx.pid
            try:
                status = svc.request('diagnose', {})
                self.assertTrue(status['ok'], status)
                self.assertEqual(status['result']['fcram'], f'0x{fx.fcram:X}')
                self.assertIn('newer glibc', status['result']['fcram_method'])
                self.assertEqual(status['result']['page_table'], f'0x{fx.table:X}')
            finally:
                svc.close()
                fx.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
