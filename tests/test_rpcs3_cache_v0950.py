"""RPCS3 compiled-code cache inspector: finds <cache>/cache/<serial>/ppu-*, reads plain and gzip ELF objects."""
import gzip
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import malory_rpcs3_cache as C  # noqa: E402


class CacheInspect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cc = shutil.which('cc') or shutil.which('gcc')
        if not cc:
            raise unittest.SkipTest('no C compiler')
        cls.dir = tempfile.mkdtemp(prefix='rp-ppucache-')
        src = os.path.join(cls.dir, 'm.c')
        with open(src, 'w') as f:
            f.write('void __0x10400(void) {}\nvoid __0x10404(void) {}\nvoid __0x10800(void) {}\nvoid helper(void) {}\n')
        cls.obj = os.path.join(cls.dir, 'm.o')
        subprocess.run([cc, '-c', '-O1', '-o', cls.obj, src], check=True)

    def make_game(self, compress):
        home = tempfile.mkdtemp(prefix='rp-home-')
        self.addCleanup(shutil.rmtree, home, True)
        mod = os.path.join(home, '.cache', 'rpcs3', 'cache', 'BLUS30001', 'ppu-abc123-EBOOT.BIN')
        os.makedirs(mod)
        data = open(self.obj, 'rb').read()
        with open(os.path.join(mod, 'v7-kusa-0001.obj' + ('.gz' if compress else '')), 'wb') as f:
            f.write(gzip.compress(data) if compress else data)
        with open(os.path.join(mod, 'v7-kusa-0002.obj'), 'wb') as f:
            f.write(b'\x28\xb5\x2f\xfd' + bytes(60))
        proc = subprocess.Popen(['sleep', '30'], env={'HOME': home, 'PATH': os.environ.get('PATH', '')})
        self.addCleanup(proc.kill)
        time.sleep(0.05)
        return proc.pid

    def test_plain_and_gzip_objects(self):
        for compress in (False, True):
            with self.subTest(gzip=compress):
                report = C.inspect(self.make_game(compress), 'BLUS30001')
                self.assertTrue(report['ok'], report)
                self.assertEqual(report['modules'][0]['pieces'], 3, 'helper() is not a piece')
                self.assertIn('ppu-abc123-EBOOT.BIN', report['detail'])
                self.assertIn('1 zstd', report['detail'])

    def test_pieces_parsed_with_addresses(self):
        pieces = C.elf_pieces(open(self.obj, 'rb').read())
        self.assertEqual(sorted(pieces), [0x10400, 0x10404, 0x10800])

    def test_missing_game_folder_is_explained(self):
        report = C.inspect(self.make_game(False), 'BLES99999')
        self.assertFalse(report['ok'])
        self.assertIn('No cache folder for BLES99999', report['detail'])
        self.assertIn('BLUS30001', report['detail'])


if __name__ == '__main__':
    unittest.main()
