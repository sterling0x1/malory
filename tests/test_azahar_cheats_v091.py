"""3DS game identification, Gateway engine, cheat library, runner and Azahar import/export."""
import ctypes
import ctypes.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
import base64

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import malory_azahar as A  # noqa: E402
import malory_azahar_cheats as C  # noqa: E402
from malory_azahar_game import identify_file, identify_process, parse_smdh  # noqa: E402
from test_azahar_v090 import CC, Fixture, _build  # noqa: E402

TITLE = 0x0004000000055D00


# ------------------------------------------------------------------ ROM builders
def smdh(short='Pokémon X', long_='Pokémon X', publisher='Nintendo', red_pixel=(1, 0)):
    data = bytearray(0x36C0)
    data[:4] = b'SMDH'
    for lang in range(16):
        base = 8 + lang * 0x200
        if lang in (0, 1):
            data[base:base + 0x80] = short.encode('utf-16-le').ljust(0x80, b'\0')
            data[base + 0x80:base + 0x180] = long_.encode('utf-16-le').ljust(0x100, b'\0')
            data[base + 0x180:base + 0x200] = publisher.encode('utf-16-le').ljust(0x80, b'\0')
    # Large icon, tile (0,0): find the Morton index of red_pixel and set it pure red.
    x, y = red_pixel
    k = (x & 1) | ((y & 1) << 1) | ((x & 2) << 1) | ((y & 2) << 2) | ((x & 4) << 2) | ((y & 4) << 3)
    struct.pack_into('<H', data, 0x24C0 + 2 * k, 0xF800)
    return bytes(data)


def ncch(program_id=TITLE, product='CTR-P-EKJA', encrypted=False, icon=None):
    icon = smdh() if icon is None else icon
    exefs = bytearray(0x200)
    exefs[0:8] = b'.code\0\0\0'
    struct.pack_into('<II', exefs, 8, 0, 0x200)
    exefs[16:24] = b'icon\0\0\0\0'
    struct.pack_into('<II', exefs, 24, 0x200, len(icon))
    exefs += b'\x00' * 0x200 + icon
    head = bytearray(0x200)
    head[0x100:0x104] = b'NCCH'
    struct.pack_into('<Q', head, 0x118, program_id)
    head[0x150:0x150 + len(product)] = product.encode()
    head[0x188 + 7] = 0 if encrypted else 0x4
    struct.pack_into('<II', head, 0x1A0, 1, len(exefs) // 0x200 + 1)
    return bytes(head) + bytes(exefs)


def ncsd(media_id=TITLE, **kw):
    part = ncch(**kw)
    head = bytearray(0x4000)
    head[0x100:0x104] = b'NCSD'
    struct.pack_into('<Q', head, 0x108, media_id)
    struct.pack_into('<II', head, 0x120, 0x4000 // 0x200, len(part) // 0x200 + 1)
    return bytes(head) + part


def z3ds(payload, magic=b'NCSD'):
    lib = ctypes.CDLL(ctypes.util.find_library('zstd') or 'libzstd.so.1')
    lib.ZSTD_compressBound.restype = ctypes.c_size_t
    lib.ZSTD_compress.restype = ctypes.c_size_t
    lib.ZSTD_compress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    out = ctypes.create_string_buffer(lib.ZSTD_compressBound(len(payload)))
    n = lib.ZSTD_compress(out, len(out), payload, len(payload), 3)
    meta = b'\x01' + b'\0' * 15  # opaque metadata block (skipped)
    header = b'Z3DS' + magic + struct.pack('<BBHIQQ', 1, 0, 0x20, len(meta), n, len(payload))
    return header + meta + out.raw[:n]


def tdsx(icon):
    head = bytearray(0x2C)
    head[:4] = b'3DSX'
    struct.pack_into('<H', head, 4, 0x2C)
    struct.pack_into('<II', head, 0x20, 0x2C, len(icon))
    return bytes(head) + icon


def png_pixel(data_url, x, y):
    png = base64.b64decode(data_url.split(',', 1)[1])
    at, idat = 8, b''
    while at < len(png):
        length, kind = struct.unpack('>I4s', png[at:at + 8])
        if kind == b'IDAT':
            idat += png[at + 8:at + 8 + length]
        at += 12 + length
    raw = zlib.decompress(idat)
    row = raw[y * (48 * 3 + 1) + 1:(y + 1) * (48 * 3 + 1)]
    return tuple(row[x * 3:x * 3 + 3])


class FakeMem:
    def __init__(self):
        self.bytes = {}
        self.writes = []

    def read(self, vaddr, width):
        return int.from_bytes(bytes(self.bytes.get(vaddr + i, 0) for i in range(width)), 'little')

    def write(self, vaddr, width, value):
        self.writes.append((vaddr, width, value))
        for i, b in enumerate(value.to_bytes(width, 'little')):
            self.bytes[vaddr + i] = b

    def set(self, vaddr, width, value):
        for i, b in enumerate(value.to_bytes(width, 'little')):
            self.bytes[vaddr + i] = b


class IdentifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='rp-id-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ident(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, 'wb') as handle:
            handle.write(data)
        with open(path, 'rb') as handle:
            return identify_file(handle, path)

    def test_ncsd_title_name_publisher_icon(self):
        info = self.ident('Pokemon X.3ds', ncsd())
        self.assertEqual((info['title_id'], info['product_code'], info['name'], info['publisher']),
                         ('0004000000055D00', 'CTR-P-EKJA', 'Pokémon X', 'Nintendo'))
        self.assertEqual(png_pixel(info['icon'], 1, 0), (255, 0, 0), '3DS icon tiling decoded')
        self.assertEqual(png_pixel(info['icon'], 0, 0), (0, 0, 0))

    def test_icon_tiling_beyond_first_tile(self):
        info = parse_smdh(smdh(red_pixel=(5, 6)))
        self.assertEqual(png_pixel(info['icon'], 5, 6), (255, 0, 0))

    def test_cxi_z3ds_3dsx_encrypted_and_installed_app(self):
        self.assertEqual(self.ident('game.cxi', ncch())['title_id'], '0004000000055D00')
        z = self.ident('game.zcci', z3ds(ncsd()))
        self.assertTrue(z['compressed'])
        self.assertEqual((z['title_id'], z['name']), ('0004000000055D00', 'Pokémon X'))
        h = self.ident('hello.3dsx', tdsx(smdh('Hello', 'Hello homebrew', 'Me')))
        self.assertEqual((h['title_id'], h['name'], h['product_code']), (None, 'Hello homebrew', 'homebrew'))
        e = self.ident('Secret Game.cci', ncsd(encrypted=True))
        self.assertEqual((e['title_id'], e['name'], e['encrypted']), ('0004000000055D00', 'Secret Game', True))
        app_dir = os.path.join(self.tmp, 'title/00040000/0011c400/content')
        os.makedirs(app_dir)
        a = self.ident('title/00040000/0011c400/content/00000000.app', ncch(program_id=0x000400000011C400))
        self.assertEqual(a['title_id'], '000400000011C400')
        self.assertIsNone(self.ident('notes.3ds', b'not a rom' * 100))


class GatewayEngineTest(unittest.TestCase):
    def run_code(self, code, mem=None):
        mem = mem or FakeMem()
        C.execute(C.parse_code(code), mem)
        return mem

    def test_writes_and_offset(self):
        m = self.run_code('08000100 000003E7\n18000104 0000BEEF\n28000106 000000AA')
        self.assertEqual((m.read(0x08000100, 4), m.read(0x08000104, 2), m.read(0x08000106, 1)), (999, 0xBEEF, 0xAA))
        m = self.run_code('D3000000 10000000 24000010 000000FF D2000000 00000000')
        self.assertEqual(m.read(0x14000010, 1), 0xFF)

    def test_write_only_when_different(self):
        m = FakeMem()
        m.set(0x08000000, 4, 5)
        self.run_code('08000000 00000005', m)
        self.assertEqual(m.writes, [])

    def test_conditionals_and_endif(self):
        m = FakeMem()
        m.set(0x08000000, 4, 7)
        self.run_code('58000000 00000007 08000010 00000001 D0000000 00000000 08000014 00000002', m)
        self.assertEqual((m.read(0x08000010, 4), m.read(0x08000014, 4)), (1, 2))
        m = FakeMem()
        m.set(0x08000000, 4, 8)
        self.run_code('58000000 00000007 08000010 00000001 D0000000 00000000 08000014 00000002', m)
        self.assertEqual((m.read(0x08000010, 4), m.read(0x08000014, 4)), (0, 2), 'false IF skips to ENDIF')
        m = FakeMem()
        m.set(0x08000000, 2, 0x12F0)
        self.run_code('98000000 00FF1200 08000010 00000001 D0000000 00000000', m)  # mask high byte only
        self.assertEqual(m.read(0x08000010, 4), 1)

    def test_pointer_load_offset(self):
        m = FakeMem()
        m.set(0x08000000, 4, 0x08100000)
        self.run_code('B8000000 00000000 00000020 0000002A D2000000 00000000', m)
        self.assertEqual(m.read(0x08100020, 4), 42)

    def test_register_incremental_writes_and_loads(self):
        m = FakeMem()
        m.set(0x08000000, 4, 0x55)
        self.run_code('D9000000 08000000 D4000000 00000001 D3000000 08000100 D6000000 00000000 D6000000 00000000', m)
        self.assertEqual((m.read(0x08000100, 4), m.read(0x08000104, 4)), (0x56, 0x56))

    def test_loop_matches_azahar(self):
        # Azahar's LoopOp/LoopExecuteVariant re-enter the C line, so C0000000 00000002 runs 3 times.
        m = self.run_code('D3000000 08000000 D5000000 00000007 C0000000 00000002 D8000000 00000000 D1000000 00000000')
        self.assertEqual([m.read(0x08000000 + i, 1) for i in range(4)], [7, 7, 7, 0])

    def test_patch_copy(self):
        m = self.run_code('E8000000 00000006 11223344 55667788')
        self.assertEqual(m.read(0x08000000, 4), 0x11223344)
        self.assertEqual(m.read(0x08000004, 2), 0x7788, 'tail bytes come from the value word')

    def test_joker_is_skipped_and_reported(self):
        lines = C.parse_code('DD000000 00000001 08000000 00000001 D0000000 00000000')
        m = FakeMem()
        C.execute(lines, m)
        self.assertEqual(m.read(0x08000000, 4), 0)
        self.assertTrue(C.uses_joker(lines))
        self.assertTrue(C.touches_code(C.parse_code('00100000 E3A00001')))

    def test_azahar_file_roundtrip(self):
        text = '[Max money]\n*citra_enabled\n*by me\n08000100 0098967F\n\n[Off]\n28000000 00000001\n'
        path = os.path.join(tempfile.mkdtemp(), 'x.txt')
        with open(path, 'w') as handle:
            handle.write(text)
        cheats = C.read_azahar_file(path)
        self.assertEqual([(c['name'], c['enabled'], c['notes']) for c in cheats],
                         [('Max money', True, 'by me'), ('Off', False, '')])
        self.assertEqual(C.format_azahar_file(cheats).count('['), 2)
        self.assertIn('*citra_enabled\n*by me\n08000100 0098967F', C.format_azahar_file(cheats))


@unittest.skipUnless(CC and sys.platform.startswith('linux'), 'needs a C compiler and Linux')
class CheatServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='rp-cheats-')
        fixture, cls.simd, _ = _build(cls.tmp)
        cls.user = os.path.join(cls.tmp, 'home/.local/share/azahar-emu')
        os.makedirs(os.path.join(cls.user, 'log'))
        cls.rom = os.path.join(cls.tmp, 'Pokemon X.3ds')
        with open(cls.rom, 'wb') as handle:
            handle.write(ncsd())
        proc = subprocess.Popen([fixture, cls.rom, os.path.join(cls.user, 'log/azahar_log.txt')],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        cls.fx = Fixture.__new__(Fixture)
        cls.fx.proc = proc
        assert proc.stdout.readline().strip() == 'ready'
        info = cls.fx.cmd('info').split()
        cls.fx.fcram, cls.fx.table, cls.fx.pid = int(info[1], 16), int(info[3], 16), int(info[5])

    @classmethod
    def tearDownClass(cls):
        cls.fx.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        shutil.rmtree(os.path.join(self.tmp, 'lib'), ignore_errors=True)
        self.svc = A.AzaharService(os.path.join(self.tmp, 'scratch'), library=self.simd,
                                   cheats_dir=os.path.join(self.tmp, 'lib'), user_home=os.path.join(self.tmp, 'home'))
        self.svc._selected = self.fx.pid

    def tearDown(self):
        self.svc.close()

    def ok(self, action, args=None):
        reply = self.svc.request(action, args or {})
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def test_process_identification_and_status(self):
        found = identify_process(self.fx.pid)
        self.assertEqual(found['game']['title_id'], '0004000000055D00')
        self.assertEqual(os.path.realpath(found['user_dir']), os.path.realpath(self.user))
        status = self.ok('status', {'force': True})
        self.assertEqual((status['game']['name'], status['game']['title_id']), ('Pokémon X', '0004000000055D00'))
        self.assertTrue(status['game']['icon'].startswith('data:image/png;base64,'))

    def test_value_cheat_runs_in_background_and_toggles(self):
        self.fx.set(0x08000100, 4, 1234)
        made = self.ok('cheat-from-address', {'address': '0x08000100', 'type': 3, 'value': '9999999', 'name': 'Max money'})
        cid = made['cheat']['id']
        self.fx.set(0x08000100, 4, 5)
        time.sleep(0.4)
        self.assertEqual(self.fx.get(0x08000100, 4), 9999999, 'runner keeps it applied')
        listing = self.ok('cheats')
        self.assertEqual(listing['game']['name'], 'Pokémon X')
        self.assertEqual([(c['name'], c['enabled']) for c in listing['cheats']], [('Max money', True)])
        self.assertTrue(listing['cheats'][0]['runtime']['ok'])
        self.ok('cheat-toggle', {'id': cid, 'enabled': False})
        self.fx.set(0x08000100, 4, 5)
        time.sleep(0.3)
        self.assertEqual(self.fx.get(0x08000100, 4), 5, 'disabled cheats stop applying')
        self.ok('cheat-update', {'id': cid, 'value': '0000000777', 'name': 'Money 777'})
        self.ok('cheat-toggle', {'id': cid, 'enabled': True})
        time.sleep(0.3)
        self.assertEqual(self.fx.get(0x08000100, 4), 777)
        self.ok('cheat-delete', {'id': cid})
        self.assertEqual(self.ok('cheats')['cheats'], [])

    def test_gateway_cheat_with_linear_offset(self):
        added = self.ok('cheat-add-gateway', {'name': 'Linear byte', 'code': 'D3000000 10000000 24000010 000000FF D2000000 00000000'})
        self.assertEqual(added['cheat']['lines'], 3)
        self.ok('cheat-toggle', {'id': added['cheat']['id'], 'enabled': True})
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x14000010, 1), 0xFF)
        bad = self.svc.request('cheat-add-gateway', {'name': 'x', 'code': '1234'})
        self.assertFalse(bad['ok'])

    def test_code_writes_use_gdb_hook(self):
        calls = []
        self.svc.set_code_writer(lambda vaddr, data: calls.append((vaddr, data)) or True)
        added = self.ok('cheat-add-gateway', {'name': 'Code', 'code': '00100004 E3A00063', 'enabled': True})
        self.assertTrue(added['cheat']['code_patch'])
        time.sleep(0.35)
        self.assertIn((0x00100004, bytes.fromhex('6300A0E3')), calls)

    def test_guarded_patch_reverts_when_switched_off(self):
        self.fx.set(0x00100000, 4, 0xE3A00001)
        code = '50100000 E3A00001\n00100000 E3A00063\nD0000000 00000000'
        added = self.ok('cheat-add-gateway', {'name': 'Patch', 'code': code, 'enabled': True})
        self.assertTrue(added['cheat']['revertible'])
        self.assertEqual(added['cheat']['targets'], [{'address': '0x00100000', 'kind': 'code'}])
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x00100000, 4), 0xE3A00063, 'applied over the original')
        off = self.ok('cheat-toggle', {'id': added['cheat']['id'], 'enabled': False})
        self.assertEqual(off['restored'], 1)
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x00100000, 4), 0xE3A00001, 'original instruction restored')

    def test_plain_code_cheat_reverts_from_captured_original(self):
        self.fx.set(0x00100008, 4, 0xE1A00000)
        added = self.ok('cheat-add-gateway', {'name': 'Plain', 'code': '00100008 E3A01CFF', 'enabled': True})
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x00100008, 4), 0xE3A01CFF)
        self.ok('cheat-delete', {'id': added['cheat']['id']})
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x00100008, 4), 0xE1A00000, 'delete restores too')

    def test_revert_skips_code_changed_by_someone_else(self):
        self.fx.set(0x0010000C, 4, 0xE1A00000)
        added = self.ok('cheat-add-gateway', {'name': 'P', 'code': '0010000C E3A00002', 'enabled': True})
        time.sleep(0.35)
        with self.svc._lock:
            self.svc._freeze_stop.set()  # pause the runner while the "game" rewrites the code
        time.sleep(0.25)
        self.fx.set(0x0010000C, 4, 0xE3A00005)
        self.ok('cheat-toggle', {'id': added['cheat']['id'], 'enabled': False})
        self.svc._stop_freezer(); self.svc._start_freezer()
        time.sleep(0.35)
        self.assertEqual(self.fx.get(0x0010000C, 4), 0xE3A00005)

    def test_runner_recovers_after_game_restart(self):
        made = self.ok('cheat-from-address', {'address': '0x08000100', 'type': 3, 'value': '4242', 'name': 'M'})
        time.sleep(0.3)
        with self.svc._lock:  # a restart rebuilds the page table: the old pointer goes stale
            self.svc._target['table'] = 0x1000
            self.svc._reverse = None
        self.fx.set(0x08000100, 4, 1)
        time.sleep(2.6)
        self.assertEqual(self.fx.get(0x08000100, 4), 4242, 'rediscovered and applied again')
        with self.svc._lock:  # found while booting (no table yet)
            self.svc._target['table'] = None
            self.svc._target['found_at'] = 0
        self.fx.set(0x08000100, 4, 1)
        time.sleep(2.6)
        self.assertEqual(self.fx.get(0x08000100, 4), 4242, 'table found once the game is up')
        self.ok('cheat-delete', {'id': made['cheat']['id']})

    def test_import_and_export_with_azahar(self):
        cheats = os.path.join(self.user, 'cheats')
        os.makedirs(cheats, exist_ok=True)
        with open(os.path.join(cheats, '0004000000055D00.txt'), 'w') as handle:
            handle.write('[Rare candy x999]\n*citra_enabled\n28001000 000003E7\n\n[Azahar only]\n08002000 00000001\n')
        self.ok('cheat-from-address', {'address': '0x08000100', 'type': 3, 'value': '100', 'name': 'Money', 'enabled': False})
        imported = self.ok('cheats-import')
        self.assertEqual((imported['imported'], imported['found']), (2, 2))
        self.assertEqual(self.ok('cheats-import')['imported'], 0, 'no duplicates')
        names = [c['name'] for c in self.ok('cheats')['cheats']]
        self.assertEqual(names, ['Money', 'Rare candy x999', 'Azahar only'])
        self.assertFalse(any(c['enabled'] for c in self.ok('cheats')['cheats']), 'imports start off')
        exported = self.ok('cheats-export')
        with open(exported['path']) as handle:
            text = handle.read()
        self.assertIn('[Money]\n*Exported from Malory\n08000100 00000064', text)
        self.assertNotIn('*citra_enabled', text, 'off in Azahar so cheats are not applied twice')
        self.assertEqual(text.count('[Azahar only]'), 1)

    def test_other_titles_listed(self):
        self.ok('cheat-add-gateway', {'name': 'Elsewhere', 'code': '08000000 00000001', 'title_id': '000400000011C400'})
        listing = self.ok('cheats')
        self.assertEqual([(t['title_id'], t['count']) for t in listing['others']], [('000400000011C400', 1)])


if __name__ == '__main__':
    unittest.main()
