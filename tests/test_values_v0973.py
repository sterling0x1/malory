"""Value keeper (0.9.4-alpha.73): Freeze + saved values, the same on every target without a keeper of its own.

- ValueKeeper logic on a recording writer: freeze keeps writing, unfreeze stops, saved ON values are kept for the
  bound game, a new process drops old freezes, a value that keeps failing is dropped with its reason.
- Native PC for real: main.Plugin._value_write keeps a counter in a child process frozen (process_vm_writev).
- PS2 for real: the 'poke' action through the lab PCSX2 (tests/fixtures/ps2/fake_pcsx2.c, which exercises the shared
  DuckStation scan engine) writes without a scan, and the keeper freezes through it.
"""
import asyncio
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
sys.modules.setdefault('decky', types.SimpleNamespace(DECKY_PLUGIN_SETTINGS_DIR='/tmp'))
sys.modules.setdefault('settings', types.SimpleNamespace(SettingsManager=object))

from malory_values import ValueKeeper, encode, TICK  # noqa: E402


class Recorder:
    def __init__(self):
        self.writes = []
        self.fail = set()
        self.pids = {'native': 100}

    async def write(self, target, pid, address, type_code, value):
        if address in self.fail:
            raise OSError('gone')
        self.writes.append((target, pid, address, type_code, str(value)))

    def pid(self, target):
        return self.pids.get(target, 0)


class Logic(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.rec = Recorder()
        self.keeper = ValueKeeper(self.dir, self.rec.write, self.rec.pid)

    def tearDown(self):
        shutil.rmtree(self.dir, True)

    def call(self, action, target='native', **args):
        reply = asyncio.get_event_loop().run_until_complete(self.keeper.request(target, action, args))
        return reply

    def test_encode(self):
        self.assertEqual(encode('300', 2), b'\x2c\x01')
        self.assertEqual(encode('-1', 3), b'\xff\xff\xff\xff')
        self.assertEqual(encode('1.5', 5), struct.pack('<f', 1.5))
        with self.assertRaises(ValueError):
            encode('256', 1)

    def test_freeze_save_toggle_and_process_change(self):
        async def go():
            k = self.keeper
            r = await k.request('native', 'freeze', {'address': '0x1000', 'type': 3, 'value': '999'})
            self.assertTrue(r['ok'], r)
            await asyncio.sleep(TICK * 4)
            n = len([w for w in self.rec.writes if w[2] == '0x1000'])
            self.assertGreaterEqual(n, 3, 'freeze keeps writing')
            self.assertEqual((await k.request('native', 'freezes', {}))['result']['freezes'][0]['value'], '999')
            await k.request('native', 'unfreeze', {'address': '0x1000'})
            await asyncio.sleep(TICK * 2)
            before = len(self.rec.writes)
            await asyncio.sleep(TICK * 3)
            self.assertEqual(len(self.rec.writes), before, 'unfreeze stops writing')

            saved = await k.request('native', 'cheat_save', {'address': '0x2000', 'type': 2, 'value': '7', 'name': 'Lives', 'game': '4242'})
            self.assertTrue(saved['ok'], saved)
            await asyncio.sleep(TICK * 3)
            self.assertIn(('native', 100, '0x2000', 2, '7'), self.rec.writes, 'a saved ON value is kept')
            listing = (await k.request('native', 'cheats', {'game': '4242'}))['result']['cheats']
            self.assertEqual([(c['name'], c['enabled']) for c in listing], [('Lives', True)])
            await k.request('native', 'cheat_toggle', {'game': '4242', 'id': listing[0]['id']})
            await asyncio.sleep(TICK * 2)
            before = len(self.rec.writes)
            await asyncio.sleep(TICK * 3)
            self.assertEqual(len(self.rec.writes), before, 'OFF leaves the game alone')
            other = (await k.request('native', 'cheats', {'game': '9999'}))['result']['cheats']
            self.assertEqual(other, [], 'values belong to their game')
            await k.request('native', 'cheat_value', {'game': '4242', 'id': listing[0]['id'], 'value': '9'})
            await k.request('native', 'cheat_rename', {'game': '4242', 'id': listing[0]['id'], 'name': 'Hearts'})
            listing = (await k.request('native', 'cheats', {'game': '4242'}))['result']['cheats']
            self.assertEqual((listing[0]['name'], listing[0]['value']), ('Hearts', '9'))
            await k.request('native', 'cheat_delete', {'game': '4242', 'id': listing[0]['id']})
            self.assertEqual((await k.request('native', 'cheats', {'game': '4242'}))['result']['cheats'], [])

            # a freeze belongs to its process: the game restarts (new PID) -> it stops
            await k.request('native', 'freeze', {'address': '0x3000', 'type': 3, 'value': '1'})
            self.rec.pids['native'] = 101
            await asyncio.sleep(TICK * 3)
            self.assertEqual((await k.request('native', 'freezes', {}))['result']['freezes'], [])

            # a value that keeps failing is dropped, with the reason
            await k.request('native', 'freeze', {'address': '0x4000', 'type': 3, 'value': '1'})
            self.rec.fail.add('0x4000')
            await asyncio.sleep(TICK * 30)
            f = (await k.request('native', 'freezes', {}))['result']
            self.assertEqual(f['freezes'], [])
            self.assertEqual(f['dropped'][0]['address'], '0x4000')
        asyncio.run(go())

    def test_refusals(self):
        async def go():
            k = self.keeper
            self.assertFalse((await k.request('native', 'freeze', {'address': 'nope', 'type': 3, 'value': '1'}))['ok'])
            self.assertFalse((await k.request('native', 'freeze', {'address': '0x10', 'type': 1, 'value': '300'}))['ok'])
            self.assertFalse((await k.request('mgba', 'freeze', {'address': '0x10', 'type': 3, 'value': '1'}))['ok'],
                             'nothing bound for mGBA')
            self.assertFalse((await k.request('native', 'cheat_save', {'address': '0x10', 'type': 3, 'value': '1'}))['ok'],
                             'a saved value needs its game')
        asyncio.run(go())


CHILD = r'''
#include <stdio.h>
#include <unistd.h>
volatile int hp = 100;
int main(void) { printf("%p\n", (void *)&hp); fflush(stdout); for (;;) { if (hp > 0) hp--; usleep(2000); } }
'''


@unittest.skipUnless(shutil.which('cc'), 'needs cc')
class NativeForReal(unittest.TestCase):
    def test_freeze_holds_a_value_the_game_keeps_changing(self):
        import main
        folder = tempfile.mkdtemp()
        src, exe = os.path.join(folder, 'c.c'), os.path.join(folder, 'c')
        with open(src, 'w') as f:
            f.write(CHILD)
        subprocess.run(['cc', '-O1', '-o', exe, src], check=True)
        game = subprocess.Popen([exe], stdout=subprocess.PIPE, text=True)
        try:
            address = game.stdout.readline().strip()
            plugin = object.__new__(main.Plugin)
            plugin._native_target = types.SimpleNamespace(identity={'appid': 1, 'pid': game.pid, 'starttime': '0'})
            plugin._values = ValueKeeper(folder, plugin._value_write, plugin._value_pid)

            def peek():
                with open(f'/proc/{game.pid}/mem', 'rb') as m:
                    m.seek(int(address, 16))
                    return struct.unpack('<i', m.read(4))[0]

            async def go():
                r = await plugin.malory_values('native', 'freeze', {'address': address, 'type': 3, 'value': '999'})
                self.assertTrue(r['ok'], r)
                await asyncio.sleep(0.6)
                seen = []
                for _ in range(40):
                    seen.append(peek())
                    await asyncio.sleep(0.01)
                # this child decrements 500×/s; the keeper restores 999 every ~0.1 s, so it never drifts far
                self.assertTrue(all(900 <= v <= 999 for v in seen), seen)
                self.assertTrue(any(rise > 0 for rise in (b - a for a, b in zip(seen, seen[1:]))), 'restored repeatedly')
                await plugin.malory_values('native', 'unfreeze', {'address': address})
                await asyncio.sleep(0.5)
                self.assertLess(peek(), 900, 'after Unfreeze the game changes it again')
                self.assertFalse((await plugin.malory_values('rpcs3', 'freeze', {}))['ok'], 'PS3 keeps its own')
            asyncio.run(go())
        finally:
            game.kill()
            game.wait()
            game.stdout.close()
            shutil.rmtree(folder, True)


class Ps2Poke(unittest.TestCase):
    def test_poke_without_a_scan_and_freeze_through_it(self):
        from test_pcsx2_v0100 import FakePcsx2
        import malory_pcsx2 as ps2
        import main
        game = FakePcsx2()
        try:
            scanner = ps2.Pcsx2()
            self.assertTrue(scanner.request('select-process', {'pid': game.pid})['ok'])
            r = scanner.request('poke', {'address': '0x00400010', 'bits': 32, 'value': 4321})
            self.assertTrue(r['ok'], r)
            self.assertEqual(game.word(0x400010), 4321, 'poke wrote without any scan')
            plugin = object.__new__(main.Plugin)
            plugin._pcsx2 = scanner
            plugin._targets = types.SimpleNamespace(_sessions={'pcsx2': {'pid': game.pid}})
            plugin._values = ValueKeeper(tempfile.mkdtemp(), plugin._value_write, plugin._value_pid)

            async def go():
                r = await plugin.malory_values('pcsx2', 'freeze', {'address': '0x00400020', 'type': 2, 'value': '77'})
                self.assertTrue(r['ok'], r)
                await asyncio.sleep(0.3)
                ps2.write_process(game.pid, game.main + 0x400020, b'\x00\x00')     # the "game" changes it
                await asyncio.sleep(0.5)
                self.assertEqual(game.word(0x400020) & 0xFFFF, 77, 'kept at 77')
            asyncio.run(go())
        finally:
            game.close()


if __name__ == '__main__':
    unittest.main()
