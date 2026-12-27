"""PC Debug on the shared layout (0.9.4-alpha.70): malory_pc_debug end to end against the real bin/reglatch and a
small C game where ONE function damages the player and two enemies (like the user's PC game):
- the watch keeps collecting hits (not just the first) and groups them by the verified writer;
- the full Keystone assembler takes forms the old screen refused (``sub ecx, 0``) and pads to the instruction size;
- a NOP live edit stops the value, Undo brings the original back (read from the game's memory);
- a saved patch toggles on and off; a detach (RegLatch restores code) leaves no stale live edit on screen;
- the code cave changes only the player.
Skipped where there is no C compiler or ptrace is not allowed."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from malory_bridge import MaloryBridge  # noqa: E402
from malory_host_disasm import preceding_x86  # noqa: E402
from malory_host_watch import WatchKeeper  # noqa: E402
from malory_pc_debug import PcDebug, assemble_x86, fit_patch, PcDebugError  # noqa: E402
from malory_pc_patch_library import PcPatchLibrary  # noqa: E402

REGLATCH = os.path.join(ROOT, 'bin', 'reglatch')
GAME = r'''
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
struct O { char name[16]; int32_t hp; int32_t hits; };
struct O player = {"player", 100000, 0}, e1 = {"e1", 100000, 0}, e2 = {"e2", 100000, 0};
__attribute__((noinline)) void hurt(struct O *o) { __asm__ volatile("subl $1, %0\n\taddl $1, %1" : "+m"(o->hp), "+m"(o->hits)); }
int main(void) {
  printf("%p %p\n", (void*)&player.hp, (void*)&e1.hp); fflush(stdout);
  for (;;) { hurt(&player); hurt(&e1); hurt(&e2); usleep(20000); }
}
'''


class Units(unittest.TestCase):
    def test_keystone_takes_what_the_old_assembler_refused(self):
        self.assertEqual(assemble_x86('sub ecx, 0', 0x1000).hex(), '83e900')
        self.assertEqual(assemble_x86('mov dword ptr [r9+0x18c], r10d', 0x1000).hex(), '4589918c010000')

    def test_fit_pads_with_nops_and_refuses_longer(self):
        self.assertEqual(fit_patch(b'\x31\xc0', 4), b'\x31\xc0\x90\x90')
        with self.assertRaises(PcDebugError):
            fit_patch(b'\x90' * 5, 4)


class FakeTarget:
    def __init__(self, pid):
        self.identity = {'appid': 4242, 'pid': pid, 'starttime': '0'}

    async def bridge_bound(self):
        return None


class FakeMain:
    """Just the parts of main.Plugin that PcDebug uses, routed as main routes them."""

    def __init__(self, bridge, pid, settings):
        self._host_debug = bridge
        self._host_watch = WatchKeeper(bridge.request)
        self._native_target = FakeTarget(pid)
        self._library = PcPatchLibrary(settings)

    async def _host_watch_request(self, action, args):
        keeper = self._host_watch
        async with keeper.lock:
            if action == 'watch_remove':
                return await keeper.remove(args)
            if action == 'watch_set':
                state = await self._host_debug.request('debug_state', {})
                return await keeper.set(args, ((state.get('result') or {}).get('watchpoints') or {}).keys())
            return await self._host_debug.request('debug_events', args)

    async def malory_request(self, action, args):
        if action.startswith('pc_patch_'):
            return self._library.request(action[len('pc_patch_'):], args)
        if action == 'disasm_before':
            return await preceding_x86(self._host_debug.request, args)
        if action in ('watch_set', 'watch_remove', 'debug_events'):
            return await self._host_watch_request(action, args)
        return await self._host_debug.request(action, args)


def peek(pid, address):
    with open(f'/proc/{pid}/mem', 'rb') as f:
        f.seek(address)
        return int.from_bytes(f.read(4), 'little', signed=True)


@unittest.skipUnless(shutil.which('cc') and os.access(REGLATCH, os.X_OK), 'needs a C compiler and bin/reglatch')
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with open(os.path.join(cls.dir, 'game.c'), 'w') as f:
            f.write(GAME)
        cls.exe = os.path.join(cls.dir, 'game')
        subprocess.run(['cc', '-O1', '-no-pie', '-o', cls.exe, os.path.join(cls.dir, 'game.c')], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, True)

    def test_watch_edit_patch_cave(self):
        async def go():
            game = subprocess.Popen([self.exe], stdout=subprocess.PIPE, text=True)
            player, enemy = (int(x, 16) for x in game.stdout.readline().split())
            bridge = MaloryBridge(REGLATCH, self.dir)
            try:
                with open(f'/proc/{game.pid}/stat') as f:
                    start = f.read().rsplit(')', 1)[1].split()[19]
                await bridge.request('select', {'pid': game.pid, 'starttime': start})
                probe = await bridge.request('debug_attach', {})
                if not probe.get('ok'):
                    self.skipTest(f'ptrace not allowed here: {probe.get("error")}')
                await bridge.request('debug_detach', {})
                pc = PcDebug(FakeMain(bridge, game.pid, os.path.join(self.dir, 'settings')))

                async def ok(action, **args):
                    reply = await pc.request(action, args)
                    self.assertTrue(reply.get('ok'), (action, reply))
                    return reply['result']

                # --- watch: many hits, one verified writer site
                await ok('watch_start', address=hex(player), length=4, mode='write')
                view, until = None, time.time() + 6
                while time.time() < until:
                    await asyncio.sleep(0.2)
                    view = (await ok('watch_hits'))['watch']
                    if view['hits'] >= 5:
                        break
                self.assertGreaterEqual(view['hits'], 5, view)
                self.assertEqual(len(view['sites']), 1, view['sites'])
                site = view['sites'][0]
                self.assertTrue(site['verified'], site)
                self.assertIn('sub', site['instruction'])
                self.assertGreaterEqual(site['count'], 5)
                await ok('watch_stop')

                # --- code: disassemble, assemble with Keystone, NOP live, undo
                rows = (await ok('disassemble', address=site['pc'], count=4))['rows']
                self.assertIn('sub', rows[0]['text'])
                size = rows[0]['size']
                built = await ok('assemble', address=site['pc'], text='sub dword ptr [rdi+0x10], 0')
                self.assertEqual(len(built['hex']) // 2, size)
                prev = await ok('disassemble', address=site['pc'], count=3, before=True)
                self.assertLess(int(prev['address'], 16), int(site['pc'], 16))

                await ok('live_apply', address=site['pc'], nop=True, expected=rows[0]['bytes'])
                a = peek(game.pid, player); await asyncio.sleep(0.3); b = peek(game.pid, player)
                self.assertEqual(a, b, 'NOP should stop the shared writer')
                self.assertEqual(len((await ok('live_list'))['live']['edits']), 1)
                await ok('live_undo', address=site['pc'])
                a = peek(game.pid, player); await asyncio.sleep(0.3); b = peek(game.pid, player)
                self.assertLess(b, a, 'undo should bring the damage back')

                # --- 0.9.5-alpha.22: reading registers attaches only for the read
                regs = await ok('registers')
                self.assertIn('rip', [k for k, _ in regs['registers']])
                self.assertFalse((await ok('status'))['attached'], 'Read registers must not leave the debugger attached')

                # --- saved patch: save, on, off
                saved = await ok('patch_save', address=site['pc'], text='nop', name='No damage')
                pid_ = saved['patches'][0]['id']
                on = await ok('patch_toggle', id=pid_)
                self.assertTrue(on['patches'][0]['enabled'], on)
                a = peek(game.pid, player); await asyncio.sleep(0.3)
                self.assertEqual(a, peek(game.pid, player))
                off = await ok('patch_toggle', id=pid_)
                self.assertFalse(off['patches'][0]['enabled'])

                # --- 0.9.5-alpha.22: a live edit needs no debugger, so it survives Detach; Undo restores it
                await ok('live_apply', address=site['pc'], nop=True)
                self.assertFalse((await ok('status'))['attached'], 'a live edit must not leave the debugger attached')
                await ok('detach')
                self.assertEqual(len((await ok('live_list'))['live']['edits']), 1)
                a = peek(game.pid, player); await asyncio.sleep(0.3)
                self.assertEqual(peek(game.pid, player), a)
                await ok('live_undo', address=site['pc'])
                a = peek(game.pid, player); await asyncio.sleep(0.3)
                self.assertLess(peek(game.pid, player), a)

                # --- cave: only the player stops taking damage
                cave = await ok('cave_apply', address=site['pc'], register='rdi', match='address',
                                value=hex(player - 0x10), when='match')
                self.assertTrue(cave.get('cave'), cave)
                p1, e1 = peek(game.pid, player), peek(game.pid, enemy)
                await asyncio.sleep(0.4)
                self.assertEqual(peek(game.pid, player), p1)
                self.assertLess(peek(game.pid, enemy), e1)
                bad = await pc.request('assemble', {'address': site['pc'], 'text': 'nop'})
                self.assertFalse(bad['ok'])
                self.assertIn('cave', bad['error'])
                await ok('live_undo', address=site['pc'])
                p1 = peek(game.pid, player); await asyncio.sleep(0.3)
                self.assertLess(peek(game.pid, player), p1)
            finally:
                await bridge.request('debug_detach', {})
                game.kill()
                game.wait()
                if bridge.proc:
                    bridge.proc.kill()
                    await bridge.proc.wait()
        asyncio.run(go())


if __name__ == '__main__':
    unittest.main()
