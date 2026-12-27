"""N64 live edits and patches in RMG's Dynamic Recompiler (0.9.4-alpha.43, RMG's default): through mupen64plus's
cheat engine, called inside the model RMG (tests/fixtures/n64; its fake core exports CoreAddCheat / CoreCheatEnabled and
runs a cheat engine each frame, as mupen's src/main/cheat.c does) by the real bin/reglatch's `call`."""
import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import malory_n64_cpu as cpu  # noqa: E402
import malory_n64_live as live  # noqa: E402
import malory_rmg as rmg  # noqa: E402
from malory_bridge import MaloryBridge  # noqa: E402
from malory_mgba_direct import start_time  # noqa: E402

REGLATCH = os.path.join(ROOT, 'bin', 'reglatch')
HERE = os.path.join(ROOT, 'tests', 'fixtures', 'n64')


class Units(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(live.cheat_codes(0x100204, bytes.fromhex('24420002')),
                         [(0x81100204, 0x2442), (0x81100206, 0x0002)])
        self.assertEqual(live.pack_codes([(0x81100204, 0x2442)]).hex(), '04021081' + '42240000')


class EditLifecycle(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.inst = SimpleNamespace(session='game')
        self.original = bytes.fromhex('ACA30044')
        self.old = bytes(4)
        self.offset = 0x100204
        self.name = 'Malory live 0x80100204'
        self.code = SimpleNamespace(
            live={self.offset: {'before': self.original, 'after': self.old,
                                'session': self.inst.session, 'cheat': self.name}},
            plan_live=Mock(return_value={'inst': self.inst, 'offset': self.offset, 'address': 0x80100204,
                                         'data': bytes.fromhex('24020063'), 'current': self.old}),
            record_live=Mock(),
            live_cheats=Mock(return_value=[(self.offset, self.name)]),
            drop_live=Mock(),
            live_view=Mock(return_value={'edits': []}),
        )
        self.adapter = live.N64Live(SimpleNamespace(code=self.code), None)
        self.adapter.enable_cheat = AsyncMock()
        self.adapter.add_cheat = AsyncMock()

    async def test_replacement_waits_for_original_before_registering(self):
        calls = Mock()
        self.adapter._wait = AsyncMock(return_value=True)
        calls.attach_mock(self.adapter.enable_cheat, 'enable')
        calls.attach_mock(self.adapter._wait, 'wait')
        calls.attach_mock(self.adapter.add_cheat, 'add')
        await self.adapter._live_apply(self.inst, {})
        self.assertEqual([call[0] for call in calls.mock_calls], ['enable', 'wait', 'add', 'wait'])
        self.adapter.enable_cheat.assert_awaited_once_with(self.inst, self.name, False)
        self.adapter._wait.assert_any_await(self.inst, self.offset, self.original)
        self.code.record_live.assert_called_once()

    async def test_undo_keeps_pending_group_until_ram_restoration(self):
        later = self.offset + 4
        self.code.live[later] = dict(self.code.live[self.offset])
        self.code.live_cheats.return_value = [(later, self.name)]
        self.adapter._wait = AsyncMock(side_effect=[False, True])
        result = await self.adapter._live_undo(self.inst, {})
        self.assertIn('Undo pending', result['note'])
        self.code.drop_live.assert_not_called()
        self.assertTrue(all(edit['undo_pending'] for edit in self.code.live.values()))
        await self.adapter._live_undo(self.inst, {})
        self.adapter._wait.assert_awaited_with(self.inst, self.offset, self.original * 2)
        self.code.drop_live.assert_called_once_with([self.offset, later])


@unittest.skipUnless(shutil.which('cc') and os.access(REGLATCH, os.X_OK), 'needs a C compiler and bin/reglatch')
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp()
        subprocess.run(['cc', '-O1', '-fPIC', '-shared', '-o', os.path.join(cls.build, 'libmupen64plus.so'),
                        os.path.join(HERE, 'fake_core.c')], check=True)
        cls.exe = os.path.join(cls.build, 'RMG')
        subprocess.run(['cc', '-O1', '-o', cls.exe, os.path.join(HERE, 'fake_rmg.c'), '-Wl,--no-as-needed',
                        '-L' + cls.build, '-lmupen64plus', '-Wl,-rpath,' + cls.build], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, True)

    def session(self, body, options='', settings=None):
        async def go():
            game = subprocess.Popen([self.exe, '8', 'words', 'fp', 'words', '0'] + ([options] if options else []),
                                    stdout=subprocess.PIPE, text=True)
            game.stdout.readline()
            rmg.forget(game.pid)
            cpu.forget_cpu()
            time.sleep(0.1)
            svc = rmg.RmgService(settings_dir=settings or self.settings,
                                 running_fn=lambda: [(game.pid, start_time(game.pid))])
            bridge = MaloryBridge(REGLATCH, self.build)
            n64 = live.N64Live(svc, bridge)
            try:
                return await body(n64, svc, game)
            finally:
                await n64.close()
                game.kill()
                game.wait()
                svc.close()
                if bridge.proc:
                    bridge.proc.kill()
                    await bridge.proc.wait()
        return asyncio.run(go())

    def setUp(self):
        self.settings = tempfile.mkdtemp()

    async def ok(self, n64, action, **args):
        reply = await n64.request(action, args)
        self.assertTrue(reply['ok'], reply)
        return reply['result']

    def word(self, svc, address):
        return svc.request('disassemble', {'address': address, 'count': 1})['result']['rows'][0]['bytes']

    def test_live_edit_and_undo_through_the_cheat_engine(self):
        async def body(n64, svc, game):
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044')
            done = await self.ok(n64, 'live_apply', address='0x80100204', expected='ACA30044', nop=True)
            self.assertIn('through RMG\'s cheat engine', done['note'])
            self.assertEqual(self.word(svc, '0x80100204'), '00000000', 'RMG wrote it (its cheat engine)')
            self.assertEqual(svc.code.live[0x100204]['cheat'], 'Malory live 0x80100204')
            self.assertIsNone(game.poll(), 'RMG keeps running after the call')
            await self.ok(n64, 'live_apply', address='0x80100200', expected='ACA20040', text='addiu v0, zero, 99')
            self.assertEqual(self.word(svc, '0x80100200'), '24020063')
            undone = await self.ok(n64, 'live_undo', address='0x80100204')
            self.assertIn('original code back', undone['note'])
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044', 'RMG put the original back')
            await self.ok(n64, 'live_undo_all')
            self.assertEqual((self.word(svc, '0x80100200'), svc.code.live), ('ACA20040', {}))
        self.session(body)

    def test_patch_on_off_delete_and_after_a_restart(self):
        async def body(n64, svc, _game):
            saved = await self.ok(n64, 'patch_save', address='0x80100204', text='sw v0, 0x48(a1)', name='Moved')
            pid = saved['patch']['id']
            self.assertEqual((saved['patch']['before'], self.word(svc, '0x80100204')), ('ACA30044', 'ACA20048'))
            await self.ok(n64, 'patch_toggle', id=pid)
            await asyncio.sleep(0.1)
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044', 'OFF: RMG puts the original back')
            await self.ok(n64, 'patch_toggle', id=pid)
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA20048')
            return pid
        pid = self.session(body)

        async def again(n64, svc, _game):
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044', 'a new game start: original code')
            await n64.keep_patches()
            await asyncio.sleep(0.1)
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA20048', 'the ON patch is added again')
            await self.ok(n64, 'patch_delete', id=pid)
            await asyncio.sleep(0.1)
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044')
        self.session(again)

    def test_saving_a_live_edit_keeps_the_original(self):
        async def body(n64, svc, _game):
            await self.ok(n64, 'live_apply', address='0x80100204', expected='ACA30044', nop=True)
            saved = await self.ok(n64, 'patch_save', address='0x80100204', live=True)
            self.assertEqual((saved['patch']['before'], saved['patch']['after']), ('ACA30044', '00000000'),
                             'the patch knows the real original, not the live edit')
            self.assertEqual((self.word(svc, '0x80100204'), svc.code.live), ('00000000', {}))
            await self.ok(n64, 'patch_toggle', id=saved['patch']['id'])
            await asyncio.sleep(0.1)
            self.assertEqual(self.word(svc, '0x80100204'), 'ACA30044')
        self.session(body)

    def test_interpreter_is_left_to_the_direct_path(self):
        async def body(n64, svc, _game):
            done = await self.ok(n64, 'live_apply', address='0x80100200', expected='ACA20040', nop=True)
            self.assertEqual((done['mode'], self.word(svc, '0x80100200')), ('interpreter', '00000000'))
            self.assertNotIn('cheat', done['note'])
            self.assertIsNone(svc.code.live[0x100200]['cheat'])
        self.session(body, options='interp')


if __name__ == '__main__':
    unittest.main()
