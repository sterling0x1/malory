"""Tester 'Reset everything': the real RPC methods from main.py run against stubs (no Deck, no decky runtime)."""
import ast
import asyncio
import os
import unittest

SOURCE = os.path.dirname(os.path.dirname(__file__))
with open(os.path.join(SOURCE, 'main.py'), encoding='utf-8') as file:
    module = ast.parse(file.read())
plugin = next(n for n in module.body if isinstance(n, ast.ClassDef) and n.name == 'Plugin')
wanted = ('_reset_unified_targets', 'malory_reset_all', '_reset_all_core')
methods = [n for n in plugin.body if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef)) and n.name in wanted]
assert len(methods) == 3
scope = {'asyncio': asyncio, 'Memscan': None, 'RESET_STEP_SECONDS': 1}
Stub = type('Stub', (), {})


class Closer:
    def __init__(self, log, name, fail=False):
        self.log, self.name, self.fail = log, name, fail

    def close(self):
        self.log.append(self.name + '.close')
        if self.fail:
            raise RuntimeError('stuck')

    def request(self, action, args):
        self.log.append(f'{self.name}.{action}')
        return {'ok': True}


class AsyncCloser:
    """The N64 watch (alpha.38) closes asynchronously (it releases RegLatch)."""

    def __init__(self, log, name):
        self.log, self.name, self.state = log, name, {'running': True}

    async def close(self):
        self.log.append(self.name + '.close')


class Targets:
    def __init__(self, log):
        self.log = log

    async def invalidate(self, key):
        self.log.append('invalidate.' + key)


class Memscan:
    @staticmethod
    def reset_scan():
        Memscan.calls.append('reset_scan')
    calls = []


class Session:
    def reset(self):
        Memscan.calls.append('ui_reset')
        return {'ok': True}


def build(log, fail_debugger=None):
    scope['Memscan'] = Memscan
    for method in methods:
        exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), '<main>', 'exec'), scope)
    obj = Stub()
    obj._gba_debug = {k: Closer(log, k + '.debug', fail=(k == fail_debugger)) for k in ('mgba', 'vbam', 'melonds', 'duckstation', 'pcsx2')}
    obj._mgba, obj._vbam = Closer(log, 'mgba.scan'), Closer(log, 'vbam.scan')
    obj._melonds, obj._duckstation = Closer(log, 'melonds.scan'), Closer(log, 'duckstation.scan')
    obj._pcsx2 = Closer(log, 'pcsx2.scan')
    obj._xemu = Closer(log, 'xemu.scan')
    obj._mesen_nes, obj._retroarch = Closer(log, 'mesen-nes.scan'), Closer(log, 'retroarch.scan')
    obj._azahar_debug, obj._eden_guest = Closer(log, 'azahar'), Closer(log, 'eden')
    obj._rpcs3_debug, obj._rpcs3 = Closer(log, 'rpcs3.debug'), Closer(log, 'rpcs3.scan')
    obj._ppsspp_debug, obj._ppsspp = Closer(log, 'ppsspp.debug'), Closer(log, 'ppsspp.scan')
    obj._rmg = Closer(log, 'rmg.scan')
    obj._cemu = Closer(log, 'cemu.scan')
    obj._dolphin = Closer(log, 'dolphin.scan')
    for key in ('dolphin', 'cemu', 'retroarch', 'ps2'):
        setattr(obj, '_' + key + '_debug', AsyncCloser(log, key + '.debug'))
    obj._n64_watch = AsyncCloser(log, 'n64.watch')
    obj._targets = Targets(log)
    obj._ui_session = Session()
    obj._pointer_engine = None
    obj._plus = obj._host_debug = Closer(log, 'plus')
    obj._plus.proc = None
    obj._native_target = Stub()

    async def invalidate_native():
        log.append('invalidate_native')
    obj._invalidate_native_unified = invalidate_native
    for name in wanted:
        setattr(obj, name, scope[name].__get__(obj))
    return obj


class ResetEverything(unittest.TestCase):
    def setUp(self):
        Memscan.calls = []

    def test_everything_is_closed_reset_and_revoked(self):
        log = []
        obj = build(log)
        reply = asyncio.run(obj.malory_reset_all())
        self.assertTrue(reply['ok'])
        self.assertNotIn('partial', reply)
        for expected in ('mgba.debug.close', 'vbam.debug.close', 'melonds.debug.close', 'duckstation.debug.close',
                         'pcsx2.debug.close', 'pcsx2.scan.reset', 'invalidate.pcsx2',
                         'mgba.scan.reset', 'vbam.scan.reset', 'melonds.scan.reset', 'duckstation.scan.reset',
                         'azahar.close', 'eden.close', 'invalidate.native', 'invalidate.duckstation',
                         'invalidate.eden', 'invalidate.azahar', 'invalidate_native',
                         'rpcs3.debug.close', 'rpcs3.scan.reset', 'invalidate.rpcs3',
                         'ppsspp.debug.close', 'ppsspp.scan.reset', 'invalidate.ppsspp',
                         'dolphin.scan.reset', 'dolphin.debug.close', 'invalidate.dolphin',
                         'cemu.scan.reset', 'cemu.debug.close', 'retroarch.debug.close',
                         'rmg.scan.reset', 'invalidate.rmg', 'n64.watch.close'):
            self.assertIn(expected, log)
        self.assertEqual(Memscan.calls, ['reset_scan', 'ui_reset'])

    def test_watch_timeout_still_revokes_bindings(self):
        log = []
        obj = build(log)
        obj._n64_watch.close = asyncio.Event().wait
        from unittest.mock import patch
        with patch.dict(scope, RESET_STEP_SECONDS=0.1):
            reply = asyncio.run(obj.malory_reset_all())
        self.assertIn('n64 watch', reply['partial'])
        self.assertIn('invalidate.rmg', log)
        self.assertIn('ui_reset', Memscan.calls)

    def test_one_stuck_backend_does_not_stop_the_rest_and_is_reported(self):
        log = []
        obj = build(log, fail_debugger='melonds')
        reply = asyncio.run(obj.malory_reset_all())
        self.assertEqual(reply['partial'], ['melonds debugger'])
        self.assertIn('duckstation.scan.reset', log)
        self.assertEqual(Memscan.calls, ['reset_scan', 'ui_reset'])


if __name__ == '__main__':
    unittest.main()
