"""A GBA bind that cannot read the ROM at once must still be debuggable."""
import asyncio
import unittest

from malory_target_core import TargetRegistry

GOOD = {'ok': True, 'result': {'game': 'VBA-M PID 7 · POKEMON EMER', 'code': 'ID'}}


def run(coro):
    return asyncio.run(coro)


class Fixture:
    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.debug_args = []

    async def scan(self, action, args):
        if action == 'select-process':
            return {'ok': True, 'result': {'selected': args['pid']}}
        if action == 'status':
            return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return {'ok': True, 'result': {}}

    async def debug(self, action, args):
        self.debug_args.append(args)
        return {'ok': True, 'result': {}}

    def registry(self):
        reg = TargetRegistry(start_probe=lambda pid: 'T1')
        reg.register('vbam', scan=self.scan, debug=self.debug)
        return reg


class BindIdentityTests(unittest.TestCase):
    def test_bind_retries_a_transient_status_failure(self):
        fx = Fixture([{'ok': False, 'error': 'mapping'}, GOOD])
        reg = fx.registry()
        info = run(reg.bind('vbam', 7))['result']
        run(reg.call('vbam', 'debug', 'status', {}, token=info['token']))
        self.assertEqual(fx.debug_args[0]['__bound_game'][0], 'VBA-M PID 7 · POKEMON EMER')

    def test_identity_can_be_adopted_once_for_the_same_pid(self):
        fx = Fixture([{'ok': False, 'error': 'mapping'}])
        reg = fx.registry()
        info = run(reg.bind('vbam', 7))['result']
        run(reg.call('vbam', 'debug', 'status', {}, token=info['token']))
        self.assertIsNone(fx.debug_args[0]['__bound_game'])
        ident = ('VBA-M PID 7 · POKEMON EMER', 'ID')
        self.assertFalse(run(reg.adopt_gba_identity('vbam', 99, ident)))
        self.assertTrue(run(reg.adopt_gba_identity('vbam', 7, ident)))
        self.assertFalse(run(reg.adopt_gba_identity('vbam', 7, ('other', 'X'))))
        run(reg.call('vbam', 'debug', 'status', {}, token=info['token']))
        self.assertEqual(tuple(fx.debug_args[1]['__bound_game']), ident)


if __name__ == '__main__':
    unittest.main()
