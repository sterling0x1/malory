"""RegLatch routing contracts, extracted from the real Decky plugin methods.

The test never ptrace-attaches to a user's process. A separate Go integration
test covers actual watchpoint capture/resume on an isolated C fixture.
"""
import ast
import asyncio
import os
import unittest
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_host_watch import WatchKeeper  # noqa: E402


ROOT = os.path.dirname(os.path.dirname(__file__))
with open(os.path.join(ROOT, 'main.py'), encoding='utf-8') as source:
    tree = ast.parse(source.read())
plugin = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Plugin')
methods = [node for node in plugin.body if isinstance(node, ast.AsyncFunctionDef) and
           node.name in ('_sync_reglatch_target', '_sync_pointer_target', 'malory_request', '_host_watch_request')]
context = {'asyncio': asyncio}
exec(compile(ast.fix_missing_locations(ast.Module(body=methods, type_ignores=[])),
             '<real RegLatch RPC>', 'exec'), context)


class OriginalStub:
    def __init__(self):
        self.pid = 740
        self.starttime = 'xyz'
        self.freeze = True
        self.calls = []

    async def request(self, action, args):
        self.calls.append(action)
        if action == 'session_get':
            return {'ok': True, 'result': {'pid': self.pid, 'starttime': self.starttime}}
        if action == 'freeze_stop':
            self.freeze = False
        if action == 'select':
            self.pid = args['pid']
            self.starttime = args.get('starttime', '')
        return {'ok': True, 'result': {'owner': 'original', 'action': action}}


class RegLatchStub:
    def __init__(self):
        self.pid = 0
        self.selected = 0
        self.calls = []

    async def request(self, action, args):
        self.calls.append(action)
        if action == 'debug_state':
            return {'ok': True, 'result': {'pid': self.pid}}
        if action == 'session_get':
            return {'ok': True, 'result': {'pid': self.selected, 'starttime': 'xyz'}}
        if action == 'select':
            self.selected = args['pid']
        if action == 'debug_attach':
            if self.selected <= 0:
                return {'ok': False, 'error': 'No target selected'}
            self.pid = self.selected
        if action == 'debug_detach':
            self.pid = 0
        if action == 'debug_events':
            return {'ok': True, 'result': [{'kind': 'watchpoint', 'rip': '0xABC',
                                            'registers': {'rax': '0x36B'}}]}
        if action == 'pointer_chain_start':
            return {'ok': True, 'result': {'state': 'scanning'}}
        if action == 'pointer_chain_status':
            return {'ok': True, 'result': {'state': 'done', 'result': {'chains': []}}}
        return {'ok': True, 'result': {'owner': 'reglatch', 'action': action}}


class GuestStub:
    def request(self, action, args):
        return {'ok': True, 'result': {'connected': False}}


class RegLatchRoutingTests(unittest.TestCase):
    def setUp(self):
        self.old = OriginalStub()
        self.host = RegLatchStub()
        self.harness = type('RPC', (), context)()
        self.harness._plus = self.old
        self.harness._host_debug = self.host
        self.harness._host_debug_lock = asyncio.Lock()
        self.harness._host_watch = WatchKeeper(self.host.request)
        self.harness._host_debug_selected = None
        self.harness._eden_native_trace = type('Trace', (), {'_state': {'state': 'idle'}})()
        self.harness._eden_guest = GuestStub()
        self.harness._pointer_engine = RegLatchStub()
        self.harness._pointer_engine_lock = asyncio.Lock()

    def request(self, action, args=None):
        return asyncio.run(self.harness.malory_request(action, args or {}))

    def test_host_attach_syncs_pid_and_stops_old_freezer(self):
        attached = self.request('debug_attach')
        self.assertTrue(attached['ok'], attached)
        self.assertEqual(self.host.pid, 740)
        self.assertFalse(self.old.freeze)
        self.assertIn('freeze_stop', self.old.calls)
        self.assertIn('select', self.host.calls)
        self.assertNotIn('debug_attach', self.old.calls)

    def test_watch_hit_registers_are_from_reglatch(self):
        self.request('debug_attach')
        events = self.request('debug_events')['result']
        self.assertEqual(events[0]['registers']['rax'], '0x36B')
        self.assertNotIn('debug_events', self.old.calls)
        chain = self.request('pointer_chain_scan', {'target': '0x123'})
        self.assertEqual(chain['result']['owner'], 'original')
        self.assertNotIn('pointer_chain_scan', self.host.calls)

    def test_disassembly_is_read_from_same_debugger_as_hit(self):
        self.request('debug_attach')
        result = self.request('disasm', {'address': '0xABC', 'mode': 64})
        self.assertEqual(result['result']['owner'], 'reglatch')
        self.assertNotIn('disasm', self.old.calls)

    def test_helper_restarts_and_recovers_selected_pid(self):
        self.request('debug_attach')
        self.request('debug_detach')
        self.host.selected = 0  # Go executable was restarted while idle.
        second = self.request('debug_attach')
        self.assertTrue(second['ok'], second)
        self.assertEqual(self.host.pid, self.old.pid)
        self.assertGreaterEqual(self.host.calls.count('select'), 2)

    def test_freeze_refused_during_host_debug(self):
        self.request('debug_attach')
        reply = self.request('freeze_start')
        self.assertFalse(reply['ok'])
        self.assertIn('Detach', reply['error'])
        self.assertNotIn('freeze_start', self.old.calls)

    def test_switching_game_detaches_host_debugger(self):
        self.request('debug_attach')
        reply = self.request('select', {'pid': 741, 'starttime': 'new'})
        self.assertTrue(reply['ok'])
        self.assertEqual(self.host.pid, 0)
        self.assertEqual(self.old.pid, 741)
        self.assertIsNone(self.harness._host_debug_selected)

    def test_native_trace_blocks_simultaneous_host_attach(self):
        self.harness._eden_native_trace._state['state'] = 'armed'
        reply = self.request('debug_attach')
        self.assertFalse(reply['ok'])
        self.assertNotIn('debug_attach', self.host.calls)

    def test_async_pointer_scan_is_separate_from_debugger_and_fast_scanner(self):
        started = self.request('pointer_chain_start', {'address': '0x400000'})
        self.assertEqual(started['result']['state'], 'scanning')
        pointer = self.harness._pointer_engine
        self.assertIn('select', pointer.calls)
        self.assertIn('pointer_chain_start', pointer.calls)
        self.assertNotIn('pointer_chain_start', self.host.calls)
        self.assertNotIn('pointer_chain_start', self.old.calls)
        progress = self.request('pointer_chain_status')
        self.assertEqual(progress['result']['state'], 'done')

    def test_pointer_scan_is_cancelled_before_switching_game(self):
        self.request('pointer_chain_start', {'address': '0x400000'})
        response = self.request('select', {'pid': 741, 'starttime': 'new'})
        self.assertTrue(response['ok'], response)
        self.assertIn('pointer_chain_cancel', self.harness._pointer_engine.calls)


if __name__ == '__main__':
    unittest.main()
