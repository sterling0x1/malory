"""Startup bridge must resume once, then respect debugger/watchpoint stops."""
import unittest

from malory_eden_guest import EdenGDBBootBridge


class Stub:
    def __init__(self, state='disconnected'):
        self.state = state
        self.actions = []

    def request(self, action, args=None):
        self.actions.append(action)
        if action == 'status':
            return {'ok': True, 'result': {'state': self.state}}
        if action == 'connect':
            self.state = 'stopped'
            return {'ok': True, 'result': {'state': self.state}}
        if action == 'continue':
            self.state = 'running'
            return {'ok': True, 'result': {'state': self.state}}
        return {'ok': False, 'error': 'unexpected'}


class GDBBootBridgeTests(unittest.TestCase):
    def test_no_eden_no_socket(self):
        stub = Stub()
        EdenGDBBootBridge(stub, lambda: []).tick()
        self.assertEqual(stub.actions, [])

    def test_first_connect_resumes_once(self):
        stub = Stub()
        bridge = EdenGDBBootBridge(stub, lambda: [(10, 100)])
        bridge.tick()
        self.assertEqual(stub.actions, ['status', 'connect', 'continue'])
        self.assertEqual(stub.state, 'running')
        bridge.tick()
        self.assertEqual(stub.actions, ['status', 'connect', 'continue', 'status'])

    def test_real_watchpoint_stop_not_autoresumed(self):
        stub = Stub('stopped')
        bridge = EdenGDBBootBridge(stub, lambda: [(10, 100)])
        bridge.tick()
        self.assertEqual(stub.actions, ['status'])
        self.assertEqual(stub.state, 'stopped')


if __name__ == '__main__':
    unittest.main()
