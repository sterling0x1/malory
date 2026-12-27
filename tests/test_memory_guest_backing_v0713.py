"""Safe guest and physical-backing memory edit contracts; no real game needed."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import malory_eden as eden
from malory_eden_guest import EdenGuestDebugger


class GuestBrowserTests(unittest.TestCase):
    def setUp(self):
        self.memory = bytearray(range(128))
        self.guest = EdenGuestDebugger()
        self.guest._socket = object()
        self.guest._state = 'stopped'
        self.guest._memory_session = 'test-session'
        self.calls = []

        def transport(packet, wait=True):
            self.calls.append(packet)
            if packet.startswith('m'):
                location, size = packet[1:].split(',')
                pos, count = int(location, 16) - 0x8000, int(size, 16)
                return bytes(self.memory[pos:pos+count]).hex()
            if packet.startswith('M'):
                header, raw = packet[1:].split(':')
                location, size = header.split(',')
                pos = int(location, 16) - 0x8000
                self.memory[pos:pos+int(size, 16)] = bytes.fromhex(raw)
                return 'OK'
            raise AssertionError(packet)

        self.guest._send = transport

    def test_paused_guest_read_and_guarded_edit(self):
        read = self.guest.request('memory_read', {'address': '0x8000', 'length': 8})
        self.assertTrue(read['ok'], read)
        self.assertEqual(read['result']['bytes'], list(range(8)))
        edited = self.guest.request('memory_write', {'address': '0x8000',
            'starttime': read['result']['starttime'],
            'expected_hex': '00 01 02 03', 'new_hex': 'FF 01 02 03'})
        self.assertTrue(edited['ok'], edited)
        self.assertEqual(self.memory[0], 255)
        self.assertEqual(edited['result']['verified'], True)

    def test_guest_refuses_active_game_or_stale_bytes(self):
        self.guest._state = 'running'
        self.assertFalse(self.guest.request('memory_read', {'address': '0x8000'})['ok'])
        self.guest._state = 'stopped'
        args = {'address': '0x8000', 'starttime': 'test-session',
                'expected_hex': 'FF', 'new_hex': '00'}
        self.assertFalse(self.guest.request('memory_write', args)['ok'])
        args['expected_hex'] = '00'
        args['starttime'] = 'stale'
        self.assertFalse(self.guest.request('memory_write', args)['ok'])
        args['starttime'] = 'test-session'
        self.guest._trace['state'] = 'armed'
        self.assertFalse(self.guest.request('memory_write', args)['ok'])
        self.assertEqual(self.memory[0], 0)

    def test_tracked_code_patch_cannot_be_overwritten(self):
        self.guest._patches[0x8000] = {'before': b'\x00'*4, 'after': b'\x01'*4}
        result = self.guest.request('memory_write', {'address': '0x8001',
            'starttime': 'test-session', 'expected_hex': '01', 'new_hex': 'FF'})
        self.assertFalse(result['ok'])


class BackingBrowserTests(unittest.TestCase):
    def setUp(self):
        self.memory = bytearray(range(128))
        self.backing = SimpleNamespace(start=0x60000000, end=0x60000080,
            size=128, perms='rw-s', device='00:01', inode='567')
        self.info = {'backing': self.backing}
        self.eden = object.__new__(eden.EdenService)
        self.eden.start_fn = lambda pid: 'start'
        self.eden.read_fn = lambda pid, at, length: bytes(self.memory[at-self.backing.start:at-self.backing.start+length])
        self.eden.write_fn = lambda pid, at, data: self.memory.__setitem__(slice(at-self.backing.start, at-self.backing.start+len(data)), data)
        self.eden.maps_fn = lambda pid: []

    def test_backing_read_write_and_stale_guard(self):
        with mock.patch.object(eden, 'discover', return_value=self.info):
            read = self.eden._browser_memory(75, 'start', self.info, 'browser-read',
                                             {'address': '+0x0', 'length': 8})
            self.assertEqual(read['bytes'], list(range(8)))
            result = self.eden._browser_memory(75, 'start', self.info, 'browser-write',
                {'address': '+0x0', 'starttime': read['starttime'], 'game': read['game'],
                 'expected_hex': '00 01', 'new_hex': 'FF 01'})
            self.assertTrue(result['verified'])
            self.assertEqual(self.memory[0], 255)
            with self.assertRaises(eden.EdenUnavailable):
                self.eden._browser_memory(75, 'start', self.info, 'browser-write',
                    {'address': '+0x0', 'starttime': read['starttime'],
                     'expected_hex': '00 01', 'new_hex': 'AA 01'})

    def test_backing_rejects_guest_address_and_out_of_bounds(self):
        with self.assertRaises(eden.EdenUnavailable):
            self.eden._browser_memory(75, 'start', self.info, 'browser-read',
                {'address': '0x8000', 'length': 8})
        with self.assertRaises(eden.EdenUnavailable):
            self.eden._browser_memory(75, 'start', self.info, 'browser-read',
                {'address': '+0x7F', 'length': 128})

    def test_watchpoint_resolves_verified_alias_without_a_scan(self):
        alias = eden.Region(0x71000000, 0x71000080, 'rw-s', 0, '00:01', '567', '')
        self.info['regions'] = [alias]
        self.eden.maps_fn = lambda pid: [alias]
        self.eden.read_fn = lambda pid, at, size: bytes(self.memory[
            at - (self.backing.start if at < alias.start else alias.start):
            at - (self.backing.start if at < alias.start else alias.start) + size])
        snapshot = self.eden._browser_memory(75, 'start', self.info, 'browser-read',
                                            {'address': '+0x0', 'length': 8})
        args = {'address': '+0x4', 'starttime': snapshot['starttime'],
                'expected_hex': '04 05 06 07'}
        with mock.patch.object(eden, 'discover', return_value=self.info):
            target = self.eden._browser_watch_target(75, 'start', self.info, args)
            self.assertEqual(target['backing_offset'], '+0x4')
            self.assertEqual(target['watch_addresses'], ['0x71000004'])
            self.assertFalse(target['guest_pc_known'])
            with self.assertRaisesRegex(eden.EdenUnavailable, 'changed'):
                self.eden._browser_watch_target(75, 'start', self.info,
                    {**args, 'expected_hex': 'FF FF FF FF'})
            with self.assertRaisesRegex(eden.EdenUnavailable, 'refresh'):
                self.eden._browser_watch_target(75, 'start', self.info,
                    {**args, 'starttime': 'wrong'})
            with self.assertRaisesRegex(eden.EdenUnavailable, 'unaligned'):
                self.eden._browser_watch_target(75, 'start', self.info,
                    {**args, 'address': '+0x5', 'expected_hex': '05 06 07 08'})
            self.eden.maps_fn = lambda pid: []
            with self.assertRaisesRegex(eden.EdenUnavailable, 'No readable writable host alias'):
                self.eden._browser_watch_target(75, 'start', self.info, args)


if __name__ == '__main__':
    unittest.main()
