"""Eden scan-hit → host debugger-address handoff validation."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import EdenService, parse_maps


class EdenTargetTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x700000000000
        self.memory = bytearray(1024 * 1024)
        self.start = '100025'
        self.maps = parse_maps(
            f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
            '/memfd:HostMemory (deleted)')

        def read(pid, addr, size):
            self.assertEqual(pid, 123)
            off = addr - self.base
            self.assertGreaterEqual(off, 0)
            self.assertLessEqual(off + size, len(self.memory))
            return bytes(self.memory[off:off + size])

        self.service = EdenService(read_fn=read, maps_fn=lambda pid: self.maps,
                                   processes_fn=lambda: [(123, self.start)],
                                   start_fn=lambda pid: self.start)

    def scan(self):
        struct.pack_into('<I', self.memory, 0x12340, 1250)
        reply = self.service.request('numeric-first',
                                     {'kind': 'exact', 'width': 4, 'value': '1250', 'budget_mib': 1})
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(reply['result']['scan_count'], 1)

    def test_valid_hit_returns_process_verified_host_address(self):
        self.scan()
        reply = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertTrue(reply['ok'], reply)
        target = reply['result']['target']
        self.assertEqual(target['address'], f'0x{self.base + 0x12340:X}')
        self.assertEqual(target['backing_offset'], '+0x12340')
        self.assertEqual(target['pid'], 123)
        self.assertEqual(target['starttime'], self.start)
        self.assertEqual(target['width'], 4)
        self.assertEqual(target['live_raw_hex'],struct.pack('<I',1250).hex())
        self.assertFalse(target['guest_address'])
        self.assertFalse(target['guest_address_confirmed'])
        self.assertEqual(target['guest_watch_addresses'], [],
                         'physical backing address must never be guessed as guest virtual')
        self.assertTrue(self.service.request('status', {})['result']['scan_active'],
                        'the debugger handoff must not invalidate the Eden scan')

    def test_stale_missing_and_restarted_process_refused(self):
        self.scan()
        self.assertFalse(self.service.request('numeric-target', {'address': '+0x2000'})['ok'])
        self.assertFalse(self.service.request('numeric-target', {'address': '0x12340'})['ok'])
        struct.pack_into('<I', self.memory, 0x12340, 1251)
        stale = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertFalse(stale['ok'])
        self.assertIn('refine', stale['error'].lower())
        struct.pack_into('<I', self.memory, 0x12340, 1250)
        self.start = '100026'
        self.assertFalse(self.service.request('numeric-target', {'address': '+0x12340'})['ok'])

    def test_xor_baseline_cannot_handoff_before_key_is_known(self):
        struct.pack_into('<I', self.memory, 0x12340, 0xA5A5A5A5 ^ 100)
        reply = self.service.request('numeric-first',
                                     {'kind': 'xor', 'width': 4, 'value': '100', 'budget_mib': 1})
        self.assertTrue(reply['ok'], reply)
        target = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertFalse(target['ok'])

    def test_writable_memfd_alias_is_preferred_for_x86_watchpoint(self):
        self.scan()
        alias = 0x720000000000
        self.maps = parse_maps(
            f'{self.base:x}-{self.base + len(self.memory):x} rw-s 00000000 00:01 351 '
            '/memfd:HostMemory (deleted)\n'
            f'{alias:x}-{alias + 0x10000:x} rw-s 00010000 00:01 351 '
            '/memfd:HostMemory (deleted)')
        reply = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertTrue(reply['ok'], reply)
        target = reply['result']['target']
        self.assertEqual(target['address'], f'0x{self.base + 0x12340:X}')
        self.assertEqual(target['watch_address'], f'0x{alias + 0x2340:X}')
        self.assertEqual(target['watch_alias_count'], 1)
        self.assertEqual(target['raw_value'], '1250')

    def test_changed_value_can_be_unfrozen_but_not_newly_frozen(self):
        self.scan()
        struct.pack_into('<I', self.memory, 0x12340, 1251)
        rejected = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertFalse(rejected['ok'])
        allowed = self.service.request('numeric-target',
                                       {'address': '+0x12340', 'allow_changed': True})
        self.assertTrue(allowed['ok'], allowed)
        self.assertEqual(allowed['result']['target']['value'], '1250')
        self.assertEqual(allowed['result']['target']['live_value'], '1251')
        self.assertEqual(allowed['result']['target']['live_raw_hex'],struct.pack('<I',1251).hex())
        self.assertTrue(allowed['result']['target']['changed'])

    def test_verified_xor_freeze_targets_encoded_bytes_not_display_value(self):
        key = 0xA5000000
        encoded = key ^ 1250
        struct.pack_into('<I', self.memory, 0x12340, encoded)
        first = self.service.request('numeric-first',
                                     {'kind': 'exact', 'width': 4, 'value': str(encoded),
                                      'budget_mib': 1})
        self.assertTrue(first['ok'], first)
        self.service.numeric['kind'] = 'xor'
        self.service.numeric['candidates'][0x12340] = 1250
        self.service.numeric['xor_keys'] = {0x12340: key}
        target = self.service.request('numeric-target', {'address': '+0x12340'})
        self.assertTrue(target['ok'], target)
        self.assertEqual(target['result']['target']['value'], '1250')
        self.assertEqual(target['result']['target']['raw_value'], str(encoded))
        self.assertEqual(target['result']['target']['live_raw_hex'],struct.pack('<I',encoded).hex())


if __name__ == '__main__':
    unittest.main()
