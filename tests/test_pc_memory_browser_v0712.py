"""Read/write PC memory browser: bounds, permissions, freshness and readback."""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_memory_browser import GameMemoryBrowser


class MemoryBrowserTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x70000000
        self.memory = bytearray(range(256))
        self.start = 'stat:1234'
        self.writes = []
        self.allowed = True
        self.perms = 'rw-p'

        def read(pid, address, length):
            return bytes(self.memory[address-self.base:address-self.base+length])

        def write(pid, address, data):
            self.writes.append((address, data))
            self.memory[address-self.base:address-self.base+len(data)] = data

        self.browser = GameMemoryBrowser(
            read_fn=read, write_fn=write,
            maps_fn=lambda pid:[SimpleNamespace(start=self.base, end=self.base+256,
                                                   perms=self.perms, name='[heap]')],
            start_fn=lambda pid:self.start,
            selectable_fn=lambda pid:self.allowed)

    def req(self, action, **kwargs):
        data = dict(appid=42, pid=123, address=f'0x{self.base:X}')
        data.update(kwargs)
        return self.browser.request(action, data)

    def test_read_page_returns_bytes_and_identity(self):
        result = self.req('read', length=128)
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result']['bytes'], list(range(128)))
        self.assertEqual(result['result']['starttime'], self.start)
        self.assertEqual(result['result']['permissions'], 'rw-p')

    def test_guarded_write_and_readback(self):
        result = self.req('write', starttime=self.start, expected_hex='00 01 02 03',
                          new_hex='FF 00 88 77')
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result']['after'], 'FF008877')
        self.assertEqual(self.memory[:4], b'\xff\x00\x88\x77')
        self.assertEqual(len(self.writes), 1)

    def test_refuse_stale_bytes_or_process(self):
        self.assertFalse(self.req('write', starttime=self.start,
                                  expected_hex='BB', new_hex='AA')['ok'])
        self.assertFalse(self.writes)
        self.assertFalse(self.req('write', starttime='old',
                                  expected_hex='00', new_hex='AA')['ok'])
        self.assertFalse(self.req('write', expected_hex='00', new_hex='AA')['ok'])
        self.assertFalse(self.writes)

    def test_writable_mappings_and_page_limits(self):
        self.perms = 'r--p'
        self.assertFalse(self.req('write', starttime=self.start,
                                  expected_hex='00', new_hex='AA')['ok'])
        self.assertTrue(self.req('read', length=128)['ok'])
        self.assertFalse(self.req('read', length=257)['ok'])
        edge = self.req('read', length=128, address=f'0x{self.base+200:X}')
        self.assertTrue(edge['ok'], 'near the end of readable memory: a shorter page, not an error (0.9.5-alpha.5)')
        self.assertEqual((edge['result']['length'], edge['result']['bytes']), (56, list(range(200, 256))))
        self.assertFalse(self.writes)

    def test_a_page_may_cross_neighbouring_mappings(self):
        # Dead Cells (0.9.5-alpha.5): its heap is several touching mappings; a page across them was refused.
        self.memory = bytearray(range(256)) * 2
        maps = [SimpleNamespace(start=self.base, end=self.base + 256, perms='rw-p', name='[anon:a]'),
                SimpleNamespace(start=self.base + 256, end=self.base + 512, perms='rw-p', name='')]
        self.browser.maps_fn = lambda pid: maps
        page = self.req('read', length=128, address=f'0x{self.base + 200:X}')
        self.assertTrue(page['ok'], page)
        self.assertEqual(page['result']['length'], 128)
        self.assertEqual(page['result']['bytes'][:56], list(range(200, 256)))
        self.assertEqual(page['result']['bytes'][56:], list(range(0, 72)))
        wrote = self.req('write', address=f'0x{self.base + 252:X}', starttime=self.start,
                         expected_hex='FC FD FE FF 00 01 02 03', new_hex='11 22 33 44 55 66 77 88')
        self.assertTrue(wrote['ok'], 'an 8-byte edit across the seam too')
        maps[1].start += 0x1000                                         # a gap: stop there
        maps[1].end += 0x1000
        self.assertEqual(self.req('read', length=128, address=f'0x{self.base + 200:X}')['result']['length'], 56)
        maps[1].start, maps[1].end, maps[1].perms = self.base + 256, self.base + 512, 'r--p'
        self.assertFalse(self.req('write', address=f'0x{self.base + 252:X}', starttime=self.start,
                                  expected_hex='11 22 33 44 55 66 77 88', new_hex='00 00 00 00 00 00 00 00')['ok'],
                         'a write never runs into read-only memory')
        gone = self.req('read', length=8, address='0x10')
        self.assertFalse(gone['ok'])
        self.assertIn('not readable memory', gone['error'])

    def test_reject_invalid_hex_or_unselectable_process(self):
        self.assertFalse(self.req('write', starttime=self.start,
                                  expected_hex='00 01', new_hex='1')['ok'])
        self.assertFalse(self.req('write', starttime=self.start,
                                  expected_hex='00 01', new_hex='FF')['ok'])
        self.allowed = False
        self.assertFalse(self.req('read', length=8)['ok'])
        self.assertFalse(self.writes)


if __name__ == '__main__':
    unittest.main()
