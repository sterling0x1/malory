"""Offline Eden probe tests: no emulator/ptrace permissions required."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import (EdenService, EdenUnavailable, FASTMEM_BYTES,
                              FASTMEM_PADDING, discover, parse_maps,
                              _encode_query, _match_offsets)


def mapping(start, end, perms='rw-p', offset=0, inode=0, name=''):
    return f'{start:x}-{end:x} {perms} {offset:08x} 00:01 {inode} {name}'


class EdenProbeTests(unittest.TestCase):
    def setUp(self):
        self.virtual_base = 0x100000000000
        self.guest = 0x1200000
        self.alias = self.virtual_base + self.guest
        self.backing = 0x700000000000
        self.maps = parse_maps('\n'.join([
            mapping(self.virtual_base, self.alias),
            mapping(self.alias, self.alias + 0x4000, 'rw-s', 0x4000, 129, '/memfd:HostMemory (deleted)'),
            mapping(self.alias + 0x4000, self.virtual_base + FASTMEM_BYTES + FASTMEM_PADDING),
            mapping(self.backing, self.backing + 0x10000000, 'rw-s', 0, 129, '/memfd:HostMemory (deleted)'),
        ]))
        self.bytes = bytearray(0x4000)

        def read(pid, address, amount):
            self.assertEqual(pid, 123)
            self.assertGreaterEqual(address, self.alias)
            self.assertLessEqual(address + amount, self.alias + len(self.bytes))
            return bytes(self.bytes[address - self.alias:address - self.alias + amount])

        self.service = EdenService(read_fn=read, maps_fn=lambda pid: self.maps,
                                   processes_fn=lambda: [(123, 'session-1')],
                                   start_fn=lambda pid: 'session-1')

    def test_guest_translation_only_with_full_arena(self):
        found = discover(self.maps)
        self.assertTrue(found['confirmed'])
        self.assertEqual(found['base'], self.virtual_base)
        self.assertEqual(found['regions'][0].start, self.alias)

    def test_unknown_arena_reports_backing_only(self):
        found = discover(self.maps[3:])
        self.assertFalse(found['confirmed'])
        self.assertIsNone(found['base'])
        self.assertEqual(found['kind'], 'backing-offset')

    def test_linux_adjacent_backing_with_other_touching_mappings(self):
        """Real Eden puts a separate 8-GiB memfd next to the 512-GiB arena.

        The adjacent mappings make the entire contiguous run >512 GiB.
        Its arena begins 2 MiB *before* the naive backing-minus-512GiB
        calculation, since the reservation itself is already aligned.
        """
        reserve = 0x7F3177E00000
        arena_end = reserve + FASTMEM_BYTES + FASTMEM_PADDING
        alias = reserve + 0x80A46000
        backing_end = arena_end + (8 << 30)
        regions = parse_maps('\n'.join([
            mapping(reserve - 0x100000, reserve),
            mapping(reserve, alias),
            mapping(alias, alias + 0x1000, 'r--s', 0x183200000, 390, '/memfd:HostMemory (deleted)'),
            mapping(alias + 0x1000, alias + 0x2000, '---s', 0x183201000, 390, '/memfd:HostMemory (deleted)'),
            mapping(alias + 0x2000, arena_end),
            mapping(arena_end, backing_end, 'rw-s', 0, 390, '/memfd:HostMemory (deleted)'),
            mapping(backing_end, backing_end + 0x4000000),
        ]))
        found = discover(regions)
        self.assertTrue(found['confirmed'])
        self.assertEqual(found['base'], reserve)
        self.assertEqual([r.start for r in found['regions']], [alias])
        self.assertEqual(found['kind'], 'guest-virtual')
        self.assertNotEqual(found['base'], arena_end - FASTMEM_BYTES)

        # Missing the exact beginning of the reservation leaves the base
        # ambiguous, even if a readable memfd alias exists.
        self.assertFalse(discover(regions[2:])['confirmed'])
        # A foreign mapped file inside the reservation cannot be assigned a
        # made-up guest address.
        tampered = parse_maps('\n'.join([
            mapping(reserve, alias),
            mapping(alias, alias + 0x1000, 'r--s', 0x183200000, 390, '/memfd:HostMemory (deleted)'),
            mapping(alias + 0x1000, alias + 0x2000, 'r--p', 0, 391, '/tmp/foreign-file'),
            mapping(alias + 0x2000, arena_end),
            mapping(arena_end, backing_end, 'rw-s', 0, 390, '/memfd:HostMemory (deleted)'),
        ]))
        self.assertFalse(discover(tampered)['confirmed'])

    def test_text_utf8_and_utf16(self):
        self.bytes[100:104] = b'Eden'
        self.bytes[250:258] = 'Gold'.encode('utf-16le')
        reply = self.service.request('search', {'kind': 'text', 'value': 'Eden'})
        self.assertTrue(reply['ok'], reply)
        self.assertEqual(reply['result']['matches'][0]['address'], f'0x{self.guest + 100:X}')
        reply = self.service.request('search', {'kind': 'text', 'value': 'Gold', 'encoding': 'utf16le'})
        self.assertEqual(reply['result']['matches'][0]['address'], f'0x{self.guest + 250:X}')

    def test_header_and_wildcard(self):
        self.bytes[36:40] = b'MOD0'
        self.assertEqual(self.service.request('search', {'kind': 'header', 'value': 'MOD0'})
                         ['result']['matches'][0]['address'], f'0x{self.guest + 36:X}')
        self.assertEqual(list(_match_offsets(bytes(self.bytes[:50]), b'MO\0\0', b'\xff\xff\0\0')),
                         [36])
        pattern, mask = _encode_query('hex', '4D 4F ?? 30', 'utf8')
        self.assertEqual(list(_match_offsets(bytes(self.bytes[:50]), pattern, mask)), [36])

    def test_read_only_and_invalid_signatures(self):
        self.assertFalse(self.service.request('edit', {'address': '0x100', 'value': 1})['ok'])
        self.assertFalse(self.service.request('search', {'kind': 'hex', 'value': '?? ??'})['ok'])
        self.assertFalse(self.service.request('search', {'kind': 'hex', 'value': 'AB C'})['ok'])
        self.assertFalse(self.service.request('search', {'kind': 'text', 'value': ''})['ok'])

    def test_process_reuse_blocks_search(self):
        self.assertTrue(self.service.request('select-process', {'pid': 123})['ok'])
        self.service.start_fn = lambda pid: 'session-2'
        self.assertFalse(self.service.request('status', {})['ok'])

    def test_missing_memory_fails_closed(self):
        no_memfd = parse_maps(mapping(0x1000, 0x2000))
        with self.assertRaises(EdenUnavailable):
            discover(no_memfd)


if __name__ == '__main__':
    unittest.main()
