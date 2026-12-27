"""Eden scans its backing memory in windows; the shared Find must be able to reach hits in later windows."""
import asyncio
import struct
import unittest

from malory_eden import EdenService, parse_maps
from malory_target_core import TargetRegistry

MIB = 1 << 20


class EdenUnifiedMoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_hit_beyond_the_first_window_needs_more_and_is_found(self):
        base = 0x700000000000
        memory = bytearray(3 * MIB)
        struct.pack_into('<I', memory, 2 * MIB + 0x40, 741923)        # third MiB: outside the first 1 MiB window
        maps = parse_maps(f'{base:x}-{base + len(memory):x} rw-s 00000000 00:01 351 /memfd:HostMemory (deleted)')
        service = EdenService(read_fn=lambda pid, addr, size: bytes(memory[addr - base:addr - base + size]),
                              maps_fn=lambda pid: maps, processes_fn=lambda: [(123, 's')], start_fn=lambda pid: 's')

        async def scan(action, args):
            return service.request(action, args)
        registry = TargetRegistry(start_probe=lambda pid: 's')
        registry.register('eden', scan=scan)
        token = (await registry.bind('eden', 123))['result']['token']

        async def call(command, params):
            reply = await registry.call('eden', 'scan', command, params, token=token, require_session=True, unified=True)
            self.assertTrue(reply['ok'], reply)
            return reply['result']

        first = await call('first', {'value_type': 'u32', 'mode': 'exact', 'value': '741923', 'budget_mib': 1})
        self.assertEqual(first['count'], 0)
        self.assertTrue(first['backend_result']['scan_more'], 'only part of memory was covered')
        windows = 0
        data = first
        while data['backend_result']['scan_more']:
            data = await call('more', {'budget_mib': 1})
            windows += 1
        self.assertEqual(windows, 2)
        self.assertEqual([r['address'] for r in data['rows']], [f'+0x{2 * MIB + 0x40:X}'])
        refined = await call('next', {'value_type': 'u32', 'mode': 'exact', 'value': '741923'})
        self.assertEqual(refined['count'], 1)

    async def test_exact_auto_worker_is_reachable_through_the_unified_layer(self):
        base = 0x700000000000
        memory = bytearray(3 * MIB)
        struct.pack_into('<I', memory, 2 * MIB + 0x40, 741923)
        maps = parse_maps(f'{base:x}-{base + len(memory):x} rw-s 00000000 00:01 351 /memfd:HostMemory (deleted)')
        service = EdenService(read_fn=lambda pid, addr, size: bytes(memory[addr - base:addr - base + size]),
                              maps_fn=lambda pid: maps, processes_fn=lambda: [(123, 's')], start_fn=lambda pid: 's')
        calls = []

        async def scan(action, args):
            calls.append(action)
            return service.request(action, args)
        registry = TargetRegistry(start_probe=lambda pid: 's')
        registry.register('eden', scan=scan)
        token = (await registry.bind('eden', 123))['result']['token']

        async def call(command, params):
            reply = await registry.call('eden', 'scan', command, params, token=token, require_session=True, unified=True)
            self.assertTrue(reply['ok'], reply)
            return reply['result']

        data = await call('first', {'value_type': 'u32', 'mode': 'exact', 'value': '741923', 'auto': True})
        self.assertEqual(calls[-1], 'numeric-auto-start')
        for _ in range(200):
            if not data['backend_result'].get('scan_auto_running'):
                break
            await asyncio.sleep(0.02)
            data = await call('auto_status', {})
        self.assertFalse(data['backend_result']['scan_auto_running'])
        self.assertEqual([r['address'] for r in data['rows']], [f'+0x{2 * MIB + 0x40:X}'])
        self.assertIn('numeric-auto-status', calls)
        # auto is only for Exact scans; a baseline scan keeps the ordinary windowed command
        await call('reset', {})
        await call('first', {'value_type': 'u32', 'mode': 'unknown', 'value': '', 'auto': True, 'budget_mib': 1})
        self.assertEqual(calls[-1], 'numeric-first')


if __name__ == '__main__':
    unittest.main()
