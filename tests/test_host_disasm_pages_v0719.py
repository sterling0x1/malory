"""Reverse x86 paging must not assume fixed-size instructions or cross unreadable maps."""

import asyncio
import unittest

from malory_host_disasm import preceding_x86


def fake_disassembler(low=0x4000, high=0x4500, width=4):
    calls = []

    async def fetch(action, args):
        calls.append((action, args))
        start = int(args['address'], 16)
        end = start + args['length']
        if action != 'disasm' or start < low or end > high:
            return {'ok': False, 'error': 'unreadable mapping'}
        rows = []
        pos = start
        while pos < end:
            # A decoder starting in the middle of a synthetic instruction
            # emits an invalid byte before reaching a known aligned boundary.
            size = width if pos % width == 0 and pos + width <= end else 1
            rows.append({'address': f'0x{pos:X}', 'size': size,
                         'bytes': '90' * size,
                         'mnemonic': 'nop' if size == width else 'db 0x90'})
            pos += size
        return {'ok': True, 'result': rows}

    return fetch, calls


class ReverseX86PageTests(unittest.TestCase):
    def test_ten_preceding_instructions_are_contiguous(self):
        fetch, calls = fake_disassembler()
        result = asyncio.run(preceding_x86(fetch, {'address': '0x4100', 'limit': 10}))
        self.assertTrue(result['ok'], result)
        self.assertEqual(len(result['result']), 10)
        self.assertEqual(result['result'][0]['address'], '0x40D8')
        self.assertEqual(result['result'][-1]['address'], '0x40FC')
        self.assertTrue(result['approximate'])
        self.assertTrue(all(args['limit'] == 256 for _, args in calls))
        self.assertTrue(all(args['length'] <= 155 for _, args in calls))

    def test_readable_mapping_start_gives_partial_page(self):
        fetch, _ = fake_disassembler(low=0x40E4)
        result = asyncio.run(preceding_x86(fetch, {'address': '0x4100'}))
        self.assertTrue(result['ok'], result)
        self.assertLess(len(result['result']), 10)
        self.assertEqual(result['result'][-1]['address'], '0x40FC')

    def test_invalid_input_fails_before_reading(self):
        fetch, calls = fake_disassembler()
        for address in ('-1', '+0x10', 'foo', None, '0x0'):
            result = asyncio.run(preceding_x86(fetch, {'address': address}))
            self.assertFalse(result['ok'])
        self.assertFalse(calls)

    def test_unreadable_preceding_region_does_not_guess(self):
        fetch, _ = fake_disassembler(low=0x4100)
        result = asyncio.run(preceding_x86(fetch, {'address': '0x4100'}))
        self.assertFalse(result['ok'])
        self.assertIn('No readable preceding', result['error'])


if __name__ == '__main__':
    unittest.main()
