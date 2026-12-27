"""0.9.5-alpha.55: RetroArch watches any address (Deck: SNES 4 B at 0x7E2C53 was refused as unaligned)."""
import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'vendor')]
import malory_retroarch as ra  # noqa: E402
import malory_retroarch_debug as rd  # noqa: E402
from test_retroarch_qa_v09545 import FakeBridge  # noqa: E402


class Pieces(unittest.TestCase):
    def test_exact_aligned_windows(self):
        self.assertEqual(rd.watch_pieces(0x1053, 4), [(0x1053, 1), (0x1054, 2), (0x1056, 1)])
        self.assertEqual(rd.watch_pieces(0x1054, 4), [(0x1054, 4)])
        self.assertEqual(rd.watch_pieces(0x1055, 2), [(0x1055, 1), (0x1056, 1)])
        self.assertEqual(rd.watch_pieces(0x1057, 1), [(0x1057, 1)])
        for host in range(0x1000, 0x1010):
            for n in (1, 2, 4, 8):
                pieces = rd.watch_pieces(host, n)
                self.assertEqual(sum(s for _, s in pieces), n)
                self.assertTrue(all(a % s == 0 for a, s in pieces))


class Memory:
    def read(self, address, length):
        return bytes(length)

    def close(self):
        pass


class ArmOddAddress(unittest.TestCase):
    def arm(self, state):
        layout = ra.Layout('SNES', '65816', (ra.Region('WRAM', 0x7E0000, 0x10000000, 0x20000),))
        binding = ra.Binding(5, 's', None, 'snes9x', False, layout)
        bridge = FakeBridge(state)
        dbg = rd.RetroDebug(None, bridge, asyncio.Lock(), '/tmp')
        profile = type('P', (), {'fmt': lambda s, a: f'0x{a:06X}', 'watch_options': lambda s: {},
                                 'captures': lambda s: []})()
        dbg._ready = lambda: (setattr(dbg, 'session', binding), profile)[1]
        with patch.object(ra, '_checked', lambda b: Memory()):
            view = asyncio.run(dbg._do_arm({'address': '0x7E2C53', 'length': 4}))
        return view, bridge, dbg

    def test_split_into_exact_slots(self):
        view, bridge, dbg = self.arm({})
        sets = [a for k, a in bridge.calls if k == 'watch_set']
        self.assertEqual([(a['address'], a['length']) for a in sets],
                         [('0x10002C53', 1), ('0x10002C54', 2), ('0x10002C56', 1)])
        self.assertTrue(all(a['captures'][0] == {'address': '0x10002C53', 'length': 4} for a in sets))
        self.assertEqual((view['state'], view['address'], dbg.owned['slots']), ('armed', '0x7E2C53', {0, 1, 2}))

    def test_too_few_free_slots_is_explained(self):
        with self.assertRaises(rd.DebugError) as ctx:
            self.arm({'pid': 5, 'watchpoints': {'0': {}, '1': {}}})
        self.assertIn('needs 3 hardware watch slots', str(ctx.exception))


if __name__ == '__main__':
    unittest.main()
