import unittest
from types import SimpleNamespace
from malory_duckstation import float_bits
from malory_melonds import Session, format_f32
from malory_pcsx2 import Pcsx2
from malory_xemu import Xemu
from malory_eden_compare import EdenComparator


class FindTests(unittest.TestCase):
    def test_float_round_trip(self):
        for bits in (0, 1, 0x80000000, 0x3f800001, 0x7f7fffff, 0xbf800008):
            self.assertEqual(float_bits(format_f32(bits)), bits)
        self.assertEqual(format_f32(float_bits('0.1')), '0.1')
        for invalid in ('inf', 'nan', '3.5e38'):
            with self.assertRaises(ValueError):
                float_bits(invalid)

    def test_empty_refinement_explains_undo(self):
        for engine in (Pcsx2, Xemu):
            scanner = engine.__new__(engine)
            scanner.session = Session()
            scanner.compare = EdenComparator(None)
            scanner._diagnostics = lambda *_: ''
            bridge = SimpleNamespace(snapshot=lambda: bytes(64))
            inst = SimpleNamespace(index_to_address=lambda index: index)
            args = dict(bits=32, float=True, mode='exact', value='99')
            scan = lambda action: scanner._scan(bridge, inst, ('ID', 'Game'), action, args)
            self.assertIn('Unknown', scan('first')['hint'])
            args['mode'] = 'unknown'
            self.assertEqual(scan('first')['count'], 16)
            args['mode'] = 'decreased'
            self.assertIn('Undo', scan('next')['hint'])
