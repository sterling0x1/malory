"""alpha.72: PS2 / Xbox Find searches 32-bit floats (Baldur's Gate: Dark Alliance keeps HP as a float)."""
import os
import struct
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [_ROOT, os.path.join(_ROOT, 'vendor')]

from malory_duckstation import DuckStation, float_bits
from malory_melonds import Session
from malory_pcsx2 import Pcsx2
from malory_target_core import FLOAT_GUESTS
from malory_xemu import Xemu


def ram(**floats):
    data = bytearray(4096)
    for name, (at, value) in floats.items():
        struct.pack_into('<f', data, at, value)
    return bytes(data)


class Engine(unittest.TestCase):
    def setUp(self):
        self.s = Pcsx2.__new__(Pcsx2)
        from malory_eden_compare import EdenComparator
        self.s.compare = EdenComparator(None)          # Python fallback (the native one is tested elsewhere)

    def test_flags(self):
        self.assertTrue(Pcsx2.FLOATS and Xemu.FLOATS)
        self.assertFalse(DuckStation.FLOATS)
        self.assertEqual(set(FLOAT_GUESTS), {'pcsx2', 'xemu'})

    def test_bits(self):
        self.assertEqual(float_bits('87.5'), struct.unpack('<I', struct.pack('<f', 87.5))[0])
        self.assertEqual(float_bits('25600'), 0x46C80000)        # the BGDA cheat's health value
        with self.assertRaises(ValueError):
            float_bits('abc')

    def test_exact_every(self):
        new = ram(hp=(0x100, 87.375), other=(0x200, 3.0))
        hits = self.s._filter('exact', None, new, 4, float_bits('87.375'), range(0, len(new), 4), True)
        self.assertEqual(list(hits), [0x100])

    def test_decreased_candidates(self):
        old, new = ram(hp=(0x100, 87.0), x=(0x200, 5.0)), ram(hp=(0x100, 61.5), x=(0x200, 9.0))
        import array
        hits = self.s._filter('decreased', old, new, 4, None, array.array('I', [0x100, 0x200]), True)
        self.assertEqual(list(hits), [0x100])
        hits = self.s._filter('exact', old, new, 4, float_bits('61.5'), array.array('I', [0x100, 0x200]), True)
        self.assertEqual(list(hits), [0x100])

    def test_rows_show_floats(self):
        class Inst:
            index_to_address = staticmethod(lambda i: i)
        import array
        self.s.session = Session(('g', 'Game'), 4, array.array('I', [0x100]), None, 1, None, None, 'exact', floating=True)
        rows = self.s._rows(Inst(), ram(hp=(0x100, 40.25)))
        self.assertEqual(rows['rows'][0]['value'], '40.25')
        self.assertTrue(rows['float'])


class Ui(unittest.TestCase):
    def test_float_button_for_ps2(self):
        src = open(os.path.join(_ROOT, 'ui', 'src', 'unified-find.js')).read()
        self.assertIn("const floatOk = target === 'pcsx2' || target === 'xemu';", src)
        self.assertIn("...(floatOk ? [{ id: '5', label: TYPE_CHIP[5] }] : [])", src)


if __name__ == '__main__':
    unittest.main()
