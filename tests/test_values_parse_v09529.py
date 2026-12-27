import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from malory_values import encode, parse_int


class Parse(unittest.TestCase):
    def test_zero_padded_value_box_text(self):           # Deck: Freeze '0000000327' failed (alpha.28)
        self.assertEqual(encode('0000000327', 3), (327).to_bytes(4, 'little'))
        self.assertEqual(parse_int('0x1F'), 31)
        self.assertEqual(parse_int('-0x10'), -16)
        self.assertEqual(encode('-1', 2), b'\xff\xff')
        with self.assertRaises(ValueError):
            parse_int('12a')


if __name__ == '__main__':
    unittest.main()
