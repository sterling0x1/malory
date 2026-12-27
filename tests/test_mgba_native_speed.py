"""Ensure mGBA guest RAM scans use the bundled native Go implementation."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from malory_mgba import RAM_SIZE,scan_native

class NativeSpeedTests(unittest.TestCase):
    def test_native_scan_and_refinement(self):
        memory=bytearray(RAM_SIZE)
        memory[0x0200:0x0202]=(20000).to_bytes(2,'little')
        first=scan_native('first',16,'exact',20000,bytes(memory),None,None)
        self.assertEqual(list(first),[0x200])
        previous=bytes(memory)
        memory[0x0200:0x0202]=(20001).to_bytes(2,'little')
        refined=scan_native('next',16,'increased',0,bytes(memory),previous,first)
        self.assertEqual(list(refined),[0x200])
        negative=scan_native('next',16,'unchanged',0,bytes(memory),previous,first)
        self.assertEqual(list(negative),[])

if __name__=='__main__':unittest.main()
