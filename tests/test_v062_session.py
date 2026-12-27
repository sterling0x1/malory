import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from malory_session import MalorySession

class UITabState(unittest.TestCase):
    def test_emulator_and_main_tabs_persist(self):
        with tempfile.TemporaryDirectory() as d:
            s=MalorySession(d)
            self.assertTrue(s.save({'appid':42,'pid':0,'mainTab':'emulator','emulatorTab':'vbam','scanValue':'1337'})['ok'])
            state=s.load(42)['state']
            self.assertEqual((state['mainTab'],state['emulatorTab'],state['scanValue']),('emulator','vbam','1337'))
            self.assertTrue(s.update_tools(42,0,{'toolsTab':'Pointers','toolsAddress':'0x1234','toolsWatchAddress':'0x5678'})['ok'])
            state=s.load(42)['state']
            self.assertEqual((state['mainTab'],state['emulatorTab']),('emulator','vbam'))
            self.assertEqual((state['toolsAddress'],state['toolsWatchAddress']),('0x1234','0x5678'))

if __name__=='__main__': unittest.main()
