"""v0.5.5 regression coverage for Steam Deck multiple standalone mGBA PIDs."""
import pathlib
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import malory_mgba_direct as direct
from malory_mgba import MGBA

A=(10001,'100')
B=(10002,'200')
MAPPING=[direct.Map(0x100000,0x148000,'rw-p','')]

class ProcessSelectionTest(unittest.TestCase):
    def setUp(self):
        direct._ram_cache.clear()

    def test_auto_finds_only_verified_pid(self):
        def locate(pid):
            if pid == A[0]: raise direct.DirectUnavailable('No RAM allocated')
            return 0x100000
        with patch.object(direct,'running_mgba',return_value=[A,B]), \
             patch.object(direct,'find_ram',side_effect=locate), \
             patch.object(direct,'start_time',return_value=B[1]):
            with direct.DirectBridge() as bridge:
                self.assertEqual(bridge.pid,B[0])

    def test_two_verified_require_selection(self):
        with patch.object(direct,'running_mgba',return_value=[A,B]), \
             patch.object(direct,'find_ram',return_value=0x100000), \
             patch.object(direct,'start_time',side_effect=lambda pid: A[1] if pid == A[0] else B[1]):
            with self.assertRaisesRegex(direct.DirectUnavailable,'Multiple mGBA'):
                with direct.DirectBridge():pass
            with direct.DirectBridge(selected=B) as bridge:
                self.assertEqual(bridge.pid,B[0])

    def test_explicit_pid_reuse_rejected(self):
        with patch.object(direct,'running_mgba',return_value=[(B[0],'different-start')]):
            with self.assertRaisesRegex(direct.DirectUnavailable,'exited or restarted'):
                with direct.DirectBridge(selected=B):pass

    def test_process_api_does_not_guess_and_resets_on_switch(self):
        m=MGBA()
        with patch('malory_mgba.running_mgba_details',return_value=[{'pid':A[0],'start':A[1],'name':'mgba-qt'}, {'pid':B[0],'start':B[1],'name':'mgba-qt'}]), \
             patch('malory_mgba.running_mgba',return_value=[A,B]):
            a=m.request('processes',{})
            self.assertTrue(a['ok'],a)
            self.assertEqual([x['pid'] for x in a['result']['processes']],[A[0],B[0]])
            b=m.request('select-process',{'pid':B[0]})
            self.assertTrue(b['ok'],b)
            self.assertEqual(m.selected_mgba,B)
            self.assertEqual(m.session.round,0)
            c=m.request('processes',{})
            self.assertEqual(c['result']['selected'],B[0])
            d=m.request('select-process',{'pid':0})
            self.assertTrue(d['ok'],d)
            self.assertIsNone(m.selected_mgba)
        e=m.request('select-process',{'pid':99999})
        self.assertFalse(e['ok'])

if __name__=='__main__': unittest.main()
