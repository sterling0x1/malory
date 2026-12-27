import ctypes
import os
import resource
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import memscan
import malory_process_finder as finder

class NativeCrash(unittest.TestCase):
    def test_safe_apis_never_enter_native_all_process_enumerator(self):
        row={'PID':os.getpid(), 'RSS':123}
        with patch.object(finder,'find_steam_game_processes',return_value=[row]), patch.object(memscan.lib,'GetGameProcesses',side_effect=AssertionError('unsafe enumeration')), patch.object(memscan.lib,'AutoSelectGameProcess',side_effect=AssertionError('unsafe automatic enumeration')):
            self.assertEqual(memscan.Memscan.get_game_processes(70),[row])
            with patch.object(memscan.Memscan,'select_game_process',return_value=row) as select:
                self.assertEqual(memscan.Memscan.auto_select_game_process(70),row)
                select.assert_called_once_with(70,os.getpid())

    def test_no_scan_when_selected_identity_is_stale(self):
        with patch.object(memscan,'_selected_identity',(70,123,'old')), patch.object(memscan,'_selectable_identity',return_value=None), patch.object(memscan.lib,'FirstScan',side_effect=AssertionError('implicit enumeration would crash')), patch.object(memscan.lib,'FuzzyFirstScan',side_effect=AssertionError('implicit enumeration would crash')):
            self.assertIsNone(memscan.Memscan.first_scan(70,'1',3,0))
            self.assertIsNone(memscan.Memscan.fuzzy_first_scan(70,3))

    def test_empty_cmdline_and_15_character_comm_reproduces_original_crash(self):
        if os.getuid()!=1000:
            self.skipTest('retained native enumerator targets UID 1000')
        fixture = subprocess.Popen([sys.executable, '-c',
            "import ctypes,os;ctypes.CDLL(None).prctl(15,b'memscan-bad-argv',0,0,0);os._exit(0)"])
        child = fixture.pid
        try:
            for _ in range(100):
                if Path(f'/proc/{child}/stat').read_text().split(') ',1)[1].startswith('Z'):
                    break
                time.sleep(.01)
            self.assertEqual(Path(f'/proc/{child}/cmdline').read_bytes(),b'')
            code="import resource;resource.setrlimit(resource.RLIMIT_CORE,(0,0));import memscan;memscan.lib.GetGameProcesses(70)"
            result=subprocess.run([sys.executable,'-c',code],cwd=str(Path(__file__).resolve().parents[1]),capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'slice bounds out of range',result.stderr)
            # Public replacement survives the exact same process table.
            self.assertIsInstance(memscan.Memscan.get_game_processes(70),list)
        finally:
            fixture.wait(timeout=5)
