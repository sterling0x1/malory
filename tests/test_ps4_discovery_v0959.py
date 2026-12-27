import sys, unittest, subprocess
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import malory_process_finder as f
class Discovery(unittest.TestCase):
    def test_untagged_backend_retained_without_legacy_enumeration(self):
        row={'PID':99999999,'Comm':'shadps4','RSS':123}
        old=Mock(side_effect=AssertionError('active scanner entered'))
        with patch.object(f,'find_steam_game_processes',return_value=[]), patch.object(f,'get_running_executables',return_value=[row]):
            self.assertEqual(f.discover_native_processes(1,old),[row])
        old.assert_not_called()
    def test_isolated_enumerator_deadline(self):
        with patch('subprocess.run',side_effect=subprocess.TimeoutExpired('worker',3)) as run:
            self.assertEqual(f.isolated_legacy_processes(1),[])
            self.assertEqual(run.call_args.kwargs['timeout'],3.0)
    def test_isolated_output_ignores_native_log_lines(self):
        result=Mock(stdout='native log\nMALORY_PROCESSES=[{"PID":23}]\n')
        with patch('subprocess.run',return_value=result):
            self.assertEqual(f.isolated_legacy_processes(1),[{'PID':23}])
