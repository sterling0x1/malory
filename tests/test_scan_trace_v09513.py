import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ['DECKY_PLUGIN_LOG_DIR'] = tempfile.mkdtemp()
import malory_scan_trace as t
from malory_pc_scan import layout_summary


class TraceTests(unittest.TestCase):
    def test_progress_and_cancel(self):
        t.begin(pieces=3, total_bytes=9)
        t.update(done_pieces=1)
        snap = t.snapshot()
        self.assertEqual(snap['state'], 'running'); self.assertEqual(snap['done_pieces'], 1)
        self.assertFalse(t.cancelled()); t.request_cancel(); self.assertTrue(t.cancelled())
        t.begin(); self.assertFalse(t.cancelled())
        t.finish('done'); self.assertEqual(t.snapshot()['state'], 'done')

    def test_log_written(self):
        t.trace('unit', a=1)
        self.assertIn('unit a=1', open(t.log_path()).read())

    def test_layout_summary_orders_by_size(self):
        maps = ('1000-2000 rw-p 0 0:0 0 [heap]\n'
                '10000000-50000000 rw-p 0 0:0 0 /big\n'
                '7000-8000 r--p 0 0:0 0 /ro\n')
        out = layout_summary(maps)
        self.assertEqual(len(out), 2); self.assertTrue(out[0].startswith('1024MiB'))


if __name__ == '__main__':
    unittest.main()
