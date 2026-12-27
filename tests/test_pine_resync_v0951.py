"""PINE: a timed-out request must not leave its late reply to answer the next one (stream desync)."""
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from malory_pine import PineClient, PineError  # noqa: E402


class SlowOnce(threading.Thread):
    """Answers READ8 with the address's low byte; the first request is answered late (after the client gave up)."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(4)
        self.first = True

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            while True:
                head = conn.recv(4)
                if len(head) < 4:
                    return
                body = conn.recv(struct.unpack('<I', head)[0] - 4)
                if self.first:
                    self.first = False
                    time.sleep(0.3)
                reply = bytes([0]) + bytes(body[i + 1] for i in range(0, len(body), 5))
                conn.sendall(struct.pack('<I', len(reply) + 4) + reply)
        except OSError:
            pass


class Resync(unittest.TestCase):
    def test_late_reply_does_not_answer_the_next_request(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, 'pcsx2.sock')
        server = SlowOnce(path)
        server.start()
        self.addCleanup(server.sock.close)
        client = PineClient(path, timeout=0.1)
        self.addCleanup(client.close)
        with self.assertRaises(PineError):
            client.read_raw(0x11, 1)                 # times out; its reply arrives later
        time.sleep(0.4)
        self.assertEqual(client.read_raw(0x22, 1), b'\x22', 'fresh connection: own answer, not the stale one')
        self.assertEqual(client.read_raw(0x33, 2), b'\x33\x34')


if __name__ == '__main__':
    unittest.main()
