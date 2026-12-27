"""Protocol model of DuckStation's GDB server (src/core/gdb_server.cpp, 0.1-12614). NOT a real emulator.

Modelled from the source: 73-register 'g' (38 real + 'xxxxxxxx' padding), '?' -> S05 and the system is paused
on connect, no 'D' packet (empty reply), Z0 kind 4, Z2/Z3/Z4 length <= 256, memory reads <= 8192 bytes, stop
replies S05 / T05watch:ADDR; / T05rwatch: / T05awatch:, 0x03 interrupt -> S02, 'c' gets no reply."""
import socket
import threading
import time

RAM = 0x80000000


def hex32(v):
    return (v & 0xFFFFFFFF).to_bytes(4, 'little').hex()


class FakeDuck:
    def __init__(self):
        self.ram = bytearray(0x200000)
        self.regs = [0] * 32
        self.special = {'sr': 0x10400000, 'lo': 0, 'hi': 0, 'badvaddr': 0, 'cause': 0, 'pc': RAM + 0x1000}
        self.state = 'running'
        self.log, self.watches, self.breaks = [], [], []
        self.sock = None
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.resumed_on_disconnect = None
        self.run_to = None                           # pc the game reaches after 'c' (when a Z0 is set there)
        self.step_effect = {}                        # register changes made by one 's' (simulates a stale instruction)
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self):
        for s in (self.sock, self.listener):
            try:
                s.close()
            except Exception:
                pass

    def put(self, address, *words):
        for i, w in enumerate(words):
            o = (address & 0x1FFFFF) + i * 4
            self.ram[o:o + 4] = w.to_bytes(4, 'little')

    def _reply(self, text):
        d = text.encode()
        self.sock.sendall(b'$' + d + b'#' + f'{sum(d) & 255:02x}'.encode())

    def _g(self):
        s = self.special
        vals = self.regs + [s['sr'], s['lo'], s['hi'], s['badvaddr'], s['cause'], s['pc']]
        return ''.join(hex32(v) for v in vals) + 'xxxxxxxx' * (73 - 38)

    def fire(self, address, mode='watch', pc=None):
        with self.lock:
            if self.state != 'running':
                return False
            self.state = 'stopped'
            if pc is not None:
                self.special['pc'] = pc
            self._reply(f'T05{mode}:{address:x};')
            return True

    def wait_state(self, state, timeout=3.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.state == state:
                return True
            time.sleep(0.005)
        return False

    def _serve(self):
        while True:
            try:
                self.sock, _ = self.listener.accept()
            except OSError:
                return
            self.state = 'stopped'                   # connecting pauses the system
            if not self._serve_one():
                return

    def _serve_one(self):
        buf = bytearray()
        try:
            while True:
                block = self.sock.recv(4096)
                if not block:
                    self.resumed_on_disconnect = True
                    return True
                buf.extend(block)
                while buf:
                    if buf[0] == 3:
                        del buf[0]
                        self.log.append('^C')
                        with self.lock:
                            self.state = 'stopped'
                            self._reply('S02')
                        continue
                    if buf[0] in b'+-':
                        del buf[0]
                        continue
                    if buf[0] != ord('$') or b'#' not in buf or len(buf) < buf.index(b'#') + 3:
                        break
                    end = buf.index(b'#')
                    payload = bytes(buf[1:end]).decode()
                    del buf[:end + 3]
                    self.sock.sendall(b'+')
                    self.log.append(payload)
                    with self.lock:
                        self._handle(payload)
        except OSError:
            return True

    def _handle(self, p):
        c = p[0]
        if c == 'q':
            self._reply('PacketSize=4000;qXfer:features:read+' if p.startswith('qSupported') else '')
        elif c == '?':
            self._reply('S05')
        elif c == 'g':
            self._reply(self._g())
        elif c == 'm':
            addr, length = (int(x, 16) for x in p[1:].split(','))
            o = addr & 0x1FFFFF
            if length > 8192 or (addr >> 29) not in (0, 4, 5) or o + length > len(self.ram):
                self._reply('E01')
            else:
                self._reply(bytes(self.ram[o:o + length]).hex())
        elif c == 'M':
            head, data = p[1:].split(':')
            addr, length = (int(x, 16) for x in head.split(','))
            o = addr & 0x1FFFFF
            self.ram[o:o + length] = bytes.fromhex(data)
            self._reply('OK')
        elif c in 'Zz':
            kind, rest = int(p[1]), p[3:]
            addr, length = (int(x, 16) for x in rest.split(','))
            if kind > 4 or (kind == 0 and length != 4) or (kind > 1 and length > 256):
                self._reply('E01')
                return
            item = (kind, addr, length)
            if c == 'Z':
                (self.breaks if kind <= 1 else self.watches).append(item)
            else:
                for lst in (self.breaks, self.watches):
                    if item in lst:
                        lst.remove(item)
            self._reply('OK')
        elif c == 's':
            self.special['pc'] += 4
            for index, value in self.step_effect.items():
                self.regs[index] = value
            self._reply('S05')
        elif c == 'c':
            self.state = 'running'                   # no reply until the next stop
            if self.run_to is not None and any(k == 0 and a == self.run_to for k, a, _ in self.breaks):
                threading.Timer(0.05, lambda: self.fire(self.run_to, mode='swbreak', pc=self.run_to)).start()
        elif c == 'D':
            self._reply('')                          # unsupported in DuckStation
        else:
            self._reply('')
