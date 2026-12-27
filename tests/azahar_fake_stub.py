"""A minimal GDB server reproducing Azahar's stub replies (src/core/gdbstub/gdbstub.cpp).

Used only by tests. Memory is a dict of 4 KiB pages; PC/SP/LR/CPSR are scriptable and
``fire_watch`` simulates the CPU touching a watched address while running.
"""
import socket
import threading


def _cks(data):
    return f'{sum(data) & 255:02x}'.encode()


class FakeAzaharStub:
    def __init__(self):
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.mem = {}
        self.regs = [0] * 16
        self.regs[13], self.regs[14], self.regs[15] = 0x0FFFFF00, 0x00100010, 0x00100000
        self.cpsr = 0x10
        self.running = False
        self.watch = {}
        self.breaks = set()
        self.log = []
        self.conn = None
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    # memory helpers ------------------------------------------------------
    def write(self, address, data):
        for i, b in enumerate(data):
            page = self.mem.setdefault((address + i) >> 12, bytearray(4096))
            page[(address + i) & 0xFFF] = b

    def read(self, address, length):
        out = bytearray()
        for i in range(length):
            page = self.mem.get((address + i) >> 12)
            if page is None:
                return None
            out.append(page[(address + i) & 0xFFF])
        return bytes(out)

    # protocol ------------------------------------------------------------
    def _send(self, text):
        data = text.encode()
        self.conn.sendall(b'$' + data + b'#' + _cks(data))

    def _stop(self, signal=5, extra=''):
        def le(v):
            return v.to_bytes(4, 'little').hex()
        self.running = False
        self._send(f'T{signal:02x}0f:{le(self.regs[15])};0d:{le(self.regs[13])};0e:{le(self.regs[14])};thread:1;{extra}')

    def fire_watch(self, address, kind='watch', pc=0x00100008):
        """Simulate the game touching `address` while running (Azahar's CheckBreakpoint)."""
        with self.lock:
            for (wtype, waddr, wlen) in self.watch:
                if waddr <= address < waddr + wlen and self.running:
                    self.regs[15] = pc
                    self._stop(5, f'{kind}:{address:x};')
                    return True
        return False

    def fire_break(self, pc):
        """Simulate the game reaching instruction `pc` while running."""
        with self.lock:
            if pc in self.breaks and self.running:
                self.regs[15] = pc
                self._stop(5, 'swbreak:;')
                return True
        return False

    def _serve(self):
        self.conn, _ = self.server.accept()
        buf = bytearray()
        while True:
            try:
                chunk = self.conn.recv(4096)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while buf:
                if buf[0] in b'+-':
                    del buf[0]
                    continue
                if buf[0] == 3:
                    del buf[0]
                    with self.lock:
                        self.log.append('^C')
                        if self.running:
                            self._stop(2)
                    continue
                if buf[0] != ord('$'):
                    del buf[0]
                    continue
                end = buf.find(b'#')
                if end < 0 or len(buf) < end + 3:
                    break
                packet = buf[1:end].decode()
                del buf[:end + 3]
                self.conn.sendall(b'+')
                with self.lock:
                    self.log.append(packet)
                    self._handle(packet)

    def _handle(self, p):
        if p.startswith('qSupported'):
            self._send('PacketSize=2710;qXfer:features:read+;vContSupported+')
        elif p == '?':
            self._stop(0)
        elif p == 'g':
            regs = ''.join(r.to_bytes(4, 'little').hex() for r in self.regs)
            regs += self.cpsr.to_bytes(4, 'little').hex() + '00' * 8 * 16 + '00' * 4 * 2
            self._send(regs)
        elif p.startswith('m'):
            addr, length = (int(x, 16) for x in p[1:].split(','))
            data = self.read(addr, length)
            self._send('E0E' if data is None else data.hex())
        elif p.startswith('M'):
            head, data = p[1:].split(':')
            addr, length = (int(x, 16) for x in head.split(','))
            self.write(addr, bytes.fromhex(data)[:length])
            self._send('OK')
        elif p[0] in 'Zz' and p[1] == '0':
            addr = int(p.split(',')[1], 16)
            (self.breaks.add if p[0] == 'Z' else self.breaks.discard)(addr)
            self._send('OK')
        elif p[0] in 'Zz' and p[1] in '234':
            kind, addr, length = p[1], int(p.split(',')[1], 16), int(p.split(',')[2], 16)
            key = (kind, addr, length)
            if p[0] == 'Z':
                self.watch[key] = True
            else:
                self.watch.pop(key, None)
            self._send('OK')
        elif p == 'c':
            self.running = True          # no reply until the next stop
            if self.regs[15] in self.breaks:
                self._stop(5, 'swbreak:;')   # continuing ON a breakpoint stops again at once
        elif p == 's':
            self.regs[15] += 4
            self._stop(5)
        elif p == 'D':
            self._send('OK')
            self.running = True
        else:
            self._send('')

    def close(self):
        try:
            self.conn and self.conn.close()
        finally:
            self.server.close()
