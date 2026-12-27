"""Protocol model of the mGBA and VBA-M GDB stubs, for tests that must run anywhere.

NOT a real emulator. It reproduces the wire behaviour that matters to the Malory client, taken from
the stubs' source (mGBA src/debugger/gdb-stub.c, VBA-M src/core/gba/gbaRemote.cpp) and, for mGBA,
checked against a real headless build (tests/test_gba_debug_mgba.py):

  mgba  '?'->S02, 'g' = 17 regs, watch stop 'T05watch:<addr>;' (or bare S05), Ctrl-C -> S02,
        reads >512 bytes fail, writes patch ROM too
  vbam  '?'->T05 with all registers inline, 'g' includes 8 FP stubs, stops carry no watch address and
        are preceded by 'O<hex>' console packets, Ctrl-C is ignored, Z0 is armed for the CPU's current
        ARM/Thumb mode, ROM writes patch the in-memory ROM, packets are limited to ~1000 characters

Anything this file does that the real VBA-M does differently would make the VBA-M tests pass
wrongly, so the VBA-M tests are labelled 'modelled from source, not run against a real VBA-M'.
"""
import socket
import threading
import time

ROM, EWRAM, IWRAM = 0x08000000, 0x02000000, 0x03000000


def _hex32(value):
    return (value & 0xFFFFFFFF).to_bytes(4, 'little').hex()


class FakeStub:
    def __init__(self, flavor='mgba', rom=b''):
        self.flavor = flavor
        self.mem = {ROM: bytearray(rom.ljust(0x1000, b'\0')), EWRAM: bytearray(0x40000), IWRAM: bytearray(0x8000)}
        self.regs = {f'r{i}': 0 for i in range(13)}
        self.regs.update({'sp': 0x03007F00, 'lr': 0, 'pc': 0x08000000, 'cpsr': 0x1F})
        self.state = 'stopped'
        self.log = []          # every packet received, in order
        self.watches = []      # (type, addr, len)
        self.breaks = []       # (addr, thumb_mode_when_armed)
        self.sock = None
        self.lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.max_read = 512 if flavor == 'mgba' else 4096
        self.max_packet = 1000
        self.stray_before_g = None
        self.violations = []   # commands sent while a VBA-M game runs (the real stub cannot read them)
        threading.Thread(target=self._serve, daemon=True).start()

    # ------------------------------------------------------------ helpers
    def close(self):
        for s in (self.sock, self.listener):
            try:
                s.close()
            except Exception:
                pass

    def _region(self, address):
        for base, buf in self.mem.items():
            if base <= address < base + len(buf):
                return base, buf
        return None, None

    def _reply(self, text):
        data = text.encode()
        self.sock.sendall(b'$' + data + b'#' + f'{sum(data) & 255:02x}'.encode())

    def _regfile(self):
        names = [f'r{i}' for i in range(13)] + ['sp', 'lr']
        return [self.regs[n] for n in names], self.regs['pc'], self.regs['cpsr']

    def _g(self):
        low, pc, cpsr = self._regfile()
        out = ''.join(_hex32(v) for v in low) + _hex32(pc)
        if self.flavor == 'vbam':
            out += '0' * (8 * 24) + '0' * 8
        return out + _hex32(cpsr)

    def stop_packet(self, kind='trap', address=None, mode='watch'):
        if self.flavor == 'mgba':
            if kind == 'watch' and address is not None:
                return f'T05{mode}:{address:08x};'
            if kind == 'break':
                return 'T05hwbreak:;'
            return 'S02' if kind == 'interrupt' else 'S05'
        low, pc, cpsr = self._regfile()
        body = ''.join(f'{i:02x}:{_hex32(v)};' for i, v in enumerate(low)) + f'0f:{_hex32(pc)};19:{_hex32(cpsr)};'
        return 'T05' + body

    def fire(self, kind='watch', address=None, mode='watch', console=None, bare=False):
        """Emit a stop as the emulator would, if the game is running."""
        with self.lock:
            if self.state != 'running':
                return False
            self.state = 'stopped'
            if console and self.flavor == 'vbam':
                self._reply('O' + console.encode().hex())
            if bare:
                self._reply('S05')
            else:
                self._reply(self.stop_packet(kind, address, mode))
            return True

    def inject(self, text):
        with self.lock:
            self._reply(text)

    def wait_state(self, state, timeout=3.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.state == state:
                return True
            time.sleep(0.005)
        return False

    # -------------------------------------------------------------- server
    def _serve(self):
        try:
            self.sock, _ = self.listener.accept()
        except OSError:
            return
        buf = bytearray()
        try:
            while True:
                block = self.sock.recv(4096)
                if not block:
                    return
                buf.extend(block)
                while buf:
                    if buf[0] == 3:
                        del buf[0]
                        self.log.append('^C')
                        if self.flavor == 'mgba':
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
            return

    def _handle(self, p):
        c = p[0]
        if self.flavor == 'vbam' and self.state == 'running':
            self.violations.append(p)
            return
        if c == 'q':
            if p.startswith('qSupported'):
                self._reply('swbreak+;hwbreak+;QStartNoAckMode+' if self.flavor == 'mgba' else 'PacketSize=1000')
            else:
                self._reply('')
        elif c == '?':
            self._reply(self.stop_packet('interrupt'))
        elif c == 'g':
            if self.stray_before_g:
                self._reply(self.stray_before_g)
                self.stray_before_g = None
            self._reply(self._g())
        elif c == 'm':
            addr, length = (int(x, 16) for x in p[1:].split(','))
            if length > self.max_read:
                self._reply('E01')
                return
            base, buf = self._region(addr)
            if buf is None or addr + length > base + len(buf):
                self._reply('E01')
                return
            self._reply(bytes(buf[addr - base:addr - base + length]).hex())
        elif c == 'M':
            head, data = p[1:].split(':')
            addr, length = (int(x, 16) for x in head.split(','))
            if len(p) > self.max_packet + 40:
                self._reply('E01')
                return
            base, buf = self._region(addr)
            if buf is None:
                self._reply('E01')
                return
            buf[addr - base:addr - base + length] = bytes.fromhex(data)
            self._reply('OK')
        elif c in 'Zz':
            kind, rest = p[1], p[3:]
            addr, length = (int(x, 16) for x in rest.split(','))
            if c == 'Z':
                if kind == '0':
                    self.breaks.append((addr, bool(self.regs['cpsr'] & 0x20)))
                else:
                    self.watches.append((int(kind), addr, length))
            else:
                if kind == '0':
                    self.breaks = [b for b in self.breaks if b[0] != addr]
                else:
                    self.watches = [w for w in self.watches if not (w[0] == int(kind) and w[1] == addr)]
            self._reply('OK')
        elif c == 'c':
            self.state = 'running'
        elif c == 's':
            self._reply(self.stop_packet('trap') if self.flavor == 'mgba' else self.stop_packet('trap'))
        elif c == 'D':
            self.state = 'running'
            self._reply('OK')
        else:
            self._reply('')
