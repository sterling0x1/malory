"""A fake PPSSPP remote debugger for tests: a real WebSocket server over fake PSP RAM in this process.

Models what Malory relies on: the handshake (subprotocol debugger.ppsspp.org), tickets and error events,
game.status, memory.base, memory.read_u32 / read / write, memory.disasm (PPSSPP's own names, a two-word "li" macro
line, and the real instruction behind a compiled block), memory breakpoints that log hits or pause the CPU
(cpu.stepping broadcast, cpu.resume), and PPSSPP's JIT: compiled block starts hold an "emuhack" word in RAM; a debugger
write drops the block (invalidate=True) so the edit runs.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import mmap
import socket
import struct
import threading

from malory_mips import decode_mips

RAM_START = 0x08000000
RAM_SIZE = 32 << 20
EMUHACK = 0x68000000


class FakePpsspp:
    def __init__(self, invalidate=True, game=None):
        # mmap, like PPSSPP's own reservation: always high in the address space (a malloc'd block can land below
        # 0x08000000, which no real PPSSPP base does).
        self.mem = mmap.mmap(-1, RAM_SIZE)
        self.buf = ctypes.c_char.from_buffer(self.mem)
        self.host = ctypes.addressof(self.buf)
        self.base = self.host - RAM_START
        self.invalidate = invalidate
        self.game = game if game is not None else {'id': 'ULUS10041', 'title': 'Test Game', 'version': '1.00'}
        self.compiled = {}               # PSP address -> original word (RAM holds an emuhack there)
        self.memchecks = {}              # (address, size) -> params
        self.stepping = threading.Event()
        self.resumed = threading.Event()
        self.clients = []
        self.lock = threading.Lock()
        self.calls = []
        self.log_hits = True
        self.regs = {'v0': 0x63, 'a0': 0x08A00000, 'sp': 0x09FFF000, 'ra': 0x08804100, 'pc': 0x08804000}
        self.regs_need_stepping = False          # some builds may refuse register reads while the game runs
        self.cpu_stepping = False
        self.fail_writes = set()                 # PSP addresses whose debugger writes fail (error)
        self.no_readback = False                 # memory.disasm / memory.read unavailable
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(4)
        self.port = self.server.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    # ---- RAM helpers
    def put(self, address, data):
        ctypes.memmove(self.host + address - RAM_START, bytes(data), len(data))

    def get(self, address, n):
        return ctypes.string_at(self.host + address - RAM_START, n)

    def word(self, address):
        return struct.unpack('<I', self.get(address, 4))[0]

    def put_word(self, address, value):
        self.put(address, struct.pack('<I', value))

    def compile_block(self, address):
        """PPSSPP's JIT: the block start's word is replaced in RAM by an emuhack."""
        self.compiled[address] = self.word(address)
        self.put_word(address, EMUHACK | (len(self.compiled) & 0xFFFFFF))

    def original(self, address):
        return self.compiled.get(address, self.word(address))

    def maps(self, _pid):
        return [(self.host - 4096 * 16, self.host - 4096 * 8, 'r--p', ''),
                (self.host, self.host + RAM_SIZE, 'rw-s', '/memfd:PPSSPP (deleted)')]

    def stop(self):
        self._stop = True
        self.buf = None
        try:
            self.server.close()
        except OSError:
            pass
        for conn in list(self.clients):
            try:
                conn.close()
            except OSError:
                pass

    def switch_game(self, game):
        """Load another game in the same PPSSPP process (same PID): quit, new game, start."""
        self.broadcast({'event': 'game.quit'})
        self.game = game
        self.broadcast({'event': 'game.start', 'game': game})

    # ---- game actions (tests)
    def game_store(self, pc, address, value, size=4):
        """The game executes a store at pc. Memory breakpoints log or pause as PPSSPP would."""
        hit = [p for (a, s), p in self.memchecks.items() if a < address + size and address < a + s and p.get('write')]
        if hit:
            params = hit[0]
            if params.get('log') and self.log_hits:
                self.broadcast({'event': 'log', 'timestamp': '0', 'header': 'MEMMAP', 'channel': 'MEMMAP', 'level': 1,
                                'message': f'CHK Write{size * 8}({value:08x}) at {address:08x} (), PC={pc:08x} (z_un)\n'})
            if params.get('enabled'):
                self.resumed.clear()
                self.stepping.set()
                self.broadcast({'event': 'cpu.stepping', 'pc': pc, 'ticks': 1, 'reason': 'memory.breakpoint',
                                'relatedAddress': address})
                if not self.resumed.wait(3):
                    raise AssertionError('debugger left the game paused')
                self.stepping.clear()
        self.put(address, value.to_bytes(size, 'little'))

    # ---- protocol
    def broadcast(self, message):
        for conn in list(self.clients):
            try:
                self._send(conn, message)
            except OSError:
                pass

    def _send(self, conn, message):
        payload = json.dumps(message).encode()
        head = bytearray([0x81])
        if len(payload) < 126:
            head.append(len(payload))
        elif len(payload) < 65536:
            head += bytes([126]) + struct.pack('>H', len(payload))
        else:
            head += bytes([127]) + struct.pack('>Q', len(payload))
        with self.lock:
            conn.sendall(bytes(head) + payload)

    def _accept(self):
        while not self._stop:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _recv(self, conn, n, buf):
        while len(buf[0]) < n:
            chunk = conn.recv(65536)
            if not chunk:
                raise ConnectionError
            buf[0] += chunk
        out, buf[0] = buf[0][:n], buf[0][n:]
        return out

    def _serve(self, conn):
        data = b''
        while b'\r\n\r\n' not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b'\r\n\r\n', 1)
        lines = head.decode().split('\r\n')
        fields = {k.lower(): v.strip() for k, _, v in (line.partition(':') for line in lines[1:])}
        if not lines[0].startswith('GET /debugger') or 'debugger.ppsspp.org' not in fields.get('sec-websocket-protocol', ''):
            conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
            conn.close()
            return
        accept = base64.b64encode(hashlib.sha1((fields['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
                                               .encode()).digest()).decode()
        conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                      f'Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: debugger.ppsspp.org\r\n\r\n').encode())
        self.clients.append(conn)
        buf = [rest]
        try:
            while True:
                b0, b1 = self._recv(conn, 2, buf)
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack('>H', self._recv(conn, 2, buf))[0]
                elif n == 127:
                    n = struct.unpack('>Q', self._recv(conn, 8, buf))[0]
                mask = self._recv(conn, 4, buf)
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(self._recv(conn, n, buf)))
                if b0 & 0x0F == 0x8:
                    break
                message = json.loads(payload)
                reply = self._handle(message)
                if reply is not None:
                    if 'ticket' in message:
                        reply['ticket'] = message['ticket']
                    self._send(conn, reply)
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            if conn in self.clients:
                self.clients.remove(conn)
            conn.close()

    def _handle(self, m):
        event = m.get('event')
        self.calls.append(m)
        ok = {'event': event}
        if event == 'version':
            return {**ok, 'name': 'PPSSPP', 'version': 'v1.17.1-fake'}
        if event == 'game.status':
            return {**ok, 'game': self.game, 'paused': False}
        if event == 'memory.base':
            return {**ok, 'addressHex': f'{self.base:016x}'}
        if event == 'cpu.status':
            return {**ok, 'stepping': self.stepping.is_set() or self.cpu_stepping, 'paused': False, 'pc': 0x08804000,
                    'ticks': 1}
        if event == 'cpu.resume':
            self.cpu_stepping = False
            self.resumed.set()
            return None
        if event == 'cpu.stepping':
            self.cpu_stepping = True
            return None
        if event == 'cpu.getAllRegs':
            if self.regs_need_stepping and not (self.cpu_stepping or self.stepping.is_set()):
                return {'event': 'error', 'message': 'CPU not stepping', 'level': 2}
            gpr = ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
                   's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra',
                   'pc', 'hi', 'lo']
            return {**ok, 'categories': [
                {'id': 0, 'name': 'GPR', 'registerNames': gpr, 'uintValues': [self.regs.get(n, 0) for n in gpr],
                 'floatValues': ['0'] * len(gpr)},
                {'id': 1, 'name': 'FPU', 'registerNames': [f'f{i}' for i in range(32)],
                 'uintValues': [0x3FC00000 if i == 12 else 0 for i in range(32)],
                 'floatValues': ['1.5' if i == 12 else '0' for i in range(32)]},
                {'id': 2, 'name': 'VFPU', 'registerNames': [f'v{i:03}' for i in range(128)],
                 'uintValues': [0] * 128, 'floatValues': ['0'] * 128}]}                                  # PPSSPP broadcasts cpu.resume instead of a ticket reply
        address = m.get('address')
        if event == 'memory.read_u32':
            return {**ok, 'value': self.word(address)}
        if event in ('memory.disasm', 'memory.read') and self.no_readback:
            return {'event': 'error', 'message': 'not available', 'level': 2}
        if event == 'memory.write' and any(address <= a < address + len(base64.b64decode(m['base64']))
                                           for a in self.fail_writes):
            return {'event': 'error', 'message': 'write failed', 'level': 2}
        if event == 'memory.read':
            if m.get('replacements'):
                data = self.get(address, m['size'])
            else:
                data = b''.join(struct.pack('<I', self.original(address + i)) for i in range(0, m['size'], 4))
            return {**ok, 'base64': base64.b64encode(data).decode()}
        if event == 'memory.write':
            data = base64.b64decode(m['base64'])
            for i in range(0, len(data), 4):
                at = address + i
                if at in self.compiled and self.invalidate:
                    del self.compiled[at]                 # InvalidateICache: the block is dropped
            if any(address <= a < address + len(data) for a in self.compiled):
                for i in range(0, len(data), 4):          # no invalidation: the block keeps running old code
                    if address + i in self.compiled:
                        self.compiled[address + i] = struct.unpack('<I', data[i:i + 4])[0]
                        continue
                    self.put(address + i, data[i:i + 4])
            else:
                self.put(address, data)
            return ok
        if event == 'memory.disasm':
            lines, at, end = [], address, address + 4 * m.get('count', 1)
            while at < end:
                w0, w1 = self.original(at), self.original(at + 4)
                if w0 >> 26 == 0x0F and w1 >> 26 == 0x0D and (w0 >> 16) & 31 == (w1 >> 21) & 31 == (w1 >> 16) & 31:
                    reg = decode_mips(struct.pack('<I', w1), at + 4)[0]['operands'].split(',')[0]
                    lines.append({'type': 'macro', 'address': at, 'addressSize': 8, 'encoding': w0,
                                  'macroEncoding': [w0, w1], 'name': 'li',
                                  'params': f'{reg}, 0x{((w0 & 0xFFFF) << 16) | (w1 & 0xFFFF):X}'})
                    at += 8
                    continue
                if w0 & 0xFC00003F == 0x0000002C:          # Allegrex max: Capstone does not know it
                    rows = [{'mnemonic': 'max', 'operands': 'v0, a0, a1'}]
                else:
                    rows = decode_mips(struct.pack('<I', w0), at)
                line = {'type': 'opcode', 'address': at, 'addressSize': 4, 'encoding': w0,
                        'name': rows[0]['mnemonic'], 'params': rows[0]['operands']}
                if rows[0].get('target'):
                    line['branch'] = {'targetAddress': int(rows[0]['target'], 16), 'isConditional': True}
                lines.append(line)
                at += 4
            return {**ok, 'range': {'start': address, 'end': end}, 'lines': lines, 'branchGuides': []}
        if event == 'memory.breakpoint.add':
            self.memchecks[(address, m['size'])] = dict(m)
            return ok
        if event == 'memory.breakpoint.remove':
            if self.memchecks.pop((address, m['size']), None) is None:
                return {'event': 'error', 'message': 'Breakpoint not found', 'level': 2}
            return ok
        return {'event': 'error', 'message': 'Unknown event: ' + str(event), 'level': 2}
