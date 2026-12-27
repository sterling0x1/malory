"""PPSSPP's built-in remote debugger (WebSocket, subprotocol "debugger.ppsspp.org"). GPL-3.0-or-later.

PPSSPP (1.7+) serves a JSON debugger at ws://<host>:<port>/debugger once Settings > Tools > Developer tools >
"Allow remote debugger" is on. The port is chosen by PPSSPP (often random); Malory finds it from the sockets the
PPSSPP process itself is listening on, so nothing has to be typed in.

Requests: {"event": name, "ticket": t, ...params}. Replies echo the ticket; failures come back as
{"event": "error", "message": ..., "ticket": t}. Some events (cpu.stepping, cpu.resume, log, game.*) are broadcast
without a ticket; they are passed to listeners.

Stdlib only: a small RFC 6455 client (masked client frames, fragmented messages, ping / pong, close).
"""
from __future__ import annotations

import base64
import json
import os
import queue
import re
import socket
import struct
import threading
import time

SUBPROTOCOL = 'debugger.ppsspp.org'
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
CONNECT_TIMEOUT = 1.5
REPLY_TIMEOUT = 4.0


class PpssppDebugError(Exception):
    """PPSSPP answered with an error, or the debugger connection failed."""


class PpssppUnavailable(PpssppDebugError):
    """No reachable remote debugger for this PPSSPP process."""


OFF_HINT = ('PPSSPP\'s remote debugger is off. In PPSSPP open Settings > Tools > Developer tools and turn on '
            '"Allow remote debugger", then try again (the game can keep running).')


# ------------------------------------------------------------------ port discovery
def _socket_inodes(pid):
    out = set()
    try:
        names = os.listdir(f'/proc/{pid}/fd')
    except OSError:
        return out
    for name in names:
        try:
            target = os.readlink(f'/proc/{pid}/fd/{name}')
        except OSError:
            continue
        m = re.fullmatch(r'socket:\[(\d+)\]', target)
        if m:
            out.add(int(m.group(1)))
    return out


def listening_ports(pid):
    """[(host, port)] TCP sockets the process listens on (IPv4 and IPv6), from /proc/<pid>/net/tcp*."""
    inodes = _socket_inodes(pid)
    found = []
    for table, v6 in (('tcp', False), ('tcp6', True)):
        try:
            with open(f'/proc/{pid}/net/{table}', encoding='ascii', errors='replace') as stream:
                lines = stream.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != '0A':             # 0A = LISTEN
                continue
            try:
                inode = int(parts[9])
                host_hex, port_hex = parts[1].split(':')
                port = int(port_hex, 16)
            except ValueError:
                continue
            if inodes and inode not in inodes:
                continue
            if v6:
                found.append(('127.0.0.1', port))                # dual-stack listeners accept IPv4 loopback too
                found.append(('::1', port))
            else:
                raw = bytes.fromhex(host_hex)[::-1]
                ip = socket.inet_ntoa(raw)
                found.append(('127.0.0.1' if ip in ('0.0.0.0', '127.0.0.1') else ip, port))
    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ------------------------------------------------------------------ WebSocket client
class DebuggerConnection:
    """One WebSocket connection to PPSSPP's debugger. Thread-safe request(); broadcasts go to listeners."""

    def __init__(self, host, port, timeout=CONNECT_TIMEOUT, path='/debugger'):
        self.host, self.port = host, port
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        try:
            self._handshake(path)
        except Exception:
            self._sock.close()
            raise
        self._sock.settimeout(None)
        self._send_lock = threading.Lock()
        self._waiters = {}
        self._waiters_lock = threading.Lock()
        self._listeners = []
        self._ticket = 0
        self.closed = False
        self.version = None
        self._reader = threading.Thread(target=self._read_loop, name='ppsspp-debugger', daemon=True)
        self._reader.start()

    # ---- handshake and framing
    def _handshake(self, path):
        key = base64.b64encode(os.urandom(16)).decode()
        request = (f'GET {path} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\nUpgrade: websocket\r\n'
                   f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
                   f'Sec-WebSocket-Protocol: {SUBPROTOCOL}\r\n\r\n')
        self._sock.sendall(request.encode())
        head = b''
        while b'\r\n\r\n' not in head:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise PpssppUnavailable('PPSSPP closed the connection during the WebSocket handshake')
            head += chunk
            if len(head) > 65536:
                raise PpssppUnavailable('Not a WebSocket server')
        header, self._buffer = head.split(b'\r\n\r\n', 1)
        status = header.split(b'\r\n', 1)[0].decode('latin-1')
        if ' 101 ' not in status + ' ':
            raise PpssppUnavailable(f'Port {self.port} is not PPSSPP\'s remote debugger ({status.strip()})')

    def _recv_exact(self, n):
        while len(self._buffer) < n:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError('closed')
            self._buffer += chunk
        data, self._buffer = self._buffer[:n], self._buffer[n:]
        return data

    def _send_frame(self, opcode, payload):
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack('>H', n)
        else:
            header += bytes([0x80 | 127]) + struct.pack('>Q', n)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        with self._send_lock:
            self._sock.sendall(bytes(header) + mask + masked)

    def _read_message(self):
        parts, first_op = [], None
        while True:
            b0, b1 = self._recv_exact(2)
            fin, opcode = b0 & 0x80, b0 & 0x0F
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack('>H', self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._recv_exact(8))[0]
            mask = self._recv_exact(4) if b1 & 0x80 else None
            payload = self._recv_exact(n)
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x9:                                   # ping
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                raise ConnectionError('closed by PPSSPP')
            if opcode in (0x1, 0x2):
                first_op, parts = opcode, [payload]
            elif opcode == 0x0:
                parts.append(payload)
            if fin and first_op is not None:
                return b''.join(parts)

    def _read_loop(self):
        try:
            while True:
                raw = self._read_message()
                try:
                    message = json.loads(raw.decode('utf-8', errors='replace'))
                except ValueError:
                    continue
                if not isinstance(message, dict):
                    continue
                ticket = message.get('ticket')
                with self._waiters_lock:
                    box = self._waiters.pop(ticket, None) if ticket is not None else None
                if box is not None:
                    box.put(message)
                    continue
                for listener in list(self._listeners):
                    try:
                        listener(message)
                    except Exception:
                        pass
        except (OSError, ConnectionError, ValueError, struct.error):
            pass
        finally:
            self.closed = True
            with self._waiters_lock:
                waiters, self._waiters = self._waiters, {}
            for box in waiters.values():
                box.put({'event': 'error', 'message': 'PPSSPP closed the debugger connection'})

    # ---- public
    def add_listener(self, fn):
        self._listeners.append(fn)

    def remove_listener(self, fn):
        try:
            self._listeners.remove(fn)
        except ValueError:
            pass

    def send(self, event, **params):
        """Fire and forget (cpu.resume / cpu.stepping may not answer with a ticket)."""
        if self.closed:
            raise PpssppDebugError('PPSSPP closed the debugger connection')
        self._send_frame(0x1, json.dumps({'event': event, **params}).encode())

    def request(self, event, timeout=REPLY_TIMEOUT, **params):
        if self.closed:
            raise PpssppDebugError('PPSSPP closed the debugger connection')
        with self._waiters_lock:
            self._ticket += 1
            ticket = f'rr{self._ticket}'
            box = queue.Queue(1)
            self._waiters[ticket] = box
        try:
            self._send_frame(0x1, json.dumps({'event': event, 'ticket': ticket, **params}).encode())
        except OSError as exc:
            with self._waiters_lock:
                self._waiters.pop(ticket, None)
            raise PpssppDebugError(f'PPSSPP debugger: {exc}') from exc
        try:
            reply = box.get(timeout=timeout)
        except queue.Empty:
            with self._waiters_lock:
                self._waiters.pop(ticket, None)
            raise PpssppDebugError(f'PPSSPP did not answer "{event}" (is a menu or dialog open in PPSSPP?)') from None
        if reply.get('event') == 'error':
            raise PpssppDebugError(f'PPSSPP: {reply.get("message") or "request failed"} ({event})')
        return reply

    def close(self):
        if self.closed:
            try:
                self._sock.close()
            except OSError:
                pass
            return
        self.closed = True
        try:
            self._send_frame(0x8, b'')
        except OSError:
            pass
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def connect(pid, ports_fn=listening_ports, factory=DebuggerConnection):
    """Connect to the remote debugger of PPSSPP process ``pid``; raises PpssppUnavailable with a plain reason."""
    candidates = ports_fn(pid)
    if not candidates:
        raise PpssppUnavailable(OFF_HINT)
    errors = []
    for host, port in candidates:
        try:
            conn = factory(host, port)
        except (OSError, PpssppDebugError) as exc:
            errors.append(f'{host}:{port} {exc}')
            continue
        try:
            reply = conn.request('version', name='Malory', version='1', timeout=2.0)
            conn.version = str(reply.get('version') or '')
        except PpssppDebugError:
            pass                                    # older builds may not answer "version"; game.status decides
        return conn
    raise PpssppUnavailable(OFF_HINT + ' (PPSSPP listens on ' + ', '.join(f'{p}' for _h, p in candidates) +
                            ' but none answered as the debugger.)')


GAME_EVENTS = ('game.start', 'game.quit', 'game.reset')


class Session:
    """A cached connection per PPSSPP process; reconnects once if PPSSPP dropped it.

    Also counts game loads per process: PPSSPP broadcasts game.start / game.quit (and game.reset) to every debugger
    client, so ``generation(pid)`` changes the moment a game is quit, reset or another one is loaded — even a reload
    of the same game, which its ID alone cannot show. Freezes and live edits are bound to it."""

    def __init__(self, connect_fn=connect):
        self._connect = connect_fn
        self._conns = {}
        self._lock = threading.Lock()
        self._generation = {}
        self._watchers = []

    def generation(self, pid):
        return self._generation.get(pid, 0)

    def on_event(self, fn):
        """fn(pid, message) for every broadcast from any PPSSPP connection (pause bookkeeping)."""
        self._watchers.append(fn)

    def _listener(self, pid):
        def listen(message):
            if message.get('event') in GAME_EVENTS:
                self._generation[pid] = self._generation.get(pid, 0) + 1
            for fn in list(self._watchers):
                try:
                    fn(pid, message)
                except Exception:
                    pass
        return listen

    def get(self, pid):
        with self._lock:
            conn = self._conns.get(pid)
            if conn is not None and not conn.closed:
                return conn
            conn = self._connect(pid)
            if hasattr(conn, 'add_listener'):
                conn.add_listener(self._listener(pid))
            self._conns[pid] = conn
            return conn

    def connected(self, pid):
        conn = self._conns.get(pid)
        return conn is not None and not conn.closed

    def request(self, pid, event, **params):
        conn = self.get(pid)
        try:
            return conn.request(event, **params)
        except PpssppDebugError:
            if not conn.closed:
                raise
        self.drop(pid)
        return self.get(pid).request(event, **params)

    def drop(self, pid):
        with self._lock:
            conn = self._conns.pop(pid, None)
        if conn is not None:
            conn.close()

    def close(self):
        with self._lock:
            conns, self._conns = list(self._conns.values()), {}
        for conn in conns:
            conn.close()


def b64(data):
    return base64.b64encode(bytes(data)).decode('ascii')


def unb64(text):
    return base64.b64decode(text or '')


def wait_until(fn, timeout, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(step)
    return fn()
