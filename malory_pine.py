"""PINE client (the IPC protocol of stock PCSX2, also spoken by some other emulators). GPL-3.0-or-later.

Wire format (PCSX2 PINEServer): every request is one little-endian u32 total size (including itself) followed by one
or more commands, each an opcode byte plus its arguments. The reply is a u32 total size, one result byte
(0x00 ok, 0xFF fail) for the whole batch, then each command's answer in order. Strings come back as a u32 length
and that many bytes (NUL-terminated). Several commands may be batched; answers carry no tags, so the client knows
their sizes. Written from the published protocol and PCSX2 behaviour; real PCSX2 builds are not tested here.

Malory connects through ``/proc/<pid>/root`` so a Flatpak or AppImage socket path inside the emulator's own mount
namespace works the same as a native one.
"""
from __future__ import annotations

import os
import re
import socket
import struct

READ8, READ16, READ32, READ64 = 0, 1, 2, 3
WRITE8, WRITE16, WRITE32, WRITE64 = 4, 5, 6, 7
VERSION, SAVE_STATE, LOAD_STATE, TITLE, GAME_ID, UUID, GAME_VERSION, STATUS = 8, 9, 10, 11, 12, 13, 14, 15
IPC_OK, IPC_FAIL = 0x00, 0xFF
STATUS_NAMES = {0: 'running', 1: 'paused', 2: 'shutdown'}
MAX_REQUEST = 650000
MAX_REPLY = 450000
_WIDTH = {1: (READ8, WRITE8, '<B'), 2: (READ16, WRITE16, '<H'), 4: (READ32, WRITE32, '<I'), 8: (READ64, WRITE64, '<Q')}
_SOCK_NAME = re.compile(r'(?:^|/)pcsx2\.sock(?:\.(\d+))?$')
SO_ACCEPTCON = 0x00010000


class PineError(Exception):
    pass


class PineUnavailable(PineError):
    """No PINE socket: PINE is switched off in PCSX2 (Settings > Advanced > PINE)."""


def _socket_inodes(pid):
    out = set()
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if target.startswith('socket:['):
                out.add(target[8:-1])
    except OSError:
        pass
    return out


def listening_sockets(pid, pattern=_SOCK_NAME):
    """[(path, slot)] of PINE sockets this process listens on, as seen inside its own mount namespace."""
    found = []
    try:
        with open(f'/proc/{pid}/net/unix', encoding='utf-8', errors='replace') as stream:
            rows = stream.read().splitlines()[1:]
    except OSError:
        return found
    mine = _socket_inodes(pid)
    for row in rows:
        parts = row.split(None, 7)
        if len(parts) < 8:
            continue
        flags, inode, path = int(parts[3], 16), parts[6], parts[7].strip()
        match = pattern.search(path)
        if not match or not flags & SO_ACCEPTCON or inode not in mine:   # only sockets THIS process owns
            continue
        found.append((path, int(match.group(1)) if match.group(1) else None))
    return sorted(set(found), key=lambda item: (item[1] is not None, item[0]))


def socket_paths(pid, pattern=_SOCK_NAME):
    """Paths to try, best first: the process's own listening sockets, reached through /proc/<pid>/root."""
    paths = [f'/proc/{pid}/root{path}' for path, _slot in listening_sockets(pid, pattern)]
    return [p for p in dict.fromkeys(paths) if len(p.encode()) < 108]


class PineClient:
    """One PINE connection. Not thread safe: callers serialize (the debugger lock does)."""

    label = 'PCSX2'
    pattern = _SOCK_NAME
    off_hint = ('PCSX2 is running but PINE is off. In PCSX2 open Settings > Advanced and enable '
                'PINE (keep the default slot), then try again.')

    def __init__(self, path, timeout=1.0):
        self.path, self.timeout = path, timeout
        self._sock = self._connect()

    def _connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.path)
        except OSError as exc:
            sock.close()
            raise PineUnavailable(f'{self.label} PINE socket refused the connection ({exc.strerror or exc})') from exc
        return sock

    def _drop(self):
        """A request timed out or a reply was cut: its late reply would answer the NEXT request. Start clean."""
        try:
            self._sock.close()
        except OSError:
            pass
        self._sock = None

    @classmethod
    def for_pid(cls, pid, timeout=1.0):
        paths = socket_paths(pid, cls.pattern)
        if not paths:
            raise PineUnavailable(cls.off_hint)
        last = None
        for path in paths:
            try:
                return cls(path, timeout)
            except PineUnavailable as exc:
                last = exc
        raise last

    def close(self):
        if self._sock is not None:
            self._drop()

    # ---------------------------------------------------------------- transport
    def _recv_exact(self, size):
        out = bytearray()
        while len(out) < size:
            block = self._sock.recv(size - len(out))
            if not block:
                raise PineError(f'{self.label} closed the PINE connection')
            out += block
        return bytes(out)

    def _call(self, body):
        if len(body) + 4 > MAX_REQUEST:
            raise PineError('PINE request too large')
        if self._sock is None:
            try:
                self._sock = self._connect()
            except PineUnavailable as exc:
                raise PineError(str(exc)) from exc
        try:
            self._sock.sendall(struct.pack('<I', len(body) + 4) + body)
            size = struct.unpack('<I', self._recv_exact(4))[0]
            if size < 5 or size > MAX_REPLY + 5:
                self._drop()
                raise PineError(f'Malformed PINE reply ({size} bytes)')
            reply = self._recv_exact(size - 4)
        except socket.timeout as exc:
            self._drop()
            raise PineError(f'{self.label} did not answer over PINE (is the game paused in a menu or loading?)') from exc
        except OSError as exc:
            self._drop()
            raise PineError(f'PINE connection failed ({exc.strerror or exc})') from exc
        except PineError:
            self._drop()
            raise
        if reply[0] != IPC_OK:
            raise PineError(f'{self.label} refused the PINE request (no game running?)')
        return reply[1:]

    def _string(self, opcode):
        data = self._call(bytes((opcode,)))
        if len(data) < 4:
            raise PineError('Malformed PINE string reply')
        length = struct.unpack('<I', data[:4])[0]
        return data[4:4 + length].split(b'\0', 1)[0].decode('utf-8', 'replace').strip()

    # ---------------------------------------------------------------- API
    def version(self):
        return self._string(VERSION)

    def title(self):
        return self._string(TITLE)

    def game_id(self):
        return self._string(GAME_ID)

    def uuid(self):
        return self._string(UUID)

    def game_version(self):
        return self._string(GAME_VERSION)

    def status(self):
        data = self._call(bytes((STATUS,)))
        return STATUS_NAMES.get(struct.unpack('<I', data[:4])[0], 'unknown')

    def read(self, address, width):
        opcode, _w, fmt = _WIDTH[width]
        data = self._call(struct.pack('<BI', opcode, address & 0xFFFFFFFF))
        return struct.unpack(fmt, data[:width])[0]

    def write(self, address, width, value):
        _r, opcode, fmt = _WIDTH[width]
        self._call(struct.pack('<BI', opcode, address & 0xFFFFFFFF) + struct.pack(fmt, value))

    def read_bytes(self, address, length):
        """Batched 8-byte reads (then smaller ones for the tail). Address need not be aligned."""
        out = bytearray()
        start, end = address, address + length
        plan = []
        at = start
        while at < end:
            for width in (8, 4, 2, 1):
                if at % width == 0 and at + width <= end:
                    plan.append((at, width))
                    at += width
                    break
        per = max(1, min(MAX_REPLY // 8, MAX_REQUEST // 5) - 16)
        for i in range(0, len(plan), per):
            part = plan[i:i + per]
            body = b''.join(struct.pack('<BI', _WIDTH[w][0], a & 0xFFFFFFFF) for a, w in part)
            data = self._call(body)
            pos = 0
            for _a, w in part:
                out += data[pos:pos + w]
                pos += w
        return bytes(out)

    def write_words(self, items):
        """One batch of 32- or 64-bit writes, applied by PCSX2 in this order. items: [(address, 4 or 8 bytes)].

        A 64-bit write is one host store in PCSX2, so both words change at the same instant (when the eight bytes
        stay inside one 64-byte cache line, which callers check)."""
        body = b''.join(struct.pack('<BI', WRITE64 if len(data) == 8 else WRITE32, address & 0xFFFFFFFF) + bytes(data)
                        for address, data in items)
        if body:
            self._call(body)

    def read_raw(self, address, length):
        """Bytes exactly as stored in guest memory, using only 8-bit reads (no byte-order assumption:
        RPCS3 answers 16/32/64-bit reads with the big-endian value, PCSX2 with the little-endian one)."""
        out = bytearray()
        per = min(MAX_REPLY, MAX_REQUEST // 5) - 64
        for at in range(0, length, per):
            n = min(per, length - at)
            body = b''.join(struct.pack('<BI', READ8, (address + at + i) & 0xFFFFFFFF) for i in range(n))
            out += self._call(body)[:n]
        return bytes(out)

    def write_bytes(self, address, data):
        body, at = bytearray(), 0
        while at < len(data):
            for width in (4, 2, 1):
                if (address + at) % width == 0 and at + width <= len(data):
                    value = int.from_bytes(data[at:at + width], 'little')
                    body += struct.pack('<BI', _WIDTH[width][1], (address + at) & 0xFFFFFFFF)
                    body += struct.pack(_WIDTH[width][2], value)
                    at += width
                    break
        if body:
            self._call(bytes(body))
