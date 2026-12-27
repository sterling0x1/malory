"""Bounded read/write browser for the currently selected Deck-owned PC process.

Independent of the original memscan session: never scans, attaches a debugger,
changes process selection or silently writes without an expected-byte check.
"""
from __future__ import annotations

import re

from malory_mgba_direct import DirectUnavailable, maps_for, read_process, write_process
from malory_process_finder import is_selectable_executable
from malory_session import process_start

VIEW_BYTES = 128
WRITE_BYTES = 8
ADDRESS_RE = re.compile(r'0[xX][0-9a-fA-F]{1,16}\Z')
HEX_RE = re.compile(r'(?:[0-9a-fA-F]{2}){1,8}\Z')


class GameMemoryBrowser:
    def __init__(self, read_fn=read_process, write_fn=write_process,
                 maps_fn=maps_for, start_fn=process_start,
                 selectable_fn=is_selectable_executable):
        self.read_fn = read_fn
        self.write_fn = write_fn
        self.maps_fn = maps_fn
        self.start_fn = start_fn
        self.selectable_fn = selectable_fn

    @staticmethod
    def _address(raw):
        if not isinstance(raw, str) or not ADDRESS_RE.fullmatch(raw):
            raise ValueError('Enter a hexadecimal process address such as 0x7FF01234')
        return int(raw, 16)

    @staticmethod
    def _hex(raw):
        if not isinstance(raw, str):
            raise ValueError('Enter hex bytes, e.g. 64 00 00 00')
        compact = re.sub(r'\s+', '', raw)
        if not HEX_RE.fullmatch(compact):
            raise ValueError('Enter 1–8 complete hex bytes (two digits per byte)')
        return bytes.fromhex(compact)

    def _mapping(self, pid, address, length, write=False):
        """The mapping holding `address`, after checking that `length` bytes from it are readable (or writable).

        A game's heap is often several neighbouring mappings (different names or flags, contiguous memory), so the
        bytes may run across them; only a gap or a mapping without the permission stops them (0.9.5-alpha.5).
        """
        first = self._run(pid, address, write)[0]
        if self._readable_end(pid, address, write) < address + length:
            raise ValueError('The requested bytes run past the end of ' + ('writable' if write else 'readable') +
                             ' memory here')
        return first

    def _run(self, pid, address, write=False):
        """Mappings with the permission, contiguous from the one holding `address`."""
        ok = (lambda e: e.perms.startswith('r') and (not write or 'w' in e.perms[:2]))
        maps = sorted(self.maps_fn(pid), key=lambda e: e.start)
        start = next((i for i, e in enumerate(maps) if e.start <= address < e.end), None)
        if start is None or not ok(maps[start]):
            raise ValueError(f'0x{address:X} is not ' + ('writable' if write else 'readable') +
                             ' memory in this process (not mapped, or the game freed it)')
        run = [maps[start]]
        for e in maps[start + 1:]:
            if e.start != run[-1].end or not ok(e):
                break
            run.append(e)
        return run

    def _readable_end(self, pid, address, write=False):
        return self._run(pid, address, write)[-1].end

    def request(self, action, args):
        if action not in ('read', 'write') or not isinstance(args, dict):
            return {'ok': False, 'error': 'Unsupported memory browser request'}
        try:
            appid = args.get('appid')
            pid = args.get('pid')
            if not isinstance(appid, int) or appid <= 0 or not isinstance(pid, int) or pid <= 1:
                raise ValueError('Select a running Steam game and its process')
            if not self.selectable_fn(pid):
                raise ValueError('Selected game process exited or cannot be inspected')
            identity = self.start_fn(pid)
            if not identity:
                raise ValueError('Game process has exited')
            token = args.get('starttime')
            if action == 'write' and not token:
                raise ValueError('Read this process before attempting an edit')
            if token and str(token) != str(identity):
                raise ValueError('Process restarted; refresh its memory before editing')
            address = self._address(args.get('address'))
            if action == 'read':
                length = args.get('length', VIEW_BYTES)
                if not isinstance(length, int) or not 1 <= length <= VIEW_BYTES:
                    raise ValueError('Memory browser pages are limited to 128 bytes')
                region = self._run(pid, address)[0]
                length = min(length, self._readable_end(pid, address) - address)   # shorter page at the edge
                data = self.read_fn(pid, address, length)
                if len(data) != length:
                    raise ValueError('Memory read returned fewer bytes than requested')
                return {'ok': True, 'result': {
                    'pid': pid, 'starttime': str(identity), 'address': f'0x{address:X}',
                    'length': length, 'bytes': list(data), 'region': region.name,
                    'permissions': region.perms}}
            expected = self._hex(args.get('expected_hex'))
            replacement = self._hex(args.get('new_hex'))
            if len(expected) != len(replacement) or len(replacement) > WRITE_BYTES:
                raise ValueError('Original and replacement must contain the same 1–8 bytes')
            self._mapping(pid, address, len(replacement), write=True)
            current = self.read_fn(pid, address, len(expected))
            if current != expected:
                raise ValueError('Original bytes changed; edit refused. Refresh before trying again')
            self.write_fn(pid, address, replacement)
            checked = self.read_fn(pid, address, len(replacement))
            if checked != replacement:
                raise ValueError('Write verification failed; refresh to inspect the actual memory')
            return {'ok': True, 'result': {'pid': pid, 'starttime': str(identity),
                    'address': f'0x{address:X}', 'before': expected.hex().upper(),
                    'after': checked.hex().upper(), 'length': len(replacement), 'verified': True}}
        except (ValueError, OSError, DirectUnavailable) as error:
            return {'ok': False, 'error': str(error)}
