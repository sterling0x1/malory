"""One byte-level record of every code byte Malory changed in a game (0.9.5-alpha.27).

Bug (Deck, PS4 Dead Cells): NOP several instructions, restore them, and the effect stayed. Each edit remembered
"before" as the bytes in memory when it was made. A NOP turns `29 D8` into two 1-byte NOPs at A and A+1; NOPing
the second row recorded A+1's "original" as 90 (the first NOP). Restoring A then A+1 wrote 29 D8 and then 90 over
D8, leaving `29 90 ...`, a different, longer instruction. The two debug screens also kept separate records.

Here the first time Malory changes a byte, its pristine value is kept; an edit's original instruction is read from
the pristine bytes; restoring an edit writes back pristine bytes except where another live edit still covers them.
Both debug screens use the same store.
"""
from __future__ import annotations

from malory_code_edit import mem_read, mem_write


class CodeStore:
    def __init__(self):
        self.games = {}        # (pid, starttime) -> {'pristine': {byte: value}, 'edits': {address: bytes}}

    def _game(self, pid, start):
        return self.games.setdefault((pid, start), {'pristine': {}, 'edits': {}})

    def pristine(self, pid, start, address, size):
        """Bytes at [address, +size) as the game had them before any Malory edit."""
        game = self._game(pid, start)
        data = bytearray(mem_read(pid, address, size))
        for i in range(len(data)):
            if address + i in game['pristine']:
                data[i] = game['pristine'][address + i]
        return bytes(data)

    def apply(self, pid, start, address, new, expected=None):
        game = self._game(pid, start)
        current = mem_read(pid, address, len(new))
        if len(current) != len(new) or (expected is not None and current != expected):
            raise ValueError('Code changed since preview. Nothing was written.')
        via = mem_write(pid, address, new)
        for i, value in enumerate(current):
            game['pristine'].setdefault(address + i, value)
        game['edits'][address] = bytes(new)
        return via

    def edits(self, pid, start):
        return dict(self._game(pid, start)['edits'])

    def restore(self, pid, start, address, expected=None):
        game = self._game(pid, start)
        new = game['edits'][address]
        if expected is not None and (new != expected or mem_read(pid, address, len(new)) != expected):
            raise ValueError('The live bytes have changed. Undo stopped without overwriting them.')
        uncovered = []
        out = bytearray()
        for i in range(len(new)):
            at = address + i
            cover = None
            for other, data in game['edits'].items():          # newest edit last in dict order
                if other != address and other <= at < other + len(data):
                    cover = data[at - other]
            if cover is not None:
                out.append(cover)
            else:
                out.append(game['pristine'][at])
                uncovered.append(at)
        via = mem_write(pid, address, bytes(out))
        game['edits'].pop(address)
        for at in uncovered:
            game['pristine'].pop(at)
        return via

    def restore_all(self, pid, start):
        for address in sorted(self._game(pid, start)['edits'], reverse=True):
            self.restore(pid, start, address)
