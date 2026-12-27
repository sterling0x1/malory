"""Which PS3 code wrote a watched value. GPL-3.0-or-later.

A hardware watch traps on RPCS3's own (host) instruction. Two ways back to the PS3 code, both read-only:

  PPU LLVM (default): RPCS3 keeps a lookup table ``vm::g_exec_addr`` with one 8-byte entry per 4-byte PS3 instruction
  (entry address = table + guest address * 2). Entries at the start of a compiled PS3 function hold the host address of
  its compiled code; all other entries hold one shared fallback stub. The compiled function that contains the trapping
  host instruction is the one with the highest start address at or below it, inside the same host mapping. That gives
  the PS3 function; its store instructions of the watched size are listed as candidates (usually one to a few).

  PPU Interpreter: the interpreter keeps a pointer to the PS3 instruction it is running in a host register. If exactly
  one register points at a store of the watched size in PS3 memory, that is the exact instruction.

Layout from RPCS3's vm.cpp / PPUThread.cpp (master, 2026): g_base_addr reserves 8 GiB (guest + sudo view), g_exec_addr
is reserved after it on a 4 GiB step, 12 GiB long. NOT verified on a real RPCS3: the Probe reports whether the table
was found.
"""
from __future__ import annotations

import bisect
import collections
import time
from array import array

from malory_mgba_direct import DirectUnavailable

GIB4 = 1 << 32
ENTRY_SPAN = 0x200000000          # 4 GiB of guest addresses * 2
CHUNK = 1 << 20
MAX_FUNCTION_BYTES = 0x8000
MAX_HOST_GAP = 8 << 20
GPR_INDEXES = range(15)           # r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi

# --------------------------------------------------------------------- PowerPC stores (width in bytes)
_D_FORM = {36: 4, 37: 4, 38: 1, 39: 1, 44: 2, 45: 2, 47: 4, 52: 4, 53: 4, 54: 8, 55: 8}
_X_FORM = {151: 4, 183: 4, 215: 1, 247: 1, 407: 2, 439: 2, 149: 8, 181: 8, 662: 4, 918: 2, 660: 8,
           663: 4, 695: 4, 727: 8, 759: 8, 983: 4, 150: 4, 214: 8, 231: 16, 487: 16, 199: 4, 167: 2, 135: 1}


def store_width(word):
    """Bytes written by a big-endian PowerPC instruction word, or None if it is not a store."""
    primary = word >> 26
    if primary in _D_FORM:
        return _D_FORM[primary]
    if primary == 62 and (word & 3) in (0, 1):          # std / stdu
        return 8
    if primary == 31:
        return _X_FORM.get((word >> 1) & 0x3FF)
    return None


# --------------------------------------------------------------------- code map
def _rows(maps_fn, pid):
    return [(s, e, p) for s, e, p, _n in maps_fn(pid)]


class CodeMap:
    """Host start of compiled PS3 functions -> PS3 address, built once per game from RPCS3's exec table."""

    def __init__(self, pid, base, read_fn, maps_fn):
        self.pid, self.base, self.read_fn, self.maps_fn = pid, base, read_fn, maps_fn
        self.table = None
        self.fallback = None
        self.hosts = []            # sorted host starts
        self.guests = []           # PS3 address for each host start (same order)
        self.starts = []           # sorted PS3 function starts
        self.built = 0.0
        self.error = ''

    # ---- locate
    def _table_candidates(self, rows):
        for k in range(2, 16):
            table = self.base + k * GIB4
            inside = [(s, e) for s, e, p in rows if p.startswith('r') and s < table + ENTRY_SPAN and e > table]
            if inside:
                yield table, inside

    def _exec_rows(self, rows):
        return [(s, e) for s, e, p in rows if 'x' in p]

    def locate(self):
        rows = _rows(self.maps_fn, self.pid)
        code = self._exec_rows(rows)

        def executable(ptr):
            return any(s <= ptr < e for s, e in code)
        for table, inside in self._table_candidates(rows):
            start, end = inside[0]
            try:
                raw = self.read_fn(self.pid, max(start, table), min(4096, end - max(start, table)))
            except (OSError, DirectUnavailable):
                continue
            values = [v for v in array('Q', raw[:len(raw) // 8 * 8]) if v]
            if len(values) < 16:
                continue
            common, count = collections.Counter(values).most_common(1)[0]
            if count >= len(values) // 2 and executable(common):
                self.table, self.fallback = table, common
                return True
        self.error = ('RPCS3\'s compiled-code table was not found (PPU LLVM not used, or a different RPCS3 layout). '
                      'Watches still work; the PS3 function cannot be named.')
        return False

    def build(self):
        self.hosts, self.guests, self.starts = [], [], []
        if self.table is None and not self.locate():
            return False
        rows = _rows(self.maps_fn, self.pid)
        code = self._exec_rows(rows)
        pairs = []
        table_end = self.table + ENTRY_SPAN
        for s, e, p in rows:
            if not p.startswith('r') or e <= self.table or s >= table_end:
                continue
            at, stop = max(s, self.table), min(e, table_end)
            while at < stop:
                size = min(CHUNK, stop - at)
                try:
                    raw = self.read_fn(self.pid, at, size)
                except (OSError, DirectUnavailable):
                    at += size
                    continue
                entries = array('Q', raw[:len(raw) // 8 * 8])
                first_guest = (at - self.table) // 2
                fb = self.fallback
                for i, v in enumerate(entries):
                    if v and v != fb:
                        pairs.append((v, first_guest + i * 4))
                at += size
        pairs = [(h, g) for h, g in pairs if any(s <= h < e for s, e in code)]
        pairs.sort()
        self.hosts = [h for h, _ in pairs]
        self.guests = [g for _, g in pairs]
        self.starts = sorted(set(self.guests))
        self.built = time.monotonic()
        if not pairs:
            self.error = 'RPCS3\'s compiled-code table is empty (the game may still be compiling).'
            return False
        self.error = ''
        return True

    # ---- lookup
    def function_of(self, rip):
        """(PS3 function start, host function start) for a host instruction address, or (None, None)."""
        if not self.hosts:
            return None, None
        i = bisect.bisect_right(self.hosts, rip) - 1
        if i < 0 or rip - self.hosts[i] > MAX_HOST_GAP:
            return None, None
        rows = self._exec_rows(_rows(self.maps_fn, self.pid))
        row = next(((s, e) for s, e in rows if s <= rip < e), None)
        if row is None or not row[0] <= self.hosts[i] < row[1]:
            return None, None
        return self.guests[i], self.hosts[i]

    def function_end(self, start):
        i = bisect.bisect_right(self.starts, start)
        end = self.starts[i] if i < len(self.starts) else start + MAX_FUNCTION_BYTES
        return min(end, start + MAX_FUNCTION_BYTES)


def stores_in(read_fn, pid, base, start, end, width):
    """[(PS3 address, word, store width)] of stores in [start, end) that write `width` bytes (or a vector store)."""
    try:
        raw = read_fn(pid, base + start, end - start)
    except (OSError, DirectUnavailable):
        return []
    out = []
    for at in range(0, len(raw) - 3, 4):
        word = int.from_bytes(raw[at:at + 4], 'big')
        size = store_width(word)
        if size is not None and (size == width or size == 16 or (width == 0)):
            out.append((start + at, word, size))
    return out


def exact_from_registers(regs, read_fn, pid, base, width):
    """Interpreter mode: the one host register pointing at a store of `width` bytes in PS3 memory, else None."""
    hits = set()
    for value in regs:
        guest = value - base
        if not 0 <= guest < GIB4 or guest & 3:
            continue
        try:
            word = int.from_bytes(read_fn(pid, value, 4), 'big')
        except (OSError, DirectUnavailable):
            continue
        size = store_width(word)
        if size == width or (size == 16 and width):
            hits.add(guest)
    return hits.pop() if len(hits) == 1 else None
