"""'Auto' value type for the GBA/DS/PS1 scanners: one search across 8, 16 and 32-bit.

Use 30 offset bits for sparse keys (including Xbox RAM above 16 MiB).
Unknown scans keep seven possible hits per four bytes in one mask byte.
"""
import array

AUTO_BITS = 0                      # value sent as `bits` for Auto
WIDTHS = (1, 2, 4)
FIRST_MODES = ('exact', 'unknown')
NEXT_MODES = ('exact', 'changed', 'unchanged', 'increased', 'decreased')


def pack(offset, width):
    return ((width >> 1) << 30) | offset


def unpack(key):
    return key & 0x3FFFFFFF, 1 << (key >> 30)


def first(find, value):
    """`find(width)` returns byte offsets whose value at that width equals `value`."""
    keys = []
    for width in WIDTHS:
        if value < 1 << (8 * width):
            keys.extend(pack(int(o), width) for o in find(width))
    return array.array('I', sorted(keys, key=lambda k: (k & 0x3FFFFFFF, k >> 30)))


def refine(keys, previous, current, mode, value):
    if isinstance(keys, MultiWidthMask):
        return keys.refine(previous, current, mode, value)
    out = array.array('I')
    for key in keys:
        offset, width = unpack(key)
        now = int.from_bytes(current[offset:offset + width], 'little')
        if mode == 'exact':
            hit = now == value
        else:
            before = int.from_bytes(previous[offset:offset + width], 'little')
            hit = (now != before if mode == 'changed' else now == before if mode == 'unchanged'
                   else now > before if mode == 'increased' else now < before)
        if hit:
            out.append(key)
    return out


class MultiWidthMask:
    """Implicit all-hits first round. Subsequent masks own one byte per four RAM bytes."""
    slots = ((0, 1), (0, 2), (0, 4), (1, 1), (2, 1), (2, 2), (3, 1))

    def __init__(self, size, masks=None, count=None):
        if not 0 < size <= 1 << 30 or size % 4:
            raise ValueError('Expected complete, aligned guest RAM')
        self.size, self.masks = size, masks
        self.count = size // 4 * 7 if count is None else count

    def __len__(self):
        return self.count

    def __sizeof__(self):
        return object.__sizeof__(self) + (len(self.masks) if self.masks is not None else 0)

    def __getitem__(self, page):
        import re
        start, end, step = page.indices(self.count)
        if step != 1:
            raise ValueError('Expected a contiguous result page')
        if self.masks is None:
            return [pack(i // 7 * 4 + self.slots[i % 7][0], self.slots[i % 7][1]) for i in range(start, end)]
        rows = []
        if start >= end:
            return rows
        for match in re.finditer(rb'[^\x00]', self.masks):
            bits = self.masks[match.start()]
            for bit, (offset, width) in enumerate(self.slots):
                if bits & (1 << bit):
                    if start <= 0:
                        rows.append(pack(match.start() * 4 + offset, width))
                    start -= 1
                    end -= 1
                    if not end:
                        return rows
        return rows

    def refine(self, previous, current, mode, value):
        import ctypes
        import os
        if len(previous) != self.size or len(current) != self.size:
            raise ValueError('RAM size changed. Start a new scan.')
        fn = ctypes.CDLL(os.path.join(os.path.dirname(__file__), 'bin', 'azahar-scan.so')).az_auto_refine
        fn.restype = ctypes.c_int64
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                       ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
        out = ctypes.create_string_buffer(self.size // 4)
        count = fn(bytes(previous), bytes(current), self.size, self.masks, out, NEXT_MODES.index(mode), value)
        if count < 0:
            raise ValueError('Auto refinement failed')
        return MultiWidthMask(self.size, out.raw, count)
