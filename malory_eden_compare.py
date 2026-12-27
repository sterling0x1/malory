"""Read-only native comparator for full-range Eden Unknown refinements."""
from __future__ import annotations

import ctypes
import os
import struct

MODES = {'exact': 0, 'changed': 1, 'unchanged': 2, 'increased': 3, 'decreased': 4}


class EdenComparator:
    def __init__(self, path=None):
        self.native = None
        if path and os.path.isfile(path):
            try:
                library = ctypes.CDLL(path)
                native = library.rp_eden_compare
                native.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                   ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                                   ctypes.c_uint32, ctypes.c_uint64,
                                   ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
                native.restype = ctypes.c_uint32
                self.native, self.library = native, library
            except (AttributeError, OSError):
                pass

    def find(self, old, new, width, scan_type, mode, target=None):
        if len(old) != len(new) or len(old) % width:
            raise ValueError('Comparison window size mismatch')
        if mode not in MODES:
            raise ValueError('Unsupported refinement mode')
        capacity = len(old) // width
        if self.native and capacity:
            positions = (ctypes.c_uint32 * capacity)()
            kind = 1 if scan_type == 'f32' else 2 if scan_type == 'f64' else 0
            count = self.native(old, new, len(old), width, kind, MODES[mode],
                                target or 0, positions, capacity)
            return list(positions[:count])
        fmt = '<' + ('f' if scan_type == 'f32' else 'd' if scan_type == 'f64' else
                     {1:'B',2:'H',4:'I',8:'Q'}[width])
        target_value = (struct.unpack(fmt, target.to_bytes(width, 'little'))[0]
                        if target is not None else None)
        matched = []
        for at in range(0, len(old), width):
            a, b = struct.unpack_from(fmt, old, at)[0], struct.unpack_from(fmt, new, at)[0]
            yes = (b == target_value if mode == 'exact' else
                   b != a if mode == 'changed' else b == a if mode == 'unchanged' else
                   b > a if mode == 'increased' else b < a)
            if yes:
                matched.append(at)
        return matched
