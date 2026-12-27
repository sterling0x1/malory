"""Native, read-only x86-64 exact scanning of Eden's verified HostMemory VMA.

The scanner does not discover target processes and never writes. Python remains
responsible for PID-starttime/mapping validation, candidate sessions, paging,
XOR/Unknown scanning and guarded memory edits. Missing/denied native support
falls back to the existing Python implementation.
"""
from __future__ import annotations

import ctypes
import os


class NativeScanUnavailable(Exception):
    pass


class _ScanResult(ctypes.Structure):
    _fields_ = [('processed', ctypes.c_uint64), ('count', ctypes.c_uint32),
                ('failures', ctypes.c_uint32), ('error_no', ctypes.c_int32)]


class NativeExactScanner:
    """Owns a small scanner library, returning backing offsets in ascending order."""

    MAX_RANGE = 256 * 1024 * 1024
    MAX_HITS = 40000

    def __init__(self, native_path=None):
        self.library = None
        self.routine = None
        self.load_error = None
        if not native_path or not os.path.isfile(native_path):
            self.load_error = 'eden-scan.so missing from plugin bin/'
            return
        try:
            lib = ctypes.CDLL(native_path)
            function = lib.rp_eden_scan_exact
            function.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64,
                                 ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64,
                                 ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32,
                                 ctypes.POINTER(_ScanResult)]
            function.restype = ctypes.c_int
            self.library, self.routine = lib, function
        except (OSError, AttributeError) as error:
            self.load_error = f'Cannot load eden-scan.so: {error}'

    @property
    def available(self):
        return self.routine is not None

    def scan(self, pid, backing_start, offset, length, width, value, capacity):
        if not self.available:
            raise NativeScanUnavailable(self.load_error or 'Native Eden Exact scanner not available')
        if (not isinstance(pid, int) or pid <= 0 or
                not 0 <= backing_start < 1 << 64 or
                not 0 <= offset < 1 << 64 or
                not 0 < length <= self.MAX_RANGE or
                width not in (1, 2, 4, 8) or
                not 0 <= value < 1 << (width * 8) or
                not 0 < capacity <= self.MAX_HITS):
            raise NativeScanUnavailable('Invalid bounded native scan request')
        output = (ctypes.c_uint64 * capacity)()
        result = _ScanResult()
        status = self.routine(pid, backing_start, offset, length, width,
                              value, output, capacity, ctypes.byref(result))
        if status != 0:
            error = os.strerror(result.error_no) if result.error_no else 'unknown error'
            raise NativeScanUnavailable(f'Native process memory read unavailable: {error}')
        if result.processed > length or result.count > capacity:
            raise NativeScanUnavailable('Invalid native scanner result bounds')
        if result.processed != length and result.count != capacity:
            raise NativeScanUnavailable('Native scanner ended before completing the requested range')
        offsets = list(output[:result.count])
        last = offset - 1
        for hit in offsets:
            if hit <= last or hit < offset or hit + width > offset + length or hit % width:
                raise NativeScanUnavailable('Native scanner returned invalid candidate offsets')
            last = hit
        return offsets, result.processed, result.failures
