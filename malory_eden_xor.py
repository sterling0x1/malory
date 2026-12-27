"""Disk-backed two-pass baselines for Eden's 8 GiB HostMemory.

The baseline never appears as a named/user-readable dump: TemporaryFile uses
O_TMPFILE/unlinks immediately, and is closed on reset, process changes or
plugin exit. It is compressed, storage-capped and not loaded in RAM at once.
"""
from __future__ import annotations

import ctypes
import os
import tempfile
import zlib
import errno

CHUNK_BYTES = 256 * 1024
MAX_SPOOL_BYTES = 512 * 1024 * 1024
MIN_FREE_RESERVE = 512 * 1024 * 1024


class XORStorageError(Exception):
    pass


class NativeCaptureUnavailable(Exception):
    """Native mmap capture is unavailable; caller may use guarded Python read."""


class CaptureRecord(ctypes.Structure):
    _fields_ = [('offset', ctypes.c_uint64), ('file_pos', ctypes.c_uint64),
                ('length', ctypes.c_uint32), ('stored_length', ctypes.c_uint32),
                ('codec', ctypes.c_uint8), ('pattern', ctypes.c_uint8 * 8),
                ('reserved', ctypes.c_uint8 * 7)]


class XORMatcher:
    """C accelerated when available; portable Python fallback for small tests."""
    def __init__(self, native_path=None):
        self.native = None
        if native_path and os.path.isfile(native_path):
            try:
                library = ctypes.CDLL(native_path)
                routine = library.rp_eden_xor_offsets
                routine.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64,
                                    ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
                routine.restype = ctypes.c_uint32
                self.native = routine
                self.library = library
            except (AttributeError, OSError):
                pass

    def find(self, old, new, width, delta, limit):
        if len(old) != len(new):
            raise XORStorageError('XOR snapshot and live read sizes differ')
        if width not in (1, 2, 4, 8) or limit < 1:
            return []
        limit = min(limit, len(old) // width)
        if self.native:
            positions = (ctypes.c_uint32 * limit)()
            count = self.native(old, new, len(old), width, delta, positions, limit)
            return list(positions[:count])
        # Used for unit tests or if a platform rejects the optional library.
        matches = []
        for at in range(0, len(old) - width + 1, width):
            if int.from_bytes(old[at:at+width], 'little') ^ int.from_bytes(new[at:at+width], 'little') == delta:
                matches.append(at)
                if len(matches) >= limit:
                    break
        return matches


class XORBaseline:
    """Compressed, anonymously backed snapshot indexed by backing offset."""
    def __init__(self, directory=None, max_bytes=MAX_SPOOL_BYTES):
        # (backing offset, raw length, file position, stored length, codec,
        #  repeat pattern). Codec 0 raw, 1 native zstd, 2 uniform, 3 zlib.
        self.index = []
        self.bytes_used = 0
        self.max_bytes = max_bytes
        self.storage_limit = False
        self.file = None
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            usage = os.statvfs(directory)
            available = usage.f_bavail * usage.f_frsize
            self.max_bytes = min(max_bytes, max(0, available - MIN_FREE_RESERVE))
            if self.max_bytes < CHUNK_BYTES:
                raise XORStorageError('Not enough free space for temporary XOR baseline (keep at least 512 MiB free)')
        try:
            self.file = tempfile.TemporaryFile(mode='w+b', dir=directory)
        except OSError as error:
            raise XORStorageError(f'Cannot create protected temporary XOR baseline: {error}') from error
        self.native = None
        self.native_error = 'Native capture helper not installed'
        path = os.path.join(os.path.dirname(__file__), 'bin', 'eden-capture.so')
        if os.path.isfile(path):
            try:
                library = ctypes.CDLL(path)
                available = library.rp_capture_available
                available.argtypes = []
                available.restype = ctypes.c_int
                capture = library.rp_capture_window
                capture.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                    ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64,
                                    ctypes.c_uint32, ctypes.c_uint32,
                                    ctypes.POINTER(CaptureRecord), ctypes.c_uint32,
                                    ctypes.POINTER(ctypes.c_uint64)]
                capture.restype = ctypes.c_int
                unpack = library.rp_capture_unpack
                unpack.argtypes = [ctypes.c_char_p, ctypes.c_uint32,
                                   ctypes.c_void_p, ctypes.c_uint32]
                unpack.restype = ctypes.c_int
                if available():
                    self.native, self.unpack, self.library = capture, unpack, library
                    self.native_error = ''
                else:
                    self.native_error = 'System libzstd.so.1 unavailable to native capture helper'
            except (OSError, AttributeError) as error:
                self.native_error = f'Native capture helper cannot load: {error}'

    def add(self, offset, data, width=1):
        if width not in (1, 2, 4, 8) or len(data) % width:
            raise XORStorageError('Invalid baseline chunk or width')
        pattern = data[:width]
        if data == pattern * (len(data) // width):
            self.index.append((offset, len(data), 0, 0, 2, pattern))
            return True
        compressed = zlib.compress(data, 1)
        if self.bytes_used + len(compressed) > self.max_bytes:
            self.storage_limit = True
            return False
        position = self.file.seek(0, os.SEEK_END)
        try:
            self.file.write(compressed)
        except OSError:
            # A transient disk-full condition must stop capture at a known
            # boundary without creating a partially indexed baseline.
            self.storage_limit = True
            return False
        self.index.append((offset, len(data), position, len(compressed), 3, b''))
        self.bytes_used += len(compressed)
        return True

    def capture_native(self, source_fd, offset, length, width, workers=2):
        """Native mmap + two-thread Zstd capture into the existing temp fd.

        A failed window is rolled back atomically; previous windows survive.
        """
        if self.native is None or source_fd < 0 or length <= 0:
            raise NativeCaptureUnavailable('Native capture or verified HostMemory fd unavailable')
        count = (length + CHUNK_BYTES - 1) // CHUNK_BYTES
        records = (CaptureRecord * count)()
        written = ctypes.c_uint64(0)
        position = self.file.seek(0, os.SEEK_END)
        code = self.native(source_fd, self.file.fileno(), offset, length,
                           position, max(0, self.max_bytes - self.bytes_used),
                           width, workers, records, count, ctypes.byref(written))
        if code:
            os.ftruncate(self.file.fileno(), position)
            self.file.seek(0, os.SEEK_END)
            if code == errno.ENOSPC:
                self.storage_limit = True
                return False
            raise NativeCaptureUnavailable(f'Native baseline capture: {os.strerror(code)}')
        for row in records:
            self.index.append((row.offset, row.length, row.file_pos,
                               row.stored_length, row.codec,
                               bytes(row.pattern[:width])))
        self.bytes_used += written.value
        self.file.seek(0, os.SEEK_END)
        return True

    def read_entry(self, at):
        offset, length, position, compressed_length, codec, pattern = self.index[at]
        if codec == 2:
            return offset, pattern * (length // len(pattern))
        self.file.seek(position)
        compressed = self.file.read(compressed_length)
        try:
            if codec == 3:
                raw = zlib.decompress(compressed)
            elif codec == 0:
                raw = compressed
            elif codec == 1 and self.native is not None:
                output = ctypes.create_string_buffer(length)
                if self.unpack(compressed, len(compressed), output, length):
                    raise XORStorageError('Native Zstd baseline decompression failed')
                raw = output.raw
            else:
                raise XORStorageError('Unsupported baseline compression format')
        except zlib.error as error:
            raise XORStorageError('Compressed baseline is corrupt') from error
        if len(raw) != length:
            raise XORStorageError('Baseline short decompression')
        return offset, raw

    def close(self):
        if self.file:
            self.file.close()
            self.file = None
        self.index.clear()
