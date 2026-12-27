"""Compressed, disk-backed exact-scan candidates, without a hit-count ceiling.

Store a bitmap for each 256-KiB backing window. If every candidate in that
window has the same previous value, only that value is stored. Otherwise the
values are packed immediately after the bitmap, in ascending offset order.
This keeps dense matches (including zero-filled RAM) small without dropping
addresses that may become interesting on the next scan.

The temporary file is anonymous and is closed on scan reset/replacement.
"""
from __future__ import annotations

from bisect import bisect_right
import os
import tempfile
import zlib

CHUNK_BYTES = 256 * 1024
MIN_FREE_BYTES = 128 * 1024 * 1024


class CandidateStorageError(Exception):
    pass


class ExactCandidates:
    def __init__(self, width, directory=None):
        if width not in (1, 2, 4, 8):
            raise ValueError('Invalid candidate width')
        self.width = width
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        self.file = tempfile.TemporaryFile('w+b', dir=directory)
        # Each index record: (window start, file offset, compressed bytes,
        # candidate count, uniform previous value or None).
        self.index = []
        self.starts = []
        self.count = 0
        self.pending_start = None
        self.pending_offsets = []
        self.pending_values = []
        self.closed = False

    def __len__(self):
        return self.count

    def add(self, offset, value):
        if self.closed or offset < 0 or offset % self.width:
            raise CandidateStorageError('Invalid candidate offset')
        start = offset // CHUNK_BYTES * CHUNK_BYTES
        if self.pending_start != start:
            self.flush()
            if self.starts and start <= self.starts[-1]:
                raise CandidateStorageError('Candidates are not in ascending window order')
            self.pending_start = start
        if self.pending_offsets and offset <= self.pending_offsets[-1]:
            raise CandidateStorageError('Duplicate or unsorted candidate offset')
        self.pending_offsets.append(offset)
        self.pending_values.append(value)
        self.count += 1

    def _encode(self, start, offsets, values):
        slots = CHUNK_BYTES // self.width
        bitmap = bytearray((slots + 7) // 8)
        for offset in offsets:
            at = (offset - start) // self.width
            bitmap[at >> 3] |= 1 << (at & 7)
        first = values[0]
        uniform = first if all(v == first for v in values) else None
        payload = bitmap if uniform is not None else bitmap + b''.join(
            v.to_bytes(self.width, 'little') for v in values)
        return self._write_payload(start, payload, len(offsets), uniform)

    def _write_payload(self, start, payload, count, uniform):
        packed = zlib.compress(payload, 1)
        # Do not silently truncate results or fill the user's disk.
        usage = os.fstatvfs(self.file.fileno())
        if usage.f_bavail * usage.f_frsize < MIN_FREE_BYTES + len(packed):
            raise CandidateStorageError('Not enough disk space to preserve all hits; scan stopped without discarding candidates')
        position = self.file.seek(0, os.SEEK_END)
        try:
            self.file.write(packed)
        except OSError as error:
            raise CandidateStorageError('Cannot store full candidate scan: ' + str(error)) from error
        return (start, position, len(packed), count, uniform)

    def add_uniform_chunk(self, start, length, value):
        """Add an aligned all-matching window without millions of Python tuples."""
        if (start % CHUNK_BYTES or length <= 0 or length > CHUNK_BYTES or
                length % self.width):
            raise CandidateStorageError('Invalid dense scan window')
        self.flush()
        if self.starts and start <= self.starts[-1]:
            raise CandidateStorageError('Dense window is out of order')
        count = length // self.width
        bitmap = bytearray((CHUNK_BYTES // self.width + 7) // 8)
        bitmap[:count // 8] = b'\xff' * (count // 8)
        if count % 8:
            bitmap[count // 8] = (1 << (count % 8)) - 1
        self.index.append(self._write_payload(start, bitmap, count, value))
        self.starts.append(start)
        self.count += count

    def add_bitmap_chunk(self, start, bitmap, count, value):
        """Add a window whose hits all hold `value`, from a ready-made slot bitmap (native Auto scan)."""
        if (self.closed or start % CHUNK_BYTES or count <= 0 or
                len(bitmap) != (CHUNK_BYTES // self.width + 7) // 8):
            raise CandidateStorageError('Invalid bitmap window')
        self.flush()
        if self.starts and start <= self.starts[-1]:
            raise CandidateStorageError('Bitmap window is out of order')
        self.index.append(self._write_payload(start, bytes(bitmap), count, value))
        self.starts.append(start)
        self.count += count

    def copy_chunk(self, source, index, uniform_override=None):
        """Keep an unchanged, densely matching chunk compressed on refinement."""
        source.flush()
        self.flush()
        start, pos, length, count, uniform = source.index[index]
        if self.starts and start <= self.starts[-1]:
            raise CandidateStorageError('Copied candidate window is out of order')
        if uniform_override is not None and uniform is None:
            raise CandidateStorageError('Cannot replace non-uniform values without decoding')
        source.file.seek(pos)
        payload = zlib.decompress(source.file.read(length))
        if uniform_override is not None:
            uniform = uniform_override
        record = self._write_payload(start, payload, count, uniform)
        self.starts.append(start)
        self.index.append(record)
        self.count += count

    def flush(self):
        if not self.pending_offsets:
            self.pending_start = None
            return
        record = self._encode(self.pending_start, self.pending_offsets, self.pending_values)
        self.starts.append(self.pending_start)
        self.index.append(record)
        self.pending_start = None
        self.pending_offsets = []
        self.pending_values = []

    def _entries(self, index):
        start, position, length, expected_count, uniform = self.index[index]
        self.file.seek(position)
        packed = self.file.read(length)
        try:
            raw = zlib.decompress(packed)
        except zlib.error as error:
            raise CandidateStorageError('Candidate scan storage is corrupt') from error
        bitmap_len = (CHUNK_BYTES // self.width + 7) // 8
        expected_len = bitmap_len + (0 if uniform is not None else expected_count * self.width)
        if len(raw) != expected_len:
            raise CandidateStorageError('Candidate scan storage is incomplete')
        values = memoryview(raw)[bitmap_len:]
        seen = 0
        for byte_index, byte in enumerate(raw[:bitmap_len]):
            while byte:
                bit = (byte & -byte).bit_length() - 1
                offset = start + (byte_index * 8 + bit) * self.width
                value = (uniform if uniform is not None else
                         int.from_bytes(values[seen*self.width:(seen+1)*self.width], 'little'))
                yield offset, value
                seen += 1
                byte &= byte - 1
        if seen != expected_count:
            raise CandidateStorageError('Candidate bitmap count mismatch')

    def items(self):
        self.flush()
        for index in range(len(self.index)):
            yield from self._entries(index)

    def page(self, first, limit):
        """Read only the requested few hits; never materialise the full scan."""
        if first < 0 or limit <= 0:
            return []
        self.flush()
        results = []
        skipped = 0
        for i, (_, _, _, count, _) in enumerate(self.index):
            if skipped + count <= first:
                skipped += count
                continue
            for offset, value in self._entries(i):
                if skipped >= first:
                    results.append((offset, value))
                    if len(results) >= limit:
                        return results
                skipped += 1
        return results

    def get(self, offset, default=None):
        if self.pending_start == offset // CHUNK_BYTES * CHUNK_BYTES:
            at = bisect_right(self.pending_offsets, offset) - 1
            if at >= 0 and self.pending_offsets[at] == offset:
                return self.pending_values[at]
        index = bisect_right(self.starts, offset // CHUNK_BYTES * CHUNK_BYTES) - 1
        if index < 0 or self.starts[index] != offset // CHUNK_BYTES * CHUNK_BYTES:
            return default
        for candidate, value in self._entries(index):
            if candidate == offset:
                return value
            if candidate > offset:
                break
        return default

    def __contains__(self, offset):
        return self.get(offset) is not None

    def __getitem__(self, offset):
        value = self.get(offset)
        if value is None:
            raise KeyError(offset)
        return value

    def __setitem__(self, offset, value):
        self.flush()
        index = bisect_right(self.starts, offset // CHUNK_BYTES * CHUNK_BYTES) - 1
        if index < 0 or self.starts[index] != offset // CHUNK_BYTES * CHUNK_BYTES:
            raise KeyError(offset)
        matches = list(self._entries(index))
        updated = [(at, value if at == offset else old) for at, old in matches]
        if not any(at == offset for at, _ in matches):
            raise KeyError(offset)
        # Append new compressed bytes and atomically swap this chunk's index.
        self.index[index] = self._encode(self.starts[index],
                                         [at for at, _ in updated],
                                         [val for _, val in updated])

    def close(self):
        if not self.closed:
            self.file.close()
            self.closed = True
        self.index.clear()
        self.starts.clear()
        self.pending_offsets = []
        self.pending_values = []

    def __del__(self):
        # Also release anonymous files when a service is torn down without
        # explicitly issuing Reset (e.g. a Decky hot reload).
        try:
            if not self.closed:
                self.file.close()
        except (AttributeError, OSError):
            pass
