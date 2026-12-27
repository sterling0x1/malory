"""Persistent isolated native scanner for an already-verified Eden HostMemory FD.

The subprocess holds a single inherited descriptor and maps bounded 256-MiB
views of it. It emits results after each view so UI polling, Stop and Resume
keep the same behaviour without repeated process or FD discovery.
"""
from __future__ import annotations

import json
import os
import subprocess


class FastScanUnavailable(Exception):
    pass


class EdenFastScan:
    MAX_RANGE = 64 * 1024 * 1024 * 1024
    MAX_HITS = 40000
    MAX_BATCH = 256 * 1024 * 1024

    def __init__(self, executable):
        self.executable = executable
        self.load_error = None
        if not os.path.isfile(executable):
            self.load_error = 'bin/eden-fastscan missing'
        elif not os.access(executable, os.X_OK):
            self.load_error = 'bin/eden-fastscan is not executable'

    @property
    def available(self):
        return self.load_error is None

    @staticmethod
    def _workers():
        # Two cores by default to leave CPU headroom for the running game.
        # Benchmark one, two, or four on the actual Deck if desired.
        raw = os.environ.get('MALORY_EDEN_WORKERS', '2')
        try:
            return max(1, min(4, int(raw)))
        except ValueError:
            return 2

    def scan(self, fd, offset, length, width, value, capacity, stop):
        if not self.available:
            raise FastScanUnavailable(self.load_error)
        if (not isinstance(fd, int) or fd < 0 or not 0 <= offset < self.MAX_RANGE or
                not 0 < length <= self.MAX_RANGE - offset or
                offset % (4 << 20) or width not in (1, 2, 4, 8) or
                not 0 <= value < (1 << (width * 8)) or
                not 0 < capacity <= self.MAX_HITS):
            raise FastScanUnavailable('Invalid verified native full-range request')
        try:
            st = os.fstat(fd)
            if st.st_size < offset + length:
                raise FastScanUnavailable('Verified HostMemory file has changed size')
        except OSError as error:
            raise FastScanUnavailable(f'HostMemory descriptor closed: {error}') from error

        args = [self.executable, str(fd), str(offset), str(length), str(width),
                str(value), str(capacity), str(self._workers())]
        try:
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, bufsize=1,
                                    pass_fds=(fd,))
        except OSError as error:
            raise FastScanUnavailable(f'Cannot start fast scanner: {error}') from error
        cursor = offset
        seen = 0
        last = offset - 1
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                try:
                    item = json.loads(line)
                    processed = item['processed']
                    found = item['offsets']
                    skipped = item['skipped_bytes']
                    read_bytes = item['read_bytes']
                    ms = float(item['elapsed_ms'])
                    workers = item['workers']
                    avx2 = item['avx2']
                    if (not isinstance(processed, int) or
                            not 0 < processed <= min(self.MAX_BATCH, offset + length - cursor) or
                            not isinstance(found, list) or len(found) > capacity - seen or
                            not isinstance(skipped, int) or not 0 <= skipped <= processed or
                            not isinstance(read_bytes, int) or read_bytes + skipped != processed or
                            not 0 <= ms < 600000 or not isinstance(workers, int) or
                            not 1 <= workers <= 4 or type(avx2) is not bool):
                        raise ValueError('invalid native scan progress')
                    for hit in found:
                        if (not isinstance(hit, int) or hit <= last or
                                hit < cursor or hit + width > cursor + processed or hit % width):
                            raise ValueError('invalid or unsorted native candidate offset')
                        last = hit
                    cursor += processed
                    seen += len(found)
                except (ValueError, KeyError, TypeError) as error:
                    raise FastScanUnavailable(f'Invalid native scan response: {error}') from error
                yield item
                if stop.is_set() or seen >= capacity:
                    break
            if stop.is_set() or seen >= capacity:
                if proc.poll() is None:
                    proc.terminate()
            elif cursor != offset + length:
                raise FastScanUnavailable('Fast scanner exited before full backing coverage')
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise FastScanUnavailable('Fast scanner did not exit')
            if code != 0 and not stop.is_set() and seen < capacity:
                detail = proc.stderr.read(160) if proc.stderr is not None else ''
                raise FastScanUnavailable(f'Fast scanner exited {code}: {detail}')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


class EdenAutoScan:
    """Auto value type: native one-pass 8/16/32-bit Exact search of a verified HostMemory FD (bin/eden-auto.so).

    `span` returns, per width, the ExactCandidates bitmap of every 256 KiB window plus its hit count.
    """
    CHUNK = 256 * 1024
    WIDTHS = (1, 2, 4)

    def __init__(self, library):
        import ctypes
        self.ctypes = ctypes
        self.lib = None
        self.load_error = None
        try:
            lib = ctypes.CDLL(library)
            P8, P32 = ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint32)
            lib.eden_auto_span.restype = ctypes.c_int64
            lib.eden_auto_span.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
                                           ctypes.c_int, P8, P8, P8, P32, P32, P32,
                                           ctypes.POINTER(ctypes.c_uint64), ctypes.c_int]
            lib.eden_auto_avx2.restype = ctypes.c_int
            self.lib = lib
        except (OSError, AttributeError) as error:
            self.load_error = f'bin/eden-auto.so unavailable: {error}'

    @property
    def available(self):
        return self.lib is not None

    @property
    def avx2(self):
        return bool(self.lib and self.lib.eden_auto_avx2())

    def span(self, fd, offset, length, value, widths, workers=2):
        ct = self.ctypes
        windows = -(-length // self.CHUNK)
        bms, cnts, args = {}, {}, []
        for w in self.WIDTHS:
            if w in widths:
                bms[w] = (ct.c_uint8 * (windows * (self.CHUNK // w // 8)))()
                cnts[w] = (ct.c_uint32 * windows)()
        lanes = sum(1 << i for i, w in enumerate(self.WIDTHS) if w in widths)
        for w in self.WIDTHS:
            args.append(bms.get(w))
        for w in self.WIDTHS:
            args.append(cnts.get(w))
        skipped = ct.c_uint64(0)
        got = self.lib.eden_auto_span(fd, offset, length, value, lanes, *args, ct.byref(skipped), workers)
        if got < 0:
            raise OSError(-got, os.strerror(-got))
        return {w: (memoryview(bms[w]).cast('B'), list(cnts[w])) for w in bms}, got, skipped.value


def auto_span_reference(read, offset, length, value, widths):
    """Pure-Python equivalent of EdenAutoScan.span over a read(offset, length) callable (tests / no native lib)."""
    chunk = EdenAutoScan.CHUNK
    out = {}
    data_windows = []
    for start in range(offset, offset + length, chunk):
        data_windows.append(read(start, min(chunk, offset + length - start)))
    for w in widths:
        size = chunk // w // 8
        bitmap = bytearray(size * len(data_windows))
        counts = []
        pattern = (value & ((1 << (8 * w)) - 1)).to_bytes(w, 'little')
        for k, block in enumerate(data_windows):
            c = 0
            at = block.find(pattern)
            while at >= 0:
                if at % w == 0 and at + w <= len(block):
                    slot = at // w
                    bitmap[k * size + (slot >> 3)] |= 1 << (slot & 7)
                    c += 1
                at = block.find(pattern, at + 1)
            counts.append(c)
        out[w] = (memoryview(bitmap), counts)
    return out, length, 0
