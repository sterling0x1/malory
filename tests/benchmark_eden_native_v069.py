"""Manual synthetic throughput comparison; NOT a real Eden/Steam Deck benchmark.

Run: python3 tests/benchmark_eden_native_v069.py
Prints elapsed time for identical 64 MiB snapshots through /proc/self/mem.
"""
import ctypes
import mmap
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden_scan import NativeExactScanner


def main():
    size = 64 * 1024 * 1024
    memory = mmap.mmap(-1, size, access=mmap.ACCESS_WRITE)
    base = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    target = 0x42193527
    expected = [0x1000, 0x123450, 0x3240000]
    for address in expected:
        struct.pack_into('<I', memory, address, target)
    scanner = NativeExactScanner(os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                              'bin', 'eden-scan.so'))
    if not scanner.available:
        raise SystemExit('Native library missing')

    def python_scan():
        hits = []
        pattern = struct.pack('<I', target)
        with open('/proc/self/mem', 'rb', buffering=0) as stream:
            for off in range(0, size, 256 * 1024):
                data = os.pread(stream.fileno(), 256 * 1024, base + off)
                at = data.find(pattern)
                while at >= 0:
                    if (off + at) % 4 == 0:
                        hits.append(off + at)
                    at = data.find(pattern, at + 1)
        return hits

    def native_scan():
        matches, done, failures = scanner.scan(os.getpid(), base, 0, size, 4, target, 16)
        assert done == size and failures == 0
        return matches

    for label, function in [('Python 256 KiB', python_scan), ('Native 1 MiB', native_scan)]:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            matches = function()
            times.append(time.perf_counter() - start)
            assert matches == expected, (label, matches)
        print(f'{label}: {min(times):.3f} seconds / {size // (1 << 20)} MiB '
              f'({(size / (1 << 20)) / min(times):.0f} MiB/s)')
    memory.close()


if __name__ == '__main__':
    main()
