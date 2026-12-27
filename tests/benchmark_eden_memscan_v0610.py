"""Manual synthetic benchmark; not a Steam Deck / Eden AppImage measurement.

Compares Kayon's memscan v0.3.0 sparse HostMemory path with our v0.6.9 native C
full-range reader. Reports both sparse and fully allocated memory workloads.
"""
import ctypes
import mmap
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden import parse_maps
from malory_eden_memscan import EdenMemscan
from malory_eden_scan import NativeExactScanner

ROOT = os.path.dirname(os.path.dirname(__file__))
MIB = 1 << 20


def main():
    size = 64 * MIB
    fd = os.memfd_create('HostMemory', flags=0)
    os.ftruncate(fd, size)
    memory = mmap.mmap(fd, size)
    base = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    with open('/proc/self/maps', encoding='utf-8') as stream:
        backing = next(region for region in parse_maps(stream.read())
                       if region.start == base and region.size == size)
    kayon = EdenMemscan(os.path.join(ROOT, 'bin', 'eden-memscan'))
    native = NativeExactScanner(os.path.join(ROOT, 'bin', 'eden-scan.so'))
    expected = [0x1000, 0x123450, 0x3240000]
    target = 0x42193527
    for populated in (False, True):
        if populated:
            memory[:] = b'\xFF' * size
        for offset in expected:
            struct.pack_into('<I', memory, offset, target)
        print('Allocated 64 MiB:' if populated else 'Sparse 64 MiB:')
        for name, run in (
            ('Kayon memscan', lambda: kayon.scan(os.getpid(), backing, 0, size, 4, target, 16)),
            ('Previous C', lambda: native.scan(os.getpid(), base, 0, size, 4, target, 16)),
        ):
            elapsed = []
            for _ in range(3):
                start = time.perf_counter()
                response = run()
                elapsed.append(time.perf_counter() - start)
                assert response[0] == expected, (name, response)
            print(f'  {name}: {min(elapsed)*1000:.1f} ms · {name == "Kayon memscan" and response[3] or "native C"}'
                  f'{name == "Kayon memscan" and " · %.1f MiB skipped"%(response[4]/MIB) or ""}')
    memory.close()
    os.close(fd)


if __name__ == '__main__':
    main()
