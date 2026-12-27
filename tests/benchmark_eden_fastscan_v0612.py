"""Local synthetic throughput checks; NOT Steam Deck performance evidence.

Run: python3 tests/benchmark_eden_fastscan_v0612.py
Allocates a small memfd, tests sparse and fully populated data, and varies
1/2/4 scan workers. Use on the Deck for repeatable comparisons.
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from malory_eden_fastscan import EdenFastScan

MIB = 1 << 20
SIZE = 128 * MIB
ENGINE = EdenFastScan(os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                    'bin', 'eden-fastscan'))


def timed_case(fd, workers):
    os.environ['MALORY_EDEN_WORKERS'] = str(workers)
    started = time.perf_counter()
    reports = list(ENGINE.scan(fd, 0, SIZE, 4, 0xCAFE7654, 40000, threading.Event()))
    elapsed = (time.perf_counter() - started) * 1000
    read = sum(x['read_bytes'] for x in reports)
    skipped = sum(x['skipped_bytes'] for x in reports)
    found = sum(len(x['offsets']) for x in reports)
    print(f'{workers} worker(s)   wall={elapsed:7.1f}ms   '
          f'throughput={SIZE/MIB/(elapsed/1000):8.1f} MiB/s   '
          f'mapped={read/MIB:.0f}MiB skipped={skipped/MIB:.0f}MiB hits={found}')


def main():
    fd = os.memfd_create('HostMemory', os.MFD_CLOEXEC)
    try:
        os.ftruncate(fd, SIZE)
        os.pwrite(fd, (0xCAFE7654).to_bytes(4, 'little'), SIZE - 64)
        print('Sparse 128 MiB HostMemory')
        for workers in (1, 2, 4):
            timed_case(fd, workers)
        # All regions now marked as allocated; deliberately write nonmatching
        # nonzero bytes so SEEK_DATA cannot simply skip most of this memory.
        data = b'\x83\x43\x19\x62' * (MIB//4)
        for offset in range(0, SIZE, MIB):
            os.pwrite(fd, data, offset)
        os.pwrite(fd, (0xCAFE7654).to_bytes(4, 'little'), SIZE - 64)
        print('Fully allocated 128 MiB HostMemory')
        for workers in (1, 2, 4):
            timed_case(fd, workers)
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
