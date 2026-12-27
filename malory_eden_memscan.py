"""Independent Kayon memscan v0.3.0 Exact adapter for Eden HostMemory.

The separate, statically linked Go helper runs the original scanner package
without memscan's PC process selector or its process-pausing FirstScan path.
When a verified shared HostMemory descriptor is open, SEEK_DATA skips sparse
zero-backed holes for nonzero searches. No writes, debugger, or ptrace calls.
"""
from __future__ import annotations

import json
import os
import subprocess

from malory_eden_scan import NativeScanUnavailable


class EdenMemscan:
    MAX_RANGE = 256 * 1024 * 1024
    MAX_HITS = 40000

    def __init__(self, executable):
        self.executable = executable
        self.load_error = None
        if not os.path.isfile(executable):
            self.load_error = 'bin/eden-memscan missing'
        elif not os.access(executable, os.X_OK):
            self.load_error = 'bin/eden-memscan is not executable'

    @property
    def available(self):
        return self.load_error is None

    @staticmethod
    def _validated_fd(pid, backing):
        """Return an open descriptor only for the exact shared HostMemory file.

        A similarly named memfd is insufficient: device, inode, size, mapping
        type and offset-zero identity must all agree with /proc/PID/maps.
        """
        if (not backing.perms.startswith('rw-s') or backing.offset != 0 or
                'memfd:HostMemory' not in backing.name or not backing.inode.isdecimal()):
            return -1
        base_dir = '/proc/self/fd' if pid == os.getpid() else f'/proc/{pid}/fd'
        try:
            major, minor = (int(x, 16) for x in backing.device.split(':', 1))
            expected_ino = int(backing.inode)
            entries = os.listdir(base_dir)
        except (OSError, ValueError):
            return -1
        for name in entries:
            if not name.isdecimal():
                continue
            path = f'{base_dir}/{name}'
            try:
                if 'memfd:HostMemory' not in os.readlink(path):
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                stat = os.fstat(fd)
                if (stat.st_ino == expected_ino and os.major(stat.st_dev) == major and
                        os.minor(stat.st_dev) == minor and stat.st_size >= backing.size):
                    return fd
            except OSError:
                pass
            os.close(fd)
        return -1

    def scan(self, pid, backing, offset, length, width, value, capacity):
        if not self.available:
            raise NativeScanUnavailable(self.load_error)
        if (pid <= 0 or not 0 <= offset < backing.size or
                not 0 < length <= min(self.MAX_RANGE, backing.size - offset) or
                width not in (1, 2, 4, 8) or
                not 0 <= value < 1 << (8 * width) or
                not 0 < capacity <= self.MAX_HITS):
            raise NativeScanUnavailable('Invalid verified memscan range')
        fd = self._validated_fd(pid, backing)
        if fd < 0:
            # The regular C path is faster on ordinary dense process ranges.
            # Reserve the separate Kayon helper for the proven sparse memfd
            # route; do not add process-spawn latency when no fd can be found.
            raise NativeScanUnavailable('No verified open HostMemory fd; using native C')
        request = {'pid': pid, 'backing': backing.start, 'offset': offset,
                   'length': length, 'width': width, 'value': value,
                   'capacity': capacity, 'fd': fd}
        try:
            try:
                proc = subprocess.run([self.executable], input=json.dumps(request),
                                      text=True, capture_output=True,
                                      pass_fds=(fd,) if fd >= 0 else (),
                                      timeout=25, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise NativeScanUnavailable(f'Kayon memscan failed to start/read: {error}') from error
        finally:
            if fd >= 0:
                os.close(fd)
        if proc.returncode or not proc.stdout.strip():
            raise NativeScanUnavailable(f'Kayon memscan exited {proc.returncode}: {proc.stderr[:150]}')
        try:
            result = json.loads(proc.stdout)
            if result.get('error'):
                raise NativeScanUnavailable(f'Kayon memscan: {str(result["error"])[:150]}')
            found = result['offsets']
            processed = result['processed']
            failures = result['failures']
            read_bytes = result['read_bytes']
            skipped = result['skipped_bytes']
            engine = result['engine']
            if (not isinstance(found, list) or len(found) > capacity or
                    processed != length or failures < 0 or
                    not 0 <= read_bytes <= length or
                    not 0 <= skipped <= length or read_bytes + skipped != length or
                    engine not in ('memscan sparse', 'memscan full', 'memscan remote')):
                raise ValueError('invalid scan bounds or mode')
            if failures:
                raise NativeScanUnavailable(
                    f'Kayon memscan had {failures} unreadable chunks; retry with page recovery')
            previous = offset - 1
            for hit in found:
                if (not isinstance(hit, int) or hit <= previous or hit < offset or
                        hit + width > offset + length or hit % width):
                    raise ValueError('invalid or unaligned memscan result')
                previous = hit
            return found, processed, failures, engine, skipped
        except (ValueError, KeyError, TypeError) as error:
            raise NativeScanUnavailable(f'Invalid memscan helper response: {error}') from error
