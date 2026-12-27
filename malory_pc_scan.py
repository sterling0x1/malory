"""PC (native / Proton) Auto and XOR scans on the 3DS scan engine (bin/azahar-scan.so).

Kayon's memscan (bin/memscan.so, a compiled Go library) keeps one value type per scan and has no XOR, so Malory
runs these two scan kinds itself. Plain Exact/Unknown PC scans still use memscan unchanged.

The game's writable mappings are split into pieces of at most 256 MiB; each piece is one engine scan with its own
candidate bitmap. Exact first scans keep previous values only for pages that hold hits, so memory use
follows the hit count, not the game's size. XOR and Unknown first scans share one capped snapshot across their active widths.
"""
from __future__ import annotations

import ctypes
import tempfile
import shutil
import os
import time

import malory_scan_trace as scan_trace

from malory_azahar import (_Native, OPS, TYPES, AUTO_TYPE, AUTO_OPS, WIDTH_TYPE,
                               parse_value, encode_value, format_value)

PIECE = 256 << 20                 # engine limit per scan
XOR_SNAPSHOT_LIMIT = 4 << 30      # XOR keeps a copy of all scanned memory
UNDO_BUDGET = 600 << 20           # all pieces' saved Undo steps together
PAGE_ROWS = 10
SKIP_NAMES = ('[vvar]', '[vsyscall]', '[vdso]')


class PcScanError(Exception):
    pass


def writable_regions(maps_text):
    """[(start, end)] of rw mappings worth scanning (heap, anonymous, writable data sections)."""
    out = []
    for line in maps_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or not parts[1].startswith('rw'):
            continue
        name = parts[5].strip() if len(parts) > 5 else ''
        if name in SKIP_NAMES or name.startswith('/dev/') or 'memfd:' in name and 'HostMemory' in name:
            continue
        start, end = (int(x, 16) for x in parts[0].split('-'))
        if end > start:
            out.append((start, end))
    return out


def pieces(regions):
    out = []
    for start, end in regions:
        at = start
        while at < end:
            size = min(PIECE, end - at)
            out.append((at, size))
            at += size
    return out


_PRESENT = bytes(1 if b & 0xC0 else 0 for b in range(256))   # pagemap top byte: bit 63 present, bit 62 swapped
PAGE = 4096


def resident_kb(pid):
    """{start: resident kB} per mapping from /proc/PID/smaps (Rss + Swap). Untouched reservations show 0."""
    out, start = {}, None
    with open(f'/proc/{pid}/smaps', 'rb') as stream:
        for line in stream:
            first = line[:1]
            if first and first in b'0123456789abcdef':
                start = int(line.split(b'-', 1)[0], 16)
                out[start] = 0
            elif start is not None and (line.startswith(b'Rss:') or line.startswith(b'Swap:')):
                out[start] += int(line.split()[1])
    return out


def resident_pieces(pid, regions):
    """Shrink (start, end) regions to the pages that exist. Returns (pieces, masks, stats): pieces [(base, size)],
    masks {base: bytes of 1/0 per page}. shadPS4 maps hundreds of thousands of writable ranges (tens of TiB in
    all) of which only a few GiB are backed; reading the rest costs hours and can hold nothing."""
    kb = resident_kb(pid)
    stats = {'regions': len(regions), 'resident_regions': 0, 'resident_mib': 0, 'skipped_mib': 0, 'pagemap_errors': 0}
    out, masks = [], {}
    try:
        fd = os.open(f'/proc/{pid}/pagemap', os.O_RDONLY)
    except OSError:
        fd = None
    try:
        for start, end in regions:
            if not kb.get(start, 1):                       # no resident or swapped page at all
                stats['skipped_mib'] += (end - start) >> 20
                continue
            stats['resident_regions'] += 1
            at = start
            while at < end:
                size = min(PIECE, end - at)
                if fd is None:
                    out.append((at, size))
                    at += size
                    continue
                try:
                    raw = os.pread(fd, (size // PAGE) * 8, (at // PAGE) * 8)
                except OSError:
                    raw = b''
                if len(raw) != (size // PAGE) * 8:
                    stats['pagemap_errors'] += 1
                    out.append((at, size))                  # cannot tell: scan it whole
                else:
                    mask = raw[7::8].translate(_PRESENT)
                    low, high = mask.find(1), mask.rfind(1)
                    if low >= 0:
                        base, pages = at + low * PAGE, high - low + 1
                        out.append((base, pages * PAGE))
                        masks[base] = mask[low:high + 1]
                        stats['resident_mib'] += (mask.count(1) * PAGE) >> 20
                    else:
                        stats['skipped_mib'] += size >> 20
                at += size
    finally:
        if fd is not None:
            os.close(fd)
    return out, masks, stats


def layout_summary(maps_text, top=6):
    """Largest writable mappings (size MiB + name) for the trace log; shows what a huge shadPS4 reservation is."""
    rows = []
    for line in maps_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or not parts[1].startswith('rw'):
            continue
        try:
            start, end = (int(x, 16) for x in parts[0].split('-'))
        except ValueError:
            continue
        rows.append(((end - start) >> 20, parts[0], parts[5].strip() if len(parts) > 5 else '[anon]'))
    rows.sort(reverse=True)
    return [f'{mib}MiB {span} {name}' for mib, span, name in rows[:top]]


class PcScan:
    """One scan session over a PC process. Rows are host addresses ('0x7F...')."""

    def __init__(self, library, pid, maps_text=None, writer=None, regions=None, big_endian=False,
                 address_base=None, modes=('exact', 'unknown', 'xor'), snapshot_limit=XOR_SNAPSHOT_LIMIT, resident_only=False, snapshot_dir=None, compact_exact=False):
        """regions: [(host start, host end)] to scan instead of the process's writable maps. big_endian: values are
        stored big-endian (PS3). address_base: rows show guest addresses (host - base) instead of host ones."""
        self.native = _Native(library)
        self.lib = self.native.lib
        L = self.lib
        if not hasattr(L, '_pc_ready'):
            L.az_write.restype = ctypes.c_int64
            L.az_write.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_uint64]
            L._pc_ready = True
        self.pid = pid
        self.big_endian, self.address_base, self.modes = bool(big_endian), address_base, tuple(modes)
        self.be_mode = 1 if self.big_endian else 0      # native byte-order mode (2: host-order 16-bit words)
        self.snapshot_limit = snapshot_limit
        self.snapshot_dir = snapshot_dir
        self.compact_exact = bool(compact_exact and not self.be_mode)
        self.disk_bytes = self.ram_bytes = self.ram_pieces = 0
        self.elapsed = 0.0
        if regions is None:
            if maps_text is None:
                with open(f'/proc/{pid}/maps') as f:
                    maps_text = f.read()
            regions = writable_regions(maps_text)
            scan_trace.trace('layout', pid=pid, writable_regions=len(regions),
                             total_mib=sum(e - b for b, e in regions) >> 20,
                             largest=' | '.join(layout_summary(maps_text)))
        self.piece_masks = {}
        if resident_only and regions:
            t_res = time.monotonic()
            try:
                self.pieces, self.piece_masks, stats = resident_pieces(pid, regions)
                scan_trace.trace('resident', secs=round(time.monotonic() - t_res, 2), pieces=len(self.pieces),
                                 **{k: v for k, v in stats.items()})
            except OSError as exc:                          # smaps unreadable: old behaviour (scan everything)
                scan_trace.trace('resident-failed', error=exc)
                self.pieces, self.piece_masks = pieces(regions), {}
        else:
            self.pieces = pieces(regions)
        self.scans = []            # [(base, size, handle)]
        self.type = None
        self.mode = None
        self.round = 0
        self.count = 0
        self.xor_last = None
        self._xor_keys = {}
        self.history = []          # per Undo step: (count, round, xor_last)

    # ------------------------------------------------------------------ lifecycle
    def close(self):
        for _, _, handle in self.scans:
            self.lib.az_scan_close(handle)
        self.scans = []
        self.history = []
        self.disk_bytes = self.ram_bytes = self.ram_pieces = 0
        self.elapsed = 0.0

    @staticmethod
    def _ram_budget():
        # Include bitmap costs. Keep room for Steam, graphics and growing game heaps.
        try:
            with open('/proc/meminfo') as f:
                free = next(int(line.split()[1]) << 10 for line in f if line.startswith('MemAvailable:'))
            if os.path.exists('/sys/fs/cgroup/memory.max'):
                with open('/sys/fs/cgroup/memory.max') as f:
                    cap = f.read().strip()
                if cap != 'max':
                    with open('/sys/fs/cgroup/memory.current') as f:
                        free = min(free, int(cap) - int(f.read()))
            return max(0, min(4 << 30, free - (4 << 30)))
        except (OSError, ValueError, StopIteration, IndexError):
            return 0

    def _disk_file(self, total):
        if total > 12 << 30:
            raise PcScanError('Unknown Auto covers up to 12 GiB on disk. Try Known with the displayed value.')
        lengths = [size + PAGE + sum(((size // divisor + PAGE - 1) // PAGE) * PAGE
                                      for divisor in (8,16,32)) for _, size in self.pieces]
        if total > 4 << 30 and hasattr(self.lib, 'az_scan_large_ram'):
            self.lib.az_scan_large_ram.argtypes = [ctypes.c_void_p]
            self.lib.az_scan_large_ram.restype = None
            budget = self._ram_budget()
            for length in lengths:
                if self.ram_bytes + length > budget:
                    break
                self.ram_bytes += length
                self.ram_pieces += 1
        length = sum(lengths) - self.ram_bytes
        directory = self.snapshot_dir
        reserve = 2 << 30
        available = shutil.disk_usage(directory).free
        if available < length + reserve:
            raise PcScanError(f'Auto needs {length / 2**30:.2f} GiB temporary space plus 2 GiB free. '
                              f'Only {available / 2**30:.2f} GiB available. Free space or use Known.')
        if not hasattr(self.lib, 'az_scan_disk'):
            raise PcScanError('Restart Decky to load the updated scanner.')
        self.lib.az_scan_disk.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64]
        self.lib.az_scan_disk.restype = ctypes.c_int64
        scratch = tempfile.TemporaryFile(dir=directory)
        try:
            os.posix_fallocate(scratch.fileno(), 0, length)
        except BaseException:
            scratch.close()
            raise
        self.disk_bytes = length
        return scratch

    def first(self, type_id, mode, value):
        if mode not in self.modes:
            raise PcScanError('The PC engine runs Auto and XOR scans' if self.modes == ('exact', 'xor')
                              else 'First scan is ' + ', '.join(m.capitalize() for m in self.modes))
        auto = type_id == AUTO_TYPE
        if auto and mode == 'xor':
            raise PcScanError('Choose one width for XOR')
        if mode == 'xor' and type_id not in (1, 2, 3, 4):
            raise PcScanError('XOR works with whole-number types (8, 16, 32 or 64-bit)')
        if not auto and type_id not in TYPES:
            raise PcScanError('Choose a value type')
        iv, fv, tol = (0, 0.0, 0.0) if mode == 'unknown' else parse_value(value, 3 if auto else type_id)
        if auto and not 0 <= iv <= 0xFFFFFFFF:
            raise PcScanError('Auto looks for whole numbers from 0 to 4294967295')
        total = sum(size for _, size in self.pieces)
        disk = bool(self.snapshot_dir and auto and mode == 'unknown' and total > self.snapshot_limit)
        if mode in ('xor', 'unknown') and total > self.snapshot_limit and not disk:
            raise PcScanError(f'{mode.capitalize()} needs a copy of the game memory ({total >> 20} MiB here, limit '
                              f'{self.snapshot_limit >> 20} MiB).' + (' Use Unknown for this game.' if mode == 'xor' else ''))
        self.close()
        scratch = None
        try:
            if disk:
                self._started_at = time.monotonic()
                scan_trace.begin(stage='reserve', storage='disk', total_bytes=total, pieces=len(self.pieces))
                scratch = self._disk_file(total)
            return self._first_pieces(type_id, mode, auto, total, iv, fv, tol, scratch)
        except Exception as exc:
            self.close()
            if scan_trace.snapshot().get('state') == 'running':
                scan_trace.finish('failed')
            if disk and isinstance(exc, OSError):
                raise PcScanError(f'Could not reserve temporary snapshot storage: {exc.strerror}') from exc
            raise
        finally:
            if scratch is not None:
                scratch.close()  # mappings keep the unnamed file alive until scan close

    def _first_pieces(self, type_id, mode, auto, total, iv, fv, tol, scratch):
        offset = 0
        count = 0
        unread, unread_bytes, short = 0, 0, 0
        t_start = t_beat = time.monotonic()
        done_bytes = 0
        timed = self.compact_exact and auto and mode == 'exact' and hasattr(self.lib, 'az_scan_read_ms')
        read_ms = native_ms = 0.0
        if timed:
            for timer in (self.lib.az_scan_read_ms, self.lib.az_scan_last_ms):
                timer.argtypes, timer.restype = [ctypes.c_void_p], ctypes.c_double
        progress = scan_trace.update if scratch is not None else scan_trace.begin
        progress(stage='first', pid=self.pid, mode=mode, type=type_id, pieces=len(self.pieces),
                         total_bytes=total, done_pieces=0, done_bytes=0)
        scan_trace.trace('first-start', pid=self.pid, mode=mode, type=type_id, pieces=len(self.pieces),
                         total_mib=total >> 20)
        for index, (base, size) in enumerate(self.pieces):
            if scan_trace.cancelled():
                self.close()
                scan_trace.finish('cancelled', done_pieces=index, done_bytes=done_bytes)
                scan_trace.trace('first-cancelled', done_pieces=index, of=len(self.pieces))
                raise PcScanError(f'Scan stopped after {index} of {len(self.pieces)} regions.')
            t_piece = time.monotonic()
            scan_trace.update(current_piece=index, current_base=hex(base), current_mib=size >> 20)
            page_mask = self.piece_masks.get(base)
            mask = (ctypes.c_uint8 * len(page_mask)).from_buffer_copy(page_mask) if page_mask else None
            handle = (self.lib.az_scan_open_auto(b'/tmp', self.pid, base, size, mask) if auto else
                      self.lib.az_scan_open(b'/tmp', self.pid, base, size, type_id, mask))
            if not handle:
                unread, unread_bytes = unread + 1, unread_bytes + size
                scan_trace.trace('piece-open-failed', piece=index, base=hex(base), mib=size >> 20)
                continue
            if index < self.ram_pieces:
                self.lib.az_scan_large_ram(handle)
            elif scratch is not None:
                mapped = self.lib.az_scan_disk(handle, scratch.fileno(), offset)
                if mapped <= 0:
                    self.lib.az_scan_close(handle)
                    raise PcScanError('Could not map the temporary snapshot. Scan cancelled.')
                offset += mapped
            if self.compact_exact and auto and mode == 'exact' and hasattr(self.lib, 'az_scan_pc_exact'):
                self.lib.az_scan_pc_exact.argtypes = [ctypes.c_void_p]
                self.lib.az_scan_pc_exact.restype = None
                self.lib.az_scan_pc_exact(handle)
            if self.be_mode:
                self.lib.az_scan_set_be(handle, self.be_mode)
            got = self.lib.az_scan_first(handle, 1 if mode in ('xor', 'unknown') else 0, iv, fv, tol)
            if timed:
                read_ms += self.lib.az_scan_read_ms(handle)
                native_ms += self.lib.az_scan_last_ms(handle)
            now = time.monotonic()
            done_bytes += size
            scan_trace.update(done_pieces=index + 1, done_bytes=done_bytes, hits=count + max(0, got),
                              last_piece_s=round(now - t_piece, 2))
            if now - t_piece > 1.0 or now - t_beat > 2.0 or index + 1 == len(self.pieces):
                t_beat = now
                scan_trace.trace('piece', piece=index + 1, of=len(self.pieces), base=hex(base), mib=size >> 20,
                                 secs=round(now - t_piece, 2), got=got, total_s=round(now - t_start, 1))
            if got < 0:                          # unreadable (or vanished while scanning)
                self.lib.az_scan_close(handle)
                unread, unread_bytes = unread + 1, unread_bytes + size
                continue
            done = self.lib.az_scan_last_bytes(handle)
            if not done and (scratch is not None or (self.compact_exact and auto and mode == 'exact')):
                self.lib.az_scan_close(handle)
                unread, unread_bytes = unread + 1, unread_bytes + size
                continue
            if 0 <= done < size:                 # read stopped early (part of the region went away / is unreadable)
                short, unread_bytes = short + 1, unread_bytes + (size - done)
            if got == 0 and mode == 'exact':
                self.lib.az_scan_close(handle)   # nothing here: never read this piece again
                continue
            self.scans.append((base, size, handle))
            count += got
        pieces = len(self.pieces)
        scan_trace.finish('done', done_pieces=pieces, done_bytes=done_bytes, hits=count)
        if timed:
            scan_trace.trace('known-auto-phases', read_s=round(read_ms/1000, 3),
                             compare_and_state_s=round(max(0, native_ms-read_ms)/1000, 3))
        scan_trace.trace('first-done', pieces=pieces, unreadable=unread, short=short, hits=count,
                         secs=round(time.monotonic() - t_start, 1))
        self.coverage = {'regions': pieces, 'unreadable': unread, 'short': short, 'unreadable_bytes': unread_bytes,
                         'total_bytes': total}
        if pieces and unread == pieces:
            # Nothing could be read: that is not "no matches" (Malory lacks access, or the game exited).
            raise PcScanError(f'Could not read any of the game\'s memory ({pieces} region(s), {total >> 20} MiB). '
                              'Malory may not have access to this process, or it exited. Nothing was scanned.')
        if not self.scans and mode in ('xor', 'unknown'):
            raise PcScanError('Could not read the game memory')
        self.type, self.mode, self.round, self.count = type_id, mode, 1, count
        self.elapsed = time.monotonic() - (self._started_at if scratch else t_start)
        self._xor_keys.clear()
        self.xor_last = iv if mode == 'xor' else None
        return self.page(1)

    def next(self, op, value):
        if not self.scans and self.round == 0:
            raise PcScanError('Start a scan first')
        if self.mode == 'xor':
            if op != 'xor':
                raise PcScanError('XOR scans refine with XOR (enter the new shown value)')
        elif self.type == AUTO_TYPE and op not in AUTO_OPS:
            raise PcScanError('Auto refines with Exact, Changed, Unchanged, Increased or Decreased')
        elif op not in OPS or op == 'xor':
            raise PcScanError('Unsupported refinement')
        type_id = 3 if self.type == AUTO_TYPE else self.type
        needs = op in ('exact', 'not', 'increased-by', 'decreased-by', 'greater', 'less', 'xor')
        iv, fv, tol = parse_value(value, type_id) if needs else (0, 0.0, 0.0)
        shown = iv
        if op == 'xor':
            if iv == self.xor_last:
                raise PcScanError('Change the value in-game first, then enter the new amount')
            iv = (self.xor_last ^ iv) & ((1 << (8 * TYPES[type_id][1])) - 1)
        t_start = time.monotonic()
        progress = bool(self.disk_bytes or (self.compact_exact and self.type == AUTO_TYPE and self.mode == 'exact'))
        if progress:
            scan_trace.begin(stage='refine', storage='disk' if self.disk_bytes else 'ram',
                             pieces=len(self.scans), total_bytes=sum(size for _, size, _ in self.scans),
                             done_pieces=0, done_bytes=0)
        share = max(1 << 20, UNDO_BUDGET // max(1, len(self.scans)))
        saved = not self.disk_bytes and all(self.lib.az_scan_push(h, share) == 1 for _, _, h in self.scans)
        if not saved:
            for _, _, h in self.scans:
                self.lib.az_scan_forget(h)
            self.history = []
        keep, count = [], 0
        done = 0
        for base, size, handle in self.scans:
            got = self.lib.az_scan_next(handle, OPS[op], iv, fv, tol)
            if got < 0:                  # region gone: its candidates are gone too
                got = 0
            keep.append((base, size, handle))
            count += got
            if progress:
                done += size
                scan_trace.update(done_pieces=len(keep), done_bytes=done)
        if progress:
            scan_trace.finish('done', hits=count)
        self.elapsed = time.monotonic() - t_start
        self.scans = keep
        if saved:
            self.history.append((self.count, self.round, self.xor_last))
            depth = min((self.lib.az_scan_depth(h) for _, _, h in self.scans), default=0)
            del self.history[:-depth or len(self.history)]
            if depth == 0:
                self.history = []
        self._xor_keys.clear()
        self.count, self.round = count, self.round + 1
        if op == 'xor':
            self.xor_last = shown
        return self.page(1)

    def undo(self):
        if not self.history:
            raise PcScanError('Nothing to undo')
        count = 0
        for _, _, handle in self.scans:
            got = self.lib.az_scan_undo(handle)
            count += max(0, got)
        self._xor_keys.clear()
        _, self.round, self.xor_last = self.history.pop()
        self.count = count
        return self.page(1)

    # ------------------------------------------------------------------ results
    def coverage_note(self):
        cov = getattr(self, 'coverage', None)
        if not cov or not (cov['unreadable'] or cov.get('short')):
            return None
        read = cov['total_bytes'] - cov['unreadable_bytes']
        parts = []
        if cov['unreadable']:
            parts.append(f'{cov["unreadable"]} of {cov["regions"]} memory region(s) could not be read')
        if cov.get('short'):
            parts.append(f'{cov["short"]} region(s) could only be read in part')
        return (f'Partial scan: {" and ".join(parts)} ({cov["unreadable_bytes"] >> 20} of {cov["total_bytes"] >> 20} '
                f'MiB missed); only {read >> 20} MiB were searched.')

    def page(self, page):
        pages = max(1, -(-self.count // PAGE_ROWS))
        page = min(max(int(page or 1), 1), pages)
        want_start, want = (page - 1) * PAGE_ROWS, PAGE_ROWS
        rows, seen = [], 0
        L = self.lib
        for base, size, handle in self.scans:
            if self.count >= 100:  # hidden pages need no extra reads
                break
            n = L.az_scan_count(handle)
            if seen + n <= want_start:
                seen += n
                continue
            start = max(0, want_start - seen)
            take = min(want - len(rows), n - start)
            offs, old, cur = (ctypes.c_uint64 * take)(), (ctypes.c_uint64 * take)(), (ctypes.c_uint64 * take)()
            widths = (ctypes.c_uint32 * take)()
            got = L.az_scan_page_w(handle, start, take, offs, old, cur, widths)
            for i in range(max(0, got)):
                shown = self.show(base + offs[i])
                row_type = WIDTH_TYPE[widths[i]] if self.type == AUTO_TYPE else self.type
                if self.mode == 'xor':
                    # old is the encoded snapshot, cur is live. Deriving the
                    # key from cur would always show the last input value.
                    key = old[i] ^ self.xor_last
                    if self.count < 100:
                        self._xor_keys[base + offs[i]] = key
                    row = {'address': shown, 'value': format_value(cur[i] ^ key, row_type),
                           'previous': format_value(self.xor_last, row_type),
                           'changed': cur[i] != old[i], 'encoded': True}
                else:
                    row = {'address': shown, 'value': format_value(cur[i], row_type),
                           'previous': format_value(old[i], row_type), 'changed': cur[i] != old[i]}
                    if self.type == AUTO_TYPE:
                        row['bits'] = widths[i] * 8
                rows.append(row)
            seen += n
            if len(rows) >= want:
                break
        return {'pc_engine': True, 'rows': rows if self.count < 100 else [], 'count': self.count, 'page': page,
                'pages': pages if self.count < 100 else 1, 'round': self.round, 'mode': self.mode,
                'type': 'auto' if self.type == AUTO_TYPE else TYPES[self.type][0],
                'undo_depth': len(self.history), 'coverage': self.coverage_note(),
                'hint': ((f'{self.elapsed:.2f} s · ' + (f'{self.ram_bytes / 2**30:.2f} GiB RAM + ' if self.ram_bytes else 'Disk snapshot · ')
                          + f'{self.disk_bytes / 2**30:.2f} GiB disk · Undo off. New scan frees storage.')
                         if self.disk_bytes else (f'{self.elapsed:.2f} s · Known Auto (8/16/32-bit)'
                         if self.compact_exact and self.type == AUTO_TYPE and self.mode == 'exact' else ''))}

    def show(self, host):
        return f'0x{host:X}' if self.address_base is None else f'0x{host - self.address_base:08X}'

    def host(self, address):
        addr = int(str(address), 16)
        return addr if self.address_base is None else self.address_base + addr

    def encode(self, value, type_id):
        data = encode_value(value, type_id)
        return data[::-1] if self.big_endian else data

    def edit(self, address, value, type_id):
        if type_id not in TYPES:
            raise PcScanError('Choose a value type')
        try:
            addr = self.host(address)
        except ValueError:
            raise PcScanError('Select a result address first') from None
        if not any(base <= addr and addr + TYPES[type_id][1] <= base + size for base, size, _ in self.scans):
            raise PcScanError('Address is not in the current results')
        data = self.encode(value, type_id)
        if self.mode == 'xor' and self.xor_last is not None:      # keep the game's key: write new ^ key
            order = 'big' if self.big_endian else 'little'
            if addr not in self._xor_keys or type_id != self.type:
                raise PcScanError('Select a current XOR result with the original width')
            mask = (1 << (8 * len(data))) - 1
            key = self._xor_keys[addr] & mask
            data = ((int.from_bytes(data, order) ^ key) & mask).to_bytes(len(data), order)
        if self.lib.az_write(self.pid, addr, data, len(data)) != len(data):
            raise PcScanError('Write failed (game memory changed?)')
        back = ctypes.create_string_buffer(len(data))
        self.lib.az_read(self.pid, addr, back, len(data))
        if back.raw != data:
            raise PcScanError('Write was attempted but readback did not match')
        return self.page(1)
