"""Memory probe for a PC / shadPS4 process (0.9.5-alpha.15).

Answers, on the Deck itself: what does this process's memory look like, what can the scan not read, and where do
values live? It reads every readable resident page (any permission, so mappings Find skips are included) and
looks for the typed value as i32, i32 x100 (money in cents), i64, i64 x100 and f32, grouped by mapping. The full
report goes to malory-ps4-probe.txt next to the scan trace log; the app shows a short summary.
"""
from __future__ import annotations

import bisect
import ctypes
import os
import time

import malory_scan_trace as scan_trace
from malory_azahar import _Native
from malory_pc_scan import PAGE, PIECE, SKIP_NAMES, resident_kb, resident_pieces

CHUNK = 4 << 20
TIME_LIMIT = 150.0               # seconds of reading before the probe reports what it has
GROUP_CAP = 6
HIT_CAP = 1000000                # addresses kept per pattern for grouping and the diff (the count itself is exact)


def report_path():
    return os.path.join(os.path.dirname(scan_trace.log_path()), 'malory-ps4-probe.txt')


def parse_maps(text):
    """[(start, end, perms, name)] sorted by start."""
    out = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        try:
            start, end = (int(x, 16) for x in parts[0].split('-'))
        except ValueError:
            continue
        out.append((start, end, parts[1], parts[5].strip() if len(parts) > 5 else ''))
    out.sort()
    return out


def kind_of(name):
    if not name:
        return 'anonymous'
    if name.startswith('[') and name.endswith(']'):
        return name
    if 'memfd:' in name:
        return name.split(' (deleted)')[0].replace('/memfd:', 'memfd:')
    if name.startswith('/dev/'):
        return '/dev/*'
    return 'file'


def skipped_by_find(perms, name):
    return not perms.startswith('rw') or name in SKIP_NAMES or name.startswith('/dev/') or (
        'memfd:' in name and 'HostMemory' in name)


def patterns(text):
    """[(label, type id, value text)] for the typed value, or []. Zero-padded text such as 0000014550 is fine."""
    text = (text or '').strip()
    number = None
    for base in (10, 0):
        try:
            number = int(text, base)
            break
        except ValueError:
            continue
    if number is not None:
        if number == 0:
            return []                # zero is everywhere: not a useful probe
        out = [('i32', 3, str(number)), ('i32 x100', 3, str(number * 100)), ('i64', 4, str(number)),
               ('i64 x100', 4, str(number * 100))]
        if abs(number) < (1 << 24):
            out.append(('f32', 5, str(number)))
        out.append(('f64', 6, str(number)))
        return out
    try:
        float(text)
    except ValueError:
        return []
    return [('f32', 5, text), ('f64', 6, text)]


def whole_number(text):
    text = (text or '').strip()
    for base in (10, 0):
        try:
            return int(text, base)
        except ValueError:
            continue
    return None


_LAST = {}                       # label -> {pid, value, addresses, when}: the previous probe's hits, for the diff


def _addresses(engine, native):
    out = []
    offs, old, cur = (ctypes.c_uint64 * 512)(), (ctypes.c_uint64 * 512)(), (ctypes.c_uint64 * 512)()
    for base, size, handle in engine.scans:
        total_here, at = native.az_scan_count(handle), 0
        while at < total_here and len(out) < HIT_CAP:
            take = min(512, total_here - at)
            got = native.az_scan_page(handle, at, take, offs, old, cur)
            out.extend(base + offs[i] for i in range(max(0, got)))
            at += take
    return out


def run_probe(pid, library, value_text='', started=None):
    started = started or time.monotonic()
    steps, lines = [], []

    def step(name, ok, detail):
        steps.append({'step': name, 'ok': bool(ok), 'detail': detail})
        lines.append(f'{"OK  " if ok else "FAIL"} {name}: {detail}')

    scan_trace.begin(stage='probe', pid=pid, pieces=0, total_bytes=0, done_pieces=0, done_bytes=0)
    try:
        with open(f'/proc/{pid}/maps') as stream:
            maps = parse_maps(stream.read())
        exe = os.path.basename(os.readlink(f'/proc/{pid}/exe'))
    except OSError as exc:
        scan_trace.finish('error')
        return {'ok': False, 'error': f'Could not read the process: {exc}'}
    starts = [m[0] for m in maps]
    rss = resident_kb(pid)

    # ---- layout
    kinds = {}
    for start, end, perms, name in maps:
        key = (kind_of(name), perms[:4])
        row = kinds.setdefault(key, [0, 0, 0])
        row[0] += 1
        row[1] += (end - start) >> 20
        row[2] += rss.get(start, 0) >> 10
    total_res = sum(v[2] for v in kinds.values())
    step('Process', True, f'{exe} pid {pid} · {len(maps):,} mappings · {total_res:,} MiB resident of '
         f'{sum(v[1] for v in kinds.values()) >> 10:,} GiB mapped')
    top = sorted(kinds.items(), key=lambda kv: -kv[1][2])[:GROUP_CAP]
    step('Where the resident memory is', True, ' · '.join(
        f'{k[0]} {k[1]}: {v[2]:,} MiB ({v[0]:,} maps)' for k, v in top))
    skipped = [(s, e, p, n) for s, e, p, n in maps if rss.get(s, 0) and skipped_by_find(p, n)]
    skipped_mib = sum(rss.get(s, 0) for s, _, _, _ in skipped) >> 10
    by_kind = {}
    for s, e, p, n in skipped:
        by_kind[(kind_of(n), p[:4])] = by_kind.get((kind_of(n), p[:4]), 0) + (rss.get(s, 0) >> 10)
    step('Resident memory Find does not scan', skipped_mib < 1,
         f'{skipped_mib:,} MiB' + (' · ' + ' · '.join(f'{k[0]} {k[1]} {v:,} MiB' for k, v in sorted(
             by_kind.items(), key=lambda kv: -kv[1])[:GROUP_CAP]) if skipped else ''))

    # ---- read everything readable that is resident
    readable = [(s, e) for s, e, p, n in maps if p.startswith('r') and n not in ('[vvar]', '[vsyscall]')]
    pieces, masks, stats = resident_pieces(pid, readable)
    total = sum(size for _, size in pieces)
    scan_trace.update(pieces=len(pieces), total_bytes=total)
    lines.append(f'pieces={len(pieces)} resident_mib={stats["resident_mib"]} readable_mib={total >> 20}')
    native = _Native(library).lib
    buf = ctypes.create_string_buffer(CHUNK + 16)
    wanted = patterns(value_text)
    unreadable, partial, done_bytes, cut = [], [], 0, False
    t_read = time.monotonic()
    for index, (base, size) in enumerate(pieces):          # read pass: finds what cannot be read (C speed)
        if scan_trace.cancelled() or time.monotonic() - t_read > TIME_LIMIT:
            cut = True
            break
        at = 0
        while at < size:
            n = min(CHUNK, size - at)
            got = native.az_read(pid, base + at, ctypes.addressof(buf), n)
            if got < 0 or got < n:
                where = bisect.bisect_right(starts, base + at) - 1
                m = maps[where] if where >= 0 else (0, 0, '?', '?')
                row = (hex(base + at), n >> 10, m[2], kind_of(m[3]),
                       'errno %d' % -got if got < 0 else f'read {got >> 10} of {n >> 10} KiB')
                (unreadable if got < 0 else partial).append(row)
            at += n
        done_bytes += size
        scan_trace.update(done_pieces=index + 1, done_bytes=done_bytes)
    read_secs = time.monotonic() - t_read
    hits, counts, found, notes = {}, {}, {}, []

    def record(label, engine):
        addresses = _addresses(engine, native)
        counts[label], found[label], hits[label] = engine.count, addresses, {}
        for address in addresses:
            where = bisect.bisect_right(starts, address) - 1
            m = maps[where] if where >= 0 else (0, 0, '?', '?')
            group = hits[label].setdefault(f'{kind_of(m[3])} {m[2]}', [0, []])
            group[0] += 1
            if len(group[1]) < 3:
                group[1].append(hex(address))

    from malory_pc_scan import PcScan, PcScanError
    if wanted and not cut:
        engine = PcScan(library, pid, regions=[(b, b + z) for b, z in pieces], modes=('exact', 'unknown', 'xor'))
        engine.pieces, engine.piece_masks = pieces, masks   # already trimmed to resident pages
        for label, type_id, text in wanted:
            scan_trace.update(stage='probe ' + label)
            try:
                engine.first(type_id, 'exact', text)
            except (PcScanError, ValueError) as exc:
                notes.append(f'{label}: {exc}')
                continue
            record(label, engine)
            engine.close()
        engine.close()
        number = whole_number(value_text)
        if number and number > 0 and not cut:
            # Money with hidden cents: 14501 on screen can be 1450100..1450199 in memory. Unknown snapshot of the
            # writable pages, then keep slots in that window (C speed; needs RAM for one copy of those pages).
            rw = [(b, z) for b, z in pieces if maps[max(0, bisect.bisect_right(starts, b) - 1)][2].startswith('rw')]
            lo, hi = number * 100 - 50, number * 100 + 99
            if sum(z for _, z in rw) <= (4 << 30):
                cents = PcScan(library, pid, regions=[(b, b + z) for b, z in rw], modes=('exact', 'unknown', 'xor'))
                cents.pieces, cents.piece_masks = rw, {b: masks[b] for b, _ in rw if b in masks}
                for label, type_id in (('i32 cents', 3), ('i64 cents', 4)):
                    scan_trace.update(stage='probe ' + label)
                    try:
                        cents.first(type_id, 'unknown', '')
                        cents.next('greater', str(lo - 1))
                        cents.next('less', str(hi + 1))
                    except (PcScanError, ValueError) as exc:
                        notes.append(f'{label}: {exc}')
                        cents.close()
                        continue
                    record(label, cents)
                    cents.close()
                cents.close()
            else:
                notes.append('cents range skipped: writable memory is over 4 GiB')

    step('Read', not cut and not unreadable, f'{done_bytes >> 20:,} of {total >> 20:,} MiB in '
         f'{read_secs:.1f}s' + f' (value search {time.monotonic() - t_read - read_secs:.1f}s)' + (' (stopped early)' if cut else '') +
         f' · {len(unreadable)} unreadable · {len(partial)} partial')
    for row in (unreadable + partial)[:10]:
        lines.append('   not fully read: ' + ' '.join(map(str, row)))
    if unreadable or partial:
        steps[-1]['detail'] += ' · e.g. ' + ' '.join(map(str, (unreadable + partial)[0]))
    if wanted:
        for note in notes:
            step('Value search', False, note)
        for label in counts:
            groups = sorted(hits[label].items(), key=lambda kv: -kv[1][0])
            detail = f'{counts[label]:,} hits' + (' (list cut at %d: diff incomplete)' % HIT_CAP if counts[label] > len(found[label]) else '') + (' · ' + ' · '.join(
                f'{g[0]:,} in {k} (e.g. {g[1][0]})' for k, g in groups[:3]) if groups else '')
            step(f'Value {value_text.strip()} as {label}', counts[label] > 0, detail)
            for k, g in groups[:12]:
                lines.append(f'   {label}: {g[0]:,} in {k}: ' + ', '.join(g[1]))
        # Diff against the previous probe of this game: an address that held the old value and holds this one.
        survivors = []

        def rank(address):
            # Guest data (shadPS4 BackingDmem memfd) first, then anonymous memory; the host's own heap and stack last.
            w = bisect.bisect_right(starts, address) - 1
            kind = kind_of(maps[w][3]) if w >= 0 else '?'
            return (0 if 'memfd' in kind else 1 if kind == 'anonymous' else 2 if kind == 'file' else 3, address)

        for label, addresses in found.items():
            prev = _LAST.get(label)
            keep = set(addresses)
            if prev and prev['pid'] == pid and prev['value'] != value_text.strip() and time.time() - prev['when'] < 3600:
                both = sorted(keep & prev['addresses'], key=rank)
                if both:
                    survivors.append((label, prev['value'], both, len(prev['addresses'])))
                    keep = set(both)          # like Next scan: each further probe narrows the same set
            _LAST[label] = {'pid': pid, 'value': value_text.strip(), 'addresses': keep, 'when': time.time()}
        if survivors:
            for label, old_value, both, was in survivors:
                where = [bisect.bisect_right(starts, a) - 1 for a in both[:4]]
                names = [kind_of(maps[w][3]) + ' ' + maps[w][2] if w >= 0 else '?' for w in where]
                step(f'Held {old_value} then {value_text.strip()} as {label}', len(both) <= 50,
                     f'{len(both):,} of {was:,} · ' + ' · '.join(f'{hex(a)} ({n})' for a, n in zip(both[:4], names)))
                lines.append(f'   survivors {label}: ' + ', '.join(hex(a) for a in both[:50]))
        elif any(_LAST.get(l) for l in found):
            step('Same address in both probes', False, 'no address that matched the previous value matches this one')
    else:
        step('Value search', False, 'Type a whole number or decimal in the value box first, then Probe.')
    scan_trace.finish('done', done_pieces=len(pieces), done_bytes=done_bytes)
    path = report_path()
    try:
        with open(path, 'w', encoding='utf-8') as out:
            out.write(f'Malory PS4 probe {time.strftime("%Y-%m-%d %H:%M:%S")} pid {pid}\n' + '\n'.join(lines) + '\n')
    except OSError:
        path = ''
    scan_trace.trace('probe-done', pid=pid, mib=done_bytes >> 20, secs=round(time.monotonic() - started, 1))
    return {'ok': True, 'steps': steps, 'report': path}
