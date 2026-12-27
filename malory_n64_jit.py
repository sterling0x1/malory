"""N64 writers in RMG's Dynamic Recompiler (0.9.4-alpha.42).

A watch hit in the recompiler stops inside RMG's compiled (x86) code. To name the N64 instruction:
1. The code map: mupen64plus's new_dynarec keeps tables from an N64 address to the compiled code of the block that
   starts there (its hash table and per-page lists: an N64 address in a 64-bit word followed by a pointer into the
   translation cache). Malory finds every such pair by shape (native search, no layout assumed) in the core's statics
   and RMG's heap. The block that contains a hit is the one with the closest compiled start at or before its RIP.
2. Within that block (from its N64 start to the first unconditional jump and its delay slot), the N64 loads / stores
   that can touch the watched bytes are the candidates. The recompiler keeps N64 registers in host registers, so a
   candidate whose base register value (watched address - offset) is in one of the host registers at the hit
   "matches". One match = the writer; several = they are listed; none = the block is shown.
This is a model of mupen64plus's recompiler (from its source as remembered), checked against the fixture only until a
Deck run confirms it; the Probe shows what was found.
"""
from __future__ import annotations

import bisect
import struct
import time

import malory_n64_cpu as cpu
import malory_rmg as rmg
from malory_mips import decode_mips, mem_access

PAIRS_MAX = 1 << 16
# alpha.48: the recompiler's per-page block lists (jump_in: struct ll_entry {u32 vaddr; u32 flags; void *addr; next})
# are small heap objects, and RMG's heap is far bigger than the 64 MiB rows searched before (the Deck found only the
# 32-entry return cache). Every anonymous rw row is searched now (native, ~1 GB/s), up to 2 GiB in all.
SCAN_MAX = 2 << 30            # bytes of heap / anonymous memory searched for code-map pairs
ROW_MAX = 2 << 30
MAP_FOR = 15.0                # a code map is reused this long; a miss rebuilds it at most every MAP_RETRY s
MAP_RETRY = 3.0
BLOCK_SPAN = 0x4000           # a hit further than this past a block's compiled start is not trusted to it
BLOCK_WORDS = 512
_ENDS = {'j', 'jr', 'eret', 'b'}
_MAPS = {}                    # (pid, started) -> (built at, hosts sorted, [(host, vaddr)])


def exec_rows(rows):
    """Executable memory a recompiler writes into: anonymous executable rows, or writable+executable ones."""
    return [(lo, hi) for lo, hi, perms, name in rows
            if 'x' in perms and (rmg._anonymous(name) or 'w' in perms) and not name.startswith('[v')]


def _search_rows(rows):
    """Core statics + heap and other anonymous rw rows (bounded), where the tables can live."""
    out = list(cpu._regions(rows))
    total = 0
    for lo, hi, perms, name in sorted(rows, key=lambda r: r[1] - r[0]):
        if perms.startswith('rw') and rmg._anonymous(name) and hi - lo <= ROW_MAX and total + hi - lo <= SCAN_MAX:
            if not any(a <= lo < b for a, b in out):
                out.append((lo, hi))
                total += hi - lo
    return out


def find_pairs(pid, rows, ram_size):
    """[(vaddr, host, where)]: N64 KSEG0 addresses (as 64-bit words, zero- or sign-extended) followed by a pointer into
    executable memory."""
    rmg._native()
    fn, ctypes = rmg._NATIVE.get('pairs'), rmg._NATIVE.get('ctypes')
    if not fn:
        raise rmg.RmgError('Malory\'s native search (bin/azahar-scan.so) did not load. Reinstall the plugin.')
    ranges_list = [0x80000000, 0x80000000 + ram_size, 0xFFFFFFFF80000000, 0xFFFFFFFF80000000 + ram_size]
    ranges = (ctypes.c_uint64 * 4)(*ranges_list)
    out = (ctypes.c_uint64 * (3 * PAIRS_MAX))()
    found = []
    for xlo, xhi in exec_rows(rows):
        for lo, hi in _search_rows(rows):
            n = fn(pid, lo, hi - lo, xlo, xhi - 1, ranges, 2, out, PAIRS_MAX)
            for i in range(min(max(n, 0), PAIRS_MAX)):
                found.append((out[3 * i] & 0xFFFFFFFF, out[3 * i + 1], out[3 * i + 2]))
    return found


def code_map(pid, inst, rows=None, fresh=False):
    """(hosts sorted, [(host, vaddr)] sorted by host); reused for MAP_FOR s, rebuilt on a miss at most every
    MAP_RETRY s (blocks keep being compiled; a full search of RMG's heap takes about a second)."""
    key = (pid, inst.started)
    cached = _MAPS.get(key)
    age = time.monotonic() - cached[0] if cached else None
    if cached and (age < MAP_RETRY or (not fresh and age < MAP_FOR)):
        return cached[1], cached[2]
    rows = rmg.maps(pid) if rows is None else rows
    pairs = sorted({(host, vaddr) for vaddr, host, _w in find_pairs(pid, rows, inst.size)})
    hosts = [h for h, _v in pairs]
    _MAPS[key] = (time.monotonic(), hosts, pairs)
    return hosts, pairs


def block_of(pid, inst, rip, rows=None):
    """(N64 block start, compiled start) for a host RIP, or None."""
    for fresh in (False, True):
        hosts, pairs = code_map(pid, inst, rows, fresh=fresh)
        at = bisect.bisect_right(hosts, rip) - 1
        if at >= 0 and rip - hosts[at] <= BLOCK_SPAN:
            return pairs[at][1], hosts[at]
    return None


def _host_values(registers):
    out = set()
    for name, raw in (registers or {}).items():
        if str(name).lower() in ('rip', 'eflags', 'fs_base', 'gs_base', 'cs', 'ss', 'ds', 'es', 'fs', 'gs', 'orig_rax'):
            continue
        try:
            value = int(str(raw), 0)
        except ValueError:
            continue
        out.add(value & 0xFFFFFFFF)
    return out


def _guest_base_matches(regs, offset, displacement):
    return any((((segment | offset) - displacement) & 0xFFFFFFFF) in regs
               for segment in (0x80000000, 0xA0000000))


def candidates(words, start, lo, hi, mode, registers, after=None, *, stop_at_exit=True):
    """N64 accesses in the block that can touch N64 offsets [lo, hi): [{'pc', 'word', 'text', 'matched', 'value'}].
    words: [(pc, word)] from the block start."""
    regs = _host_values(registers)
    rows, out = decode_mips(b''.join(struct.pack('<I', w) for _p, w in words), start, vr4300=True), []
    end_at = None
    for (pc, word), row in zip(words, rows):
        if end_at is not None and pc > end_at:
            break
        if stop_at_exit and row['mnemonic'] in _ENDS and end_at is None:
            end_at = pc + 4                                   # the delay slot still belongs to the block
        info = mem_access(word)
        if info is None or (mode == 'write' and info['kind'] != 'store'):
            continue
        width = info['width']
        matched = False
        for ea in range((lo - width + 1) & ~(width - 1), hi, width):
            if ea + width <= lo or ea < 0:
                continue
            if _guest_base_matches(regs, ea, info['imm']):
                matched = True
                break
        value = None
        if matched and after is not None and info['kind'] == 'store':
            value = after in regs or (after & 0xFFFFFFFF) in regs
        out.append({'pc': pc, 'word': word, 'text': row['text'], 'matched': matched, 'value': value})
    return out


_STORES = {40, 41, 42, 43, 46, 44, 45, 57, 61, 63}       # sb sh swl sw swr sdl sdr swc1 sdc1 sd
_LOADS = {32, 33, 34, 35, 36, 37, 38, 39, 26, 27, 49, 53, 55}


def code_pages(service, inst):
    """N64 RAM offsets of 4 KiB pages holding compiled code (invalid_code byte 0), else every page."""
    pages = inst.size >> 12
    table = service.code.table(inst)
    if table is not None:
        try:
            marks = rmg.read_process(inst.pid, table + cpu.KUSEG_PAGES, pages)
            compiled = [i << 12 for i, b in enumerate(marks) if b == 0]
            if compiled:
                return compiled
        except (OSError, rmg.DirectUnavailable):
            pass
    return [i << 12 for i in range(pages)]


def search_code(service, inst, lo, hi, mode, registers, after=None, width=None):
    """alpha.46: the writer without RMG's block table: every load / store in the compiled N64 code that can touch
    [lo, hi) with an address register value that is in a host register at the hit; 'value' when the stored
    register's value is there too. [{'pc', 'word', 'text', 'matched': True, 'value'}]"""
    regs = _host_values(registers)
    if not regs:
        return []
    ops = _STORES if mode == 'write' else _STORES | _LOADS
    out = []
    for page in code_pages(service, inst):
        raw = service._read_n64(inst, page, 4096)
        words = struct.unpack('>1024I', raw)
        for i, word in enumerate(words):
            if word >> 26 not in ops:
                continue
            info = mem_access(word)
            if info is None:
                continue
            if width is not None and info['width'] != width:          # alpha.47: the size RMG's x86 store had
                continue
            size, imm = info['width'], info['imm']
            for ea in range((lo - size + 1) & ~(size - 1), hi, size):
                if ea + size <= lo or ea < 0:
                    continue
                if _guest_base_matches(regs, ea, imm):
                    pc = 0x80000000 | (page + 4 * i)
                    rt = (word >> 16) & 31
                    value = None
                    if after is not None and info['kind'] == 'store':
                        value = (after & 0xFFFFFFFF) in regs if rt else after == 0
                    out.append({'pc': pc, 'word': word, 'text': '', 'matched': True, 'value': value})
                    break
            if len(out) > 256:
                break
    for c in out:
        c['text'] = decode_mips(struct.pack('<I', c['word']), c['pc'], vr4300=True)[0]['text']
    return out


def explain(service, inst, rip, registers, lo, hi, mode, after=None, rows=None):
    """What a recompiler hit says: {'block', 'host_start', 'candidates', 'writer'} or {'block': None}."""
    found = block_of(inst.pid, inst, rip, rows)
    if not found:
        return _searched(service, inst, registers, lo, hi, mode, after, None)
    vaddr, host = found
    offset = vaddr & 0x1FFFFFFF
    count = min(BLOCK_WORDS, (inst.size - offset) // 4)
    raw = service._read_n64(inst, offset, count * 4)
    words = [(vaddr + i, int.from_bytes(raw[i:i + 4], 'big')) for i in range(0, len(raw), 4)]
    cands = candidates(words, vaddr, lo, hi, mode, registers, after)
    matched = [c for c in cands if c['matched']]
    if len(matched) > 1 and after is not None:
        by_value = [c for c in matched if c['value']]
        if len(by_value) == 1:
            matched = by_value
    # alpha.48: only a base-register match counts (the heap also holds branch-site lists, so a block found for a hit
    # can be the wrong one; "the only access in the block" is not enough on its own)
    writer = matched[0] if len(matched) == 1 else None
    if not writer:                                 # the block did not settle it: search all compiled code
        return _searched(service, inst, registers, lo, hi, mode, after, vaddr, cands)
    return {'block': vaddr, 'host_start': host, 'candidates': cands, 'writer': writer,
            'how': ('the base register matches' if writer['matched'] else 'the only access in the block')}


def _searched(service, inst, registers, lo, hi, mode, after, block, block_cands=()):
    found = search_code(service, inst, lo, hi, mode, registers, after)
    with_value = [c for c in found if c['value']]
    pick = with_value if with_value else found
    writer = pick[0] if len(pick) == 1 else None
    how = ''
    if writer:
        how = ('address and value registers match (all compiled code searched)' if writer['value'] else
               'the address register matches (all compiled code searched)')
    return {'block': block, 'host_start': None, 'candidates': (pick or list(block_cands))[:8], 'writer': writer,
            'how': how}


def pointer_survey(pid, rows):
    """Every 8-aligned pointer into the biggest executable block (the translation cache), in the core statics and in
    anonymous memory: {'core': n, 'other': n, 'dense': (where, count), 'samples': [(where, 16 bytes before, pointer)]}.
    For the Probe: shows how the recompiler's tables are laid out when the expected shape is not found."""
    rmg._native()
    fn, ctypes = rmg._NATIVE.get('pairs'), rmg._NATIVE.get('ctypes')
    xrows = sorted(exec_rows(rows), key=lambda r: r[1] - r[0])
    if not fn or not xrows:
        return None
    xlo, xhi = xrows[-1]
    ranges = (ctypes.c_uint64 * 2)(xlo, xhi)
    out = (ctypes.c_uint64 * (3 * PAIRS_MAX))()
    statics = cpu._regions(rows)
    hits = []
    for lo, hi in _search_rows(rows):
        n = fn(pid, lo, hi - lo, 0, (1 << 64) - 1, ranges, 1, out, PAIRS_MAX)
        hits += [out[3 * i + 2] for i in range(min(max(n, 0), PAIRS_MAX))]
    if not hits:
        return {'core': 0, 'other': 0, 'dense': None, 'samples': []}
    windows = {}
    for at in hits:
        windows[at >> 16] = windows.get(at >> 16, 0) + 1
    dense, count = max(windows.items(), key=lambda kv: kv[1])
    inside = sorted(a for a in hits if a >> 16 == dense)
    samples = []
    for at in inside[:: max(1, len(inside) // 3)][:3]:
        try:
            raw = rmg.read_process(pid, at - 16, 24)
        except (OSError, rmg.DirectUnavailable):
            continue
        samples.append((at, raw[:16], struct.unpack('<Q', raw[16:24])[0]))
    in_core = sum(1 for a in hits if any(lo <= a < hi for lo, hi in statics))
    return {'core': in_core, 'other': len(hits) - in_core, 'dense': (dense << 16, count), 'samples': samples,
            'cache': (xlo, xhi)}


def probe_steps(pid, inst, rows):
    try:
        xrows = exec_rows(rows)
        pairs = find_pairs(pid, rows, inst.size)
    except (rmg.RmgError, OSError) as exc:
        return [('Recompiler code map', False, str(exc))]
    statics = cpu._regions(rows)
    in_statics = sum(1 for _v, _h, w in pairs if any(a <= w < b for a, b in statics))
    detail = (f'{len(pairs)} N64 address → compiled code pairs ({in_statics} in the core, {len(pairs) - in_statics} '
              f'elsewhere) · executable: ' + ', '.join(f'{(hi - lo) >> 20} MiB' if hi - lo >= 1 << 20 else
                                                    f'{(hi - lo) >> 10} KiB' for lo, hi in xrows[:4]))
    steps = [('Recompiler code map', bool(pairs) and len(pairs) != 32, detail +
              (' (probably only the 32-entry return-address cache: the main table has another shape)'
               if len(pairs) == 32 else ''))]
    try:
        survey = pointer_survey(pid, rows)
    except (OSError, rmg.DirectUnavailable):
        survey = None
    if survey is not None:
        core = cpu.core_library(pid, rows)
        base = core[2] if core else 0
        where = lambda a: (f'core+0x{a - base:X}' if any(lo <= a < hi for lo, hi in cpu._regions(rows))
                           else f'0x{a:X}')
        steps.append(('Pointers into compiled code', bool(survey['core'] or survey['other']),
                      f'{survey["core"]} in the core, {survey["other"]} elsewhere' +
                      (f' · densest 64 KiB at {where(survey["dense"][0])} ({survey["dense"][1]}) · before them: ' +
                       '; '.join(f'{where(at)}: {raw.hex(" ", 4).upper()}' for at, raw, _p in survey['samples'])
                       if survey['dense'] else '')))
    if pairs:
        sample = sorted({v for v, _h, _w in pairs})
        steps.append(('Compiled blocks seen', True, f'{len(sample)} N64 block starts, e.g. ' +
                      ', '.join(f'0x{v:08X}' for v in sample[:: max(1, len(sample) // 4)][:4])))
    return steps


def n64_store(written, size, inst):
    """RMG's x86 store (host address + size, from malory_host_watch.find_writer) -> (N64 offset, width) of the N64
    store it carries out (alpha.47): words order keeps a byte at A ^ 3 and a halfword at A ^ 2."""
    host = written - inst.base
    if size not in (1, 2, 4, 8) or host % size or not 0 <= host <= inst.size - size:
        return None
    if inst.order == 'words':
        return (host ^ 3 if size == 1 else host ^ 2 if size == 2 else host), size
    return host, size


def narrow(service, inst, offset, width, mode, registers, after, near=None):
    """Candidates for an exactly known N64 store (offset, width), nearest the checkpoint first."""
    found = search_code(service, inst, offset, offset + width, mode, registers, after, width=width)
    with_value = [c for c in found if c['value']]
    pick = with_value or found
    if near:
        pick.sort(key=lambda c: abs(c['pc'] - near))
    return pick
