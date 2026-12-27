"""N64 CPU state in RMG's mupen64plus core (0.9.4-alpha.34, debugger step 0: recon).

RMG's core is built without mupen64plus's debugger, so Malory reads the CPU from the core's own statics (the same
place the RAM pointer is found, malory_rmg.core_region). What it looks for, without assuming a layout:
  - the register file: 34 u64s (r0..r31, hi, lo) with r0 == 0, every value a sign-extended 32-bit number (games run
    the VR4300 in 32-bit mode) and sp a KSEG0 address inside RAM;
  - COP0: 32 u32s with PRId (reg 15) == 0x0B22 (the VR4300) and Count (reg 9) rising while the game runs;
  - the PC: u32 KSEG0 code addresses near the register file that change as the game runs (its place depends on the
    CPU mode: interpreter, cached interpreter or dynamic recompiler);
  - invalid_code[]: one byte per 4 KiB page of the 4 GiB address space, 1 until the page's code is compiled, so the
    unused low half (0x00000000-0x7FFFFFFF) is one run of 512 Ki 1-bytes, then RAM's pages (some 0).
Everything is reported as offsets from the core's first mapping, so a Deck Probe pins the layout for the next steps.
Native search only (bin/azahar-scan.so): Python is far too slow over the core's 64 MiB of statics.
NOT verified against real mupen64plus in the lab (no network to build it): the fixture is a model of it.
"""
from __future__ import annotations

import os
import struct
import time

import malory_rmg as rmg
from malory_mgba_direct import read_process

PRIDS = (0x00000B00, 0x00000B22)   # mupen64plus powers on with 0x0B00; real VR4300s read 0x0B22 (alpha.35)
CONFIG_LOW = 0xE463                # Config's low half as mupen64plus sets it (0x0006E463)
HOT_CP0 = 34 * 8                   # new_dynarec_hot_state: cp0_regs[32] straight after regs[32], hi, lo
BEFORE = 0x100                     # bytes before the registers shown (pcaddr and friends live there)
RISE_LO, RISE_HI = 0x1000, 0x8000  # u32s that keep rising, looked for in regs-0x1000 .. regs+0x8000 (alpha.36)
MARKERS = {'PRId 0x0B00': 0x00000B00, 'PRId 0x0B22': 0x00000B22, 'Config 0x0006E463': 0x0006E463,
           'Config 0x7006E463': 0x7006E463}
KUSEG_PAGES = 0x80000                 # invalid_code index of 0x80000000
RUN_MIN = 256 << 10
MAX_HITS = 64
SAMPLE_GAP = 0.05
PC_WINDOW = 0x4000                    # bytes searched for the PC on each side of the register file

_LIB = {}


def _lib():
    if 'lib' not in _LIB:
        _LIB['lib'] = None
        try:
            import ctypes
            lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'azahar-scan.so'))
            u64p = ctypes.POINTER(ctypes.c_uint64)
            lib.az_find_gprs.restype = ctypes.c_int64
            lib.az_find_gprs.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, u64p,
                                         ctypes.c_int64]
            lib.az_find_byte_runs.restype = ctypes.c_int64
            lib.az_find_byte_runs.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32,
                                              ctypes.c_uint64, u64p, ctypes.c_int64]
            _LIB['lib'], _LIB['ctypes'] = lib, ctypes
        except (OSError, AttributeError):
            pass
    if not _LIB['lib']:
        raise rmg.RmgError('Malory\'s native search (bin/azahar-scan.so) did not load. Reinstall the plugin.')
    return _LIB['lib'], _LIB['ctypes']


def _regions(rows):
    """The core's statics, adjacent mappings joined (a table can span the file-backed .data and the anonymous .bss)."""
    out = []
    for lo, hi in rmg.core_region(rows):
        if out and out[-1][1] == lo:
            out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return [(lo, hi) for lo, hi in out if hi - lo <= rmg.STATICS_MAX]


def _u64s(pid, address, count, read_fn):
    return struct.unpack(f'<{count}Q', read_fn(pid, address, 8 * count))


def _u32s(pid, address, count, read_fn):
    return struct.unpack(f'<{count}I', read_fn(pid, address, 4 * count))


def find_gprs(pid, rows, ram_size):
    lib, ctypes = _lib()
    out, places = (ctypes.c_uint64 * MAX_HITS)(), []
    for lo, hi in _regions(rows):
        n = lib.az_find_gprs(pid, lo, hi - lo, ram_size, out, MAX_HITS)
        places += [out[i] for i in range(min(max(n, 0), MAX_HITS))]
    return places


def find_cp0(pid, rows):
    """COP0 candidates (address of reg 0): PRId at reg 15 or mupen's Config at reg 16. Checked by the caller."""
    needles = {('prid', v): (struct.pack('<I', v), 4, 0) for v in PRIDS}
    needles[('config',)] = (struct.pack('<I', 0x0006E463), 4, 0)
    hits = rmg._search(read_process, pid, _regions(rows), needles)
    out = {h - 15 * 4 for k, v in hits.items() if k[0] == 'prid' for h in v}
    out |= {h - 16 * 4 for h in hits[('config',)]}
    return sorted(out)


def find_markers(pid, rows, near, core):
    """Every 4-aligned COP0 marker value in the core's statics: {label: (count, [offsets], [offsets from regs])}.
    Raw, unchecked (alpha.36: the Deck showed no COP0 with mupen's power-on values, so report what is there)."""
    needles = {(label,): (struct.pack('<I', v), 4, 0) for label, v in MARKERS.items()}
    hits = rmg._search(read_process, pid, _regions(rows), needles)
    out = {}
    for (label,), places in hits.items():
        close = sorted((p for p in places if near is not None and abs(p - near) < 0x10000), key=lambda p: abs(p - near))
        out[label] = (len(places), [p - core for p in places[:4]], [p - near for p in close[:4]])
    return out


INTERP_SPAN = 0x200          # pointers looked for in regs .. regs+0x200 (the cached interpreter's `pc`)
INTERP_FIELD = 0x40          # and N64 code addresses in the first 64 bytes of what they point to


def _interp_pc(pid, regs, inst, rows, read_fn, gap):
    """Cached interpreter (alpha.38): r4300's `struct precomp_instr *pc` sits after the registers; the structure it
    points to holds the N64 address of the instruction being run. Pointers into rw memory whose target has a KSEG0
    code address, reported with the field offset and whether it changes (two reads). Empty in the recompiler."""
    rw = rmg._merged_rows(rows, 1)
    out = []
    try:
        block = read_fn(pid, regs, 34 * 8 + INTERP_SPAN)
    except (OSError, rmg.DirectUnavailable):
        return out
    end = 0x80000000 + inst.size
    for off in range(34 * 8, len(block) - 7, 8):
        pointer = struct.unpack_from('<Q', block, off)[0]
        if not any(lo <= pointer < hi for lo, hi in rw):
            continue
        try:
            a = read_fn(pid, pointer, INTERP_FIELD)
        except (OSError, rmg.DirectUnavailable):
            continue
        for field in range(0, INTERP_FIELD - 3, 4):
            value = struct.unpack_from('<I', a, field)[0]
            if 0x80000000 <= value < end and not value & 3:
                out.append({'from_regs': off, 'field': field, 'value': value, 'pointer': pointer, 'changed': False})
    if out:
        time.sleep(gap)
        try:
            again = read_fn(pid, regs, 34 * 8 + INTERP_SPAN)
        except (OSError, rmg.DirectUnavailable):
            again = block
        for x in out:
            x['changed'] = struct.unpack_from('<Q', again, x['from_regs'])[0] != x['pointer']
        out.sort(key=lambda x: (not x['changed'], x['from_regs']))
    return out[:8]


def plausible_cp0(first, second):
    """COP0 as a running game leaves it: mupen's Config (low half 0xE463) and Count moving. PRId is not checked: the
    Deck's core (alpha.36 Probe) holds neither 0x0B00 nor 0x0B22 there, while Count (regs+0x134) rose ~5 M / 100 ms and
    Config (regs+0x150) read 0x7006E463."""
    return (second[16] & 0xFFFF) == CONFIG_LOW and second[9] != first[9]


def find_invalid_code(pid, rows):
    lib, ctypes = _lib()
    out, runs = (ctypes.c_uint64 * (2 * MAX_HITS))(), []
    for lo, hi in _regions(rows):
        n = lib.az_find_byte_runs(pid, lo, hi - lo, 1, RUN_MIN, out, MAX_HITS)
        runs += [(out[2 * i], out[2 * i + 1]) for i in range(min(max(n, 0), MAX_HITS))]
    return runs


SYMBOLS = ('g_dev', 'g_mem_base', 'g_rom', 'g_rom_size', 'invalid_code', 'g_rdram', 'CoreAddCheat', 'CoreCheatEnabled')


def core_library(pid, rows):
    """(path as RMG sees it, readable path, load base) of the mupen64plus core, or None."""
    for lo, _hi, _perms, name in sorted(rows):
        if any(c in os.path.basename(name) for c in rmg.CORE_NAMES):
            for path in (os.path.join(f'/proc/{pid}/root', name.lstrip('/')), name):
                if os.path.isfile(path):
                    return name, path, lo
            return name, None, lo
    return None


def elf_symbols(path, wanted=SYMBOLS):
    """{name: (value, size)} from the ELF's .symtab / .dynsym for these names (most builds strip .symtab, and the core's
    API version script hides g_dev from .dynsym, so this is often empty)."""
    found = {}
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return found
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        return found
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', data, 0x3A)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    for _name, kind, _flags, _addr, offset, size, link, _info, _align, entsize in sections:
        if kind not in (2, 11) or not entsize:                 # SHT_SYMTAB, SHT_DYNSYM
            continue
        strtab = sections[link]
        str_off, str_size = strtab[4], strtab[5]
        for at in range(offset, offset + size, entsize):
            st_name, _st_info, _st_other, _shndx, value, sym_size = struct.unpack_from('<IBBHQQ', data, at)
            end = data.find(b'\0', str_off + st_name, str_off + str_size)
            name = data[str_off + st_name:end].decode('latin-1')
            if name in wanted and value:
                found[name] = (value, sym_size)
    return found


def _signed(value):
    return value - (1 << 64) if value >> 63 else value


def _n64(value):
    return f'0x{value & 0xFFFFFFFF:08X}'


def recon(pid, inst, rows=None, read_fn=read_process, gap=SAMPLE_GAP):
    """Where the CPU state is, as found now. {'ms', 'core', 'gprs': [...], 'cp0': [...], 'pc': [...], 'invalid': [...]}"""
    started = time.monotonic()
    rows = rmg.maps(pid) if rows is None else rows
    regions = _regions(rows)
    if not regions:
        raise rmg.RmgError('the mupen64plus core is not loaded in RMG')
    library = core_library(pid, rows)
    core = library[2] if library else regions[0][0]             # offsets are from the library's load base
    symbols = elf_symbols(library[1]) if library and library[1] else {}
    ram_end = 0x80000000 + inst.size

    gprs = find_gprs(pid, rows, inst.size)
    cp0 = find_cp0(pid, rows) + [g + HOT_CP0 for g in gprs[:8]]
    first_regs = {g: _u64s(pid, g, 34, read_fn) for g in gprs}
    first_cp0 = {c: _u32s(pid, c, 32, read_fn) for c in cp0}
    live = gprs[0] if gprs else None
    rise = []
    if live is not None:
        lo = max(live - RISE_LO, regions[0][0])
        rise.append((lo, read_fn(pid, lo, live + RISE_HI - lo)))
    windows = {}
    for g in gprs[:8]:
        lo = max(g - PC_WINDOW, regions[0][0])
        windows[g] = (lo, read_fn(pid, lo, g + 34 * 8 + PC_WINDOW - lo))
    time.sleep(gap)
    middle = {g: read_fn(pid, lo, len(data)) for g, (lo, data) in windows.items()}
    if rise:
        rise.append((rise[0][0], read_fn(pid, rise[0][0], len(rise[0][1]))))
    time.sleep(gap)
    if rise:
        rise.append((rise[0][0], read_fn(pid, rise[0][0], len(rise[0][1]))))
    second_regs = {g: _u64s(pid, g, 34, read_fn) for g in gprs}
    second_cp0 = {c: _u32s(pid, c, 32, read_fn) for c in cp0}

    out_gprs = []
    for g in gprs:
        a, b = first_regs[g], second_regs[g]
        regs = [_signed(v) for v in b]
        out_gprs.append({'address': g, 'offset': g - core, 'sp': regs[29] & 0xFFFFFFFF, 'ra': regs[31] & 0xFFFFFFFF,
                         'changed': sum(x != y for x, y in zip(a, b)), 'regs': regs})
    out_gprs.sort(key=lambda r: -r['changed'])

    out_cp0 = []
    for c in dict.fromkeys(cp0):
        a, b = first_cp0[c], second_cp0[c]
        if not plausible_cp0(a, b):
            continue
        near = [g for g in gprs if g + HOT_CP0 == c]
        out_cp0.append({'address': c, 'offset': c - core, 'status': b[12], 'count_step': (b[9] - a[9]) & 0xFFFFFFFF,
                        'config': b[16], 'epc': b[14], 'prid': b[15], 'after_regs': bool(near)})
    out_cp0.sort(key=lambda r: (not r['after_regs'], -r['count_step']))

    pcs = []
    for g, (lo, before) in windows.items():
        after = read_fn(pid, lo, len(before))
        mid = middle[g]
        for off in range(0, len(after) - 3, 4):
            value = struct.unpack_from('<I', after, off)[0]
            if not 0x80000000 <= value < ram_end or value & 3:
                continue
            seen = {struct.unpack_from('<I', x, off)[0] for x in (before, mid, after)}
            place = lo + off
            if g <= place < g + 34 * 8 + 32 * 4:
                continue                                  # a register or COP0, not the PC
            pcs.append({'address': place, 'from_regs': place - g, 'offset': place - core, 'value': value,
                        'changed': len(seen) > 1, 'values': len(seen), 'regs': g})
    # The PC first: a changing code address just before the registers (new_dynarec keeps pcaddr there); a table of
    # changing addresses every 16 bytes after them is the dynarec's jump lookup, listed last.
    pcs.sort(key=lambda p: (not p['changed'], not -BEFORE <= p['from_regs'] < 0, abs(p['from_regs'])))

    # gprs were sorted by how many changed; use the one the windows were read around
    rising = []
    if len(rise) == 3:
        lo = rise[0][0]
        a, b, c = (x[1] for x in rise)
        for off in range(0, len(a) - 3, 4):
            x, y, z = (struct.unpack_from('<I', d, off)[0] for d in (a, b, c))
            if x < y < z and z - x < 0x40000000:
                rising.append({'from_regs': lo + off - live, 'step': z - x})
        rising.sort(key=lambda r: -r['step'])
    markers = find_markers(pid, rows, live, core)
    interp_pc = _interp_pc(pid, live, inst, rows, read_fn, gap) if live is not None else []

    invalid = []
    for start, length in find_invalid_code(pid, rows):
        if length < KUSEG_PAGES // 2:
            continue
        base = start if length >= KUSEG_PAGES else None
        entry = {'address': start, 'offset': start - core, 'run': length, 'base': base}
        if base is not None:
            pages = read_fn(pid, base + KUSEG_PAGES, inst.size >> 12)
            entry['compiled'] = pages.count(0)
            entry['pages'] = len(pages)
        invalid.append(entry)
    return {'ms': (time.monotonic() - started) * 1000, 'core': core, 'library': library[0] if library else '',
            'symbols': symbols, 'gprs': out_gprs[:6], 'cp0': out_cp0[:6],
            'pc': pcs[:8], 'before': [p for p in pcs if p['regs'] == (out_gprs[0]['address'] if out_gprs else None)
                                      and -BEFORE <= p['from_regs'] < 0],
            'invalid': invalid[:4], 'rising': rising[:8], 'markers': markers, 'interp_pc': interp_pc}


def probe_steps(pid, inst, rows):
    """Probe lines for the debugger recon: [(step, ok, detail)]."""
    try:
        found = recon(pid, inst, rows)
    except (rmg.RmgError, OSError, rmg.DirectUnavailable) as exc:
        return [('N64 CPU (debugger recon)', False, str(exc))]
    steps = [('N64 CPU (debugger recon)', True, f'{found["ms"]:.0f} ms · core = {found["library"] or "?"} at '
                                                f'0x{found["core"]:X}')]
    sym = dict(found['symbols'])
    api = {n: sym.pop(n) for n in ('CoreAddCheat', 'CoreCheatEnabled') if n in sym}
    steps.append(('Core symbols', bool(sym), ', '.join(f'{n} core+0x{v:X} ({s} bytes)' for n, (v, s) in sym.items())
                  or 'none (stripped): Malory finds everything by its shape'))
    steps.append(('Cheat engine API (live code edits)', len(api) == 2, ', '.join(f'{n} core+0x{v:X}' for n, (v, _s) in
                  api.items()) or 'CoreAddCheat / CoreCheatEnabled not exported by this core'))
    g = found['gprs']
    steps.append(('CPU registers (r0-r31, hi, lo)', bool(g), '; '.join(
        f'core+0x{r["offset"]:X} · sp {_n64(r["sp"])} · ra {_n64(r["ra"])} · {r["changed"]} changed'
        for r in g[:3]) or 'not found'))
    c = found['cp0']
    steps.append(('COP0', bool(c), '; '.join(
        (f'regs+0x{HOT_CP0:X}' if r['after_regs'] else f'core+0x{r["offset"]:X}') +
        f' · PRId 0x{r["prid"]:04X} · Status 0x{r["status"]:08X} · Count +{r["count_step"]} in '
        f'{2 * SAMPLE_GAP * 1000:.0f} ms · Config 0x{r["config"]:08X} · EPC {_n64(r["epc"])}' for r in c[:3])
        or 'not found (Config ..E463 + Count moving)'))
    b = found['before']
    steps.append(('Just before the registers', bool(b), '; '.join(
        f'regs{x["from_regs"]:+#x} {_n64(x["value"])}' + (f' changes ({x["values"]} values)' if x['changed'] else '')
        for x in b[:8]) or 'no N64 address there'))
    r = found['rising']
    steps.append(('Rising near the registers', bool(r), '; '.join(
        f'regs{x["from_regs"]:+#x} +{x["step"]}' for x in r[:6]) + f' (in {2 * SAMPLE_GAP * 1000:.0f} ms; COP0 Count '
        'rises ~4.7 million per 100 ms on real hardware)' if r else 'nothing rises within regs-0x1000..+0x8000'))
    m = found['markers']
    steps.append(('COP0 markers (raw)', any(n for n, _o, _r in m.values()), '; '.join(
        f'{label}: {n}x' + (f', nearest regs{rel[0]:+#x}' if rel else (f', core+0x{offs[0]:X}' if offs else ''))
        for label, (n, offs, rel) in m.items())))
    ip = found.get('interp_pc') or []
    steps.append(('Interpreter PC (pointer near the registers)', bool(ip), '; '.join(
        f'regs+0x{x["from_regs"]:X} → +0x{x["field"]:X} {_n64(x["value"])}' + (' changes' if x['changed'] else '')
        for x in ip[:4]) or 'none (normal in Dynamic Recompiler; try the Probe with RMG\'s Cached Interpreter)'))
    p = found['pc']
    steps.append(('PC (best guesses)', any(x['changed'] for x in p), '; '.join(
        f'regs{x["from_regs"]:+#x} {_n64(x["value"])}{" changes" if x["changed"] else ""}' for x in p[:4])
        or 'no code address near the registers'))
    t = [x for x in found['invalid'] if x['base'] is not None] or found['invalid'][:1]
    steps.append(('Code-change table (invalid_code)', any(x['base'] is not None for x in t), '; '.join(
        f'core+0x{x["offset"]:X} · run {x["run"] >> 10} KiB' +
        (f' · {x["compiled"]} of {x["pages"]} RAM pages compiled' if x['base'] is not None else '')
        for x in t[:3]) or 'not found (normal for the pure interpreter)'))
    return steps


# ------------------------------------------------------------------ the live CPU (debugger step 1, alpha.37)
# Layout pinned by the Deck Probes (alpha.34-36, RMG Flatpak core, dynamic recompiler): the live register file is the
# one whose COP0 (regs+0x110) has mupen's Config and a moving Count; the PC the recompiler last stopped at is the u32
# at regs-0x38. Everything is checked on each look, never assumed.
PC_AT = -0x38
GPR_NAMES = ('r0', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
             's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra')
COP0_SHOWN = ((12, 'Status'), (13, 'Cause'), (14, 'EPC'), (8, 'BadVAddr'), (9, 'Count'), (11, 'Compare'),
              (16, 'Config'), (30, 'ErrorEPC'))
_CPU = {}                    # (pid, started) -> regs address


class Cpu:
    def __init__(self, pid, regs, cp0, pc_at, how):
        self.pid, self.regs, self.cp0, self.pc_at, self.how = pid, regs, cp0, pc_at, how


def forget_cpu(pid=None):
    for key in [k for k in _CPU if pid is None or k[0] == pid]:
        _CPU.pop(key, None)


def _check(pid, regs, inst, read_fn, gap):
    """(cp0 ok, pc ok) for a register file at regs."""
    try:
        a = _u32s(pid, regs + HOT_CP0, 32, read_fn)
        time.sleep(gap)
        b = _u32s(pid, regs + HOT_CP0, 32, read_fn)
        pc = _u32s(pid, regs + PC_AT, 1, read_fn)[0]
    except (OSError, rmg.DirectUnavailable, struct.error):
        return False, False
    return plausible_cp0(a, b), 0x80000000 <= pc < 0x80000000 + inst.size and not pc & 3


def locate_cpu(pid, inst, rows=None, read_fn=read_process, gap=0.03):
    """The live CPU state, checked: cached place first, else the register file whose COP0 is live."""
    key = (pid, inst.started)
    cached = _CPU.get(key)
    if cached is not None:
        cp0_ok, pc_ok = _check(pid, cached, inst, read_fn, gap)
        if cp0_ok:
            return Cpu(pid, cached, cached + HOT_CP0, cached + PC_AT if pc_ok else None, 'remembered place')
        _CPU.pop(key, None)
    rows = rmg.maps(pid) if rows is None else rows
    if not _regions(rows):
        raise rmg.RmgError('The mupen64plus core is not loaded in RMG (start a game).')
    files = find_gprs(pid, rows, inst.size)[:16]
    for regs in files:
        cp0_ok, pc_ok = _check(pid, regs, inst, read_fn, gap)
        if cp0_ok:
            _CPU[key] = regs
            return Cpu(pid, regs, regs + HOT_CP0, regs + PC_AT if pc_ok else None, 'register file with a live COP0')
    # Interpreter modes (alpha.38): no recompiler COP0 next to the registers; the register file is the one that keeps
    # changing (interpreters write every register as they go). COP0 / PC places there come from the Probe.
    if files:
        first = {g: _u64s(pid, g, 34, read_fn) for g in files}
        time.sleep(gap)
        moving = sorted(((sum(a != b for a, b in zip(first[g], _u64s(pid, g, 34, read_fn))), g) for g in files),
                        reverse=True)
        if moving and moving[0][0] >= 3:
            return Cpu(pid, moving[0][1], None, None, 'register file that keeps changing (no recompiler COP0: '
                                                       'interpreter mode?)')
    raise rmg.RmgError('Malory could not find the N64 CPU in RMG\'s core (no register file with a running COP0). '
                       'Let the game run (not paused), then try again; if it still fails, send Debug › Probe RMG.')


def _value(v64):
    v64 &= (1 << 64) - 1
    if (v64 >> 31) in (0, 0x1FFFFFFFF):            # a sign-extended 32-bit value (32-bit mode): show 32 bits
        return f'0x{v64 & 0xFFFFFFFF:08X}'
    return f'0x{v64:016X}'


def registers(pid, inst, rows=None, read_fn=read_process):
    """{'registers': [[name, value]], 'pc', 'note'} as the core last saved them."""
    cpu = locate_cpu(pid, inst, rows, read_fn)
    regs = _u64s(pid, cpu.regs, 34, read_fn)
    cp0 = _u32s(pid, cpu.cp0, 32, read_fn) if cpu.cp0 else None
    pc = _u32s(pid, cpu.pc_at, 1, read_fn)[0] if cpu.pc_at else None
    out = [['pc', f'0x{pc:08X}' if pc is not None else '?']]
    out += [[name, _value(v)] for name, v in zip(GPR_NAMES, regs[:32])]
    out += [['hi', _value(regs[32])], ['lo', _value(regs[33])]]
    if cp0:
        out += [[name, f'0x{cp0[i]:08X}'] for i, name in COP0_SHOWN]
    return {'registers': out, 'pc': f'0x{pc:08X}' if pc is not None else '', 'how': cpu.how,
            'note': 'As RMG\'s recompiler last saved them: it stores the CPU when it stops for an interrupt (about '
                    'once a frame), so the PC is where the game was then, not the instruction running now.'}
