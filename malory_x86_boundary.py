"""Proven x86-64 instruction boundaries from a module's unwind tables. GPL-3.0-or-later.

A hardware watchpoint stops after the writing instruction, so Malory reads the bytes before the stop backwards. x86
code read backwards can decode two ways (48 89 03 is an 8-byte store; 89 03 one byte later is a 4-byte store to the
same address). The start of the function holding the stop is a boundary the compiler guarantees, so decoding forwards
from it proves which instruction ends at the stop (0.9.5-alpha.46, standalone QA finding 1).

Function starts come from the module the stop is in:
  * Windows PE32+ (games under Proton): the exception directory (.pdata), one RUNTIME_FUNCTION per function or
    function fragment, sorted by start;
  * Linux ELF: .eh_frame_hdr's sorted search table, plus the FDE's pc range.
Code outside a module (JIT code, shadPS4 guest code without tables) has no proof; the caller then reports ambiguity.
"""
from __future__ import annotations

import struct

MAX_FUNCTION = 256 * 1024          # forward decode limit from a function start


def _maps(pid):
    rows = []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as f:
        for line in f:
            p = line.split(None, 5)
            if len(p) < 5:
                continue
            a, b = (int(x, 16) for x in p[0].split('-'))
            rows.append((a, b, p[1], int(p[2], 16), p[5].strip() if len(p) > 5 else ''))
    return rows


class _Reader:
    def __init__(self, pid, read=None):
        self.pid = pid
        self._read = read
        self._fd = None

    def __call__(self, address, length):
        if self._read is not None:
            return self._read(address, length)
        import os
        if self._fd is None:
            self._fd = os.open(f'/proc/{self.pid}/mem', os.O_RDONLY)
        return os.pread(self._fd, length, address)

    def close(self):
        if self._fd is not None:
            import os
            os.close(self._fd)
            self._fd = None


def module_base(rows, rip):
    """(base, path) of the file mapping holding rip: the lowest mapping of the same file."""
    hit = next((r for r in rows if r[0] <= rip < r[1]), None)
    if hit is None or not hit[4].startswith('/'):
        return None, None
    return min(r[0] for r in rows if r[4] == hit[4]), hit[4]


def _pe_function(read, base, rip):
    head = read(base, 0x40)
    if head[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', head, 0x3C)[0]
    hdr = read(base + pe, 0x18 + 0xF0)
    if hdr[:4] != b'PE\0\0' or struct.unpack_from('<H', hdr, 0x18)[0] != 0x20B:      # PE32+ only
        return None
    opt = 0x18
    if struct.unpack_from('<I', hdr, opt + 108)[0] <= 3:                              # NumberOfRvaAndSizes
        return None
    rva, size = struct.unpack_from('<II', hdr, opt + 112 + 3 * 8)                    # IMAGE_DIRECTORY_ENTRY_EXCEPTION
    count = size // 12
    if not rva or not count:
        return None
    target = rip - base
    lo, hi = 0, count - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        begin, end, _unwind = struct.unpack('<III', read(base + rva + 12 * mid, 12))
        if target < begin:
            hi = mid - 1
        elif target >= end:
            lo = mid + 1
        else:
            return base + begin
    return None


def _encoded(read, at, enc, data_base=0):
    """(value, size) of a DWARF EH pointer. Supports the encodings compilers emit for x86-64."""
    fmt = enc & 0x0F
    size, code = {0x00: (8, '<Q'), 0x03: (4, '<I'), 0x04: (8, '<Q'), 0x0B: (4, '<i'), 0x0C: (8, '<q'),
                  0x02: (2, '<H'), 0x0A: (2, '<h')}.get(fmt, (None, None))
    if size is None:
        raise ValueError('unsupported pointer encoding')
    value = struct.unpack(code, read(at, size))[0]
    rel = enc & 0x70
    if rel == 0x10:
        value += at                    # pcrel
    elif rel == 0x30:
        value += data_base             # datarel
    elif rel not in (0x00,):
        raise ValueError('unsupported pointer application')
    return value & 0xFFFFFFFFFFFFFFFF, size


def _uleb(read, at):
    value = shift = 0
    while True:
        b = read(at, 1)[0]
        at += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, at


def _elf_function(read, base, rip):
    head = read(base, 64)
    if head[:4] != b'\x7fELF' or head[4] != 2:
        return None
    phoff, = struct.unpack_from('<Q', head, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', head, 0x36)
    loads, hdr_vaddr = [], None
    for i in range(min(phnum, 64)):
        ph = read(base + phoff + i * phentsize, 56)
        kind, _flags, _off, vaddr = struct.unpack_from('<IIQQ', ph)
        if kind == 1:
            loads.append(vaddr)
        elif kind == 0x6474E550:                       # PT_GNU_EH_FRAME
            hdr_vaddr = vaddr
    if hdr_vaddr is None or not loads:
        return None
    bias = base - (min(loads) & ~0xFFF)
    hdr = bias + hdr_vaddr
    version, ptr_enc, count_enc, table_enc = read(hdr, 4)
    if version != 1 or table_enc != 0x3B:              # datarel | sdata4: the sorted binary-search table
        return None
    _eh_frame, size = _encoded(read, hdr + 4, ptr_enc, hdr)
    count, csize = _encoded(read, hdr + 4 + size, count_enc, hdr)
    table = hdr + 4 + size + csize
    lo, hi, found = 0, count - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        start, fde = struct.unpack('<ii', read(table + 8 * mid, 8))
        if hdr + start <= rip:
            found, lo = (hdr + start, hdr + fde), mid + 1
        else:
            hi = mid - 1
    if found is None:
        return None
    start, fde = found
    # FDE: length, CIE pointer, pc_begin, pc_range (encoding from the CIE's 'R' augmentation)
    length, cie_delta = struct.unpack('<Ii', read(fde, 8))
    if length in (0, 0xFFFFFFFF):
        return None
    cie = fde + 4 - cie_delta
    at = cie + 9                                        # length(4) id(4) version(1)
    aug = b''
    while True:
        c = read(at, 1)
        at += 1
        if c == b'\0':
            break
        aug += c
    enc = 0x00
    if aug.startswith(b'z'):
        _, at = _uleb(read, at)                         # code alignment
        _, at = _uleb(read, at)                         # data alignment (sleb; only skipped)
        _, at = _uleb(read, at)                         # return register
        _, at = _uleb(read, at)                         # augmentation data length
        for c in aug[1:]:
            if c == ord('R'):
                enc = read(at, 1)[0]
                at += 1
            elif c == ord('P'):
                penc = read(at, 1)[0]
                _, n = _encoded(read, at + 1, penc & 0x0F)
                at += 1 + n
            elif c == ord('L'):
                at += 1
            elif c in (ord('S'), ord('B')):
                continue
            else:
                return None
    pc_begin, n = _encoded(read, fde + 8, enc)
    pc_range, _ = _encoded(read, fde + 8 + n, enc & 0x0F)
    if pc_begin != start or not start <= rip < start + pc_range:
        return None
    return start


def function_start(pid, rip, read=None, rows=None):
    """Start of the function (or PE function fragment) holding rip, from the module's tables; None if unknown."""
    reader = _Reader(pid, read)
    try:
        rows = rows if rows is not None else _maps(pid)
        base, _path = module_base(rows, rip)
        if base is None:
            return None
        for finder in (_pe_function, _elf_function):
            try:
                start = finder(reader, base, rip)
            except (OSError, ValueError, struct.error, IndexError):
                start = None
            if start is not None:
                return start
        return None
    finally:
        reader.close()


def instruction_ending_at(pid, rip, read=None, rows=None, decode=None):
    """Start of the instruction that ends exactly at rip, decoding forwards from the function start, or None."""
    start = function_start(pid, rip, read, rows)
    if start is None or not 0 < rip - start <= MAX_FUNCTION:
        return None
    reader = _Reader(pid, read)
    try:
        code = b''
        at = start
        while at < rip:                                  # read in 64 KiB steps up to rip (+15 for the last one)
            take = min(65536, rip + 15 - at)
            code += reader(at, take)
            at += take
    except OSError:
        return None
    finally:
        reader.close()
    if decode is None:
        import capstone as cs
        engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decode = lambda data, address: ((a, n) for a, n, _m, _o in engine.disasm_lite(data, address))
    pos = start
    for address, size in decode(code, start):
        if address != pos:
            return None
        if address + size == rip:
            return address
        if address + size > rip:
            return None                                  # rip is inside an instruction: not a boundary
        pos = address + size
    return None
