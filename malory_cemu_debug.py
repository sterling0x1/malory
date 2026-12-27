"""Wii U (Cemu) Debug: Watch (find what writes) and a PowerPC Code view. GPL-3.0-or-later.

No Cemu setting and nothing tied to one Cemu build. RegLatch puts an x86 hardware watchpoint on the host bytes of
the Wii U address (Cemu keeps Wii U address A at host base + A). A hit arrives with the host registers:

  * In code Cemu's recompiler generated, R13 holds the Wii U memory base and R15 its recompiler data, whose first
    member is the jump table from PPC address / 4 to the host entry of the compiled block that starts there
    (Cemu src/Cafe/HW/Espresso/Recompiler: REG_RESV_MEMBASE / REG_RESV_RECDATA, ppcRecompilerDirectJumpTable).
    Malory reads that table for the game's code area, takes the compiled block whose host entry is the closest
    one at or before the hit, and checks the PPC stores of that block: a store whose address (base register from
    the constants the block itself loads, else from the core's saved registers) covers the watched byte is the
    writer (verified). Without a computable address, stores of the right width are listed as candidates.
  * Anywhere else (Cemu's interpreter, or Cemu's own code doing work for the game, such as memcpy) the hit is
    shown as written by Cemu, with the host location.

Lab: Cemu 2.6 AppImage with a Wii U Virtual Console game (Pokémon Pinball: Ruby & Sapphire): writers named.
"""
from __future__ import annotations

import asyncio
import array
import bisect
import collections
import os
import re
import struct
import time

import malory_cemu as cemu

MAX_HITS = 200
SECONDS = 30
SITES_SHOWN = 32
CODE_LO, CODE_HI = 0x01800000, 0x10000000      # CODECAVE .. end of the recompiler's code area
TABLE_OFFSETS = (0, 0x20000000, -0x20000000)   # where the jump table sits from R15 (lab: Cemu 2.6 = +0x20000000)
BLOCK_LIMIT = 96                               # PPC instructions checked from a block entry
STORE_WIDTH = {'stb': 1, 'stbu': 1, 'stbx': 1, 'stbux': 1, 'sth': 2, 'sthu': 2, 'sthx': 2, 'sthux': 2,
               'sthbrx': 2, 'stw': 4, 'stwu': 4, 'stwx': 4, 'stwux': 4, 'stwbrx': 4, 'stwcx.': 4,
               'stfs': 4, 'stfsu': 4, 'stfsx': 4, 'stfsux': 4, 'stfiwx': 4, 'stfd': 8, 'stfdu': 8,
               'stfdx': 8, 'stfdux': 8, 'psq_st': 8, 'psq_stu': 8, 'psq_stx': 8, 'psq_stux': 8,
               'stmw': 4, 'stswi': 4, 'dcbz': 32, 'dcbz_l': 32}


def _md():
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_PPC, cs.CS_MODE_32 + cs.CS_MODE_BIG_ENDIAN + getattr(cs, 'CS_MODE_PS', 0))
    return md


_MD = None


def disassemble(code, address):
    """[(address, word, text)] for big-endian Espresso code; undecodable words as .word."""
    global _MD
    if _MD is None:
        _MD = _md()
    out = []
    for i in range(0, len(code) - 3, 4):
        word = code[i:i + 4]
        insn = next(_MD.disasm(word, address + i, 1), None)
        text = f'{insn.mnemonic} {insn.op_str}'.strip() if insn else f'.word 0x{int.from_bytes(word, "big"):08X}'
        out.append((address + i, int.from_bytes(word, 'big'), text))
    return out


def _reg(token):
    token = token.strip()
    m = re.fullmatch(r'r(\d+)', token)
    return int(m.group(1)) if m else None


def _imm(token):
    try:
        return int(token.strip(), 0)
    except ValueError:
        return None


def store_access(text, regs):
    """(address or None, width) for a PPC store, given known register values {n: value}; None if not a store."""
    mnemonic, _, ops = text.partition(' ')
    width = STORE_WIDTH.get(mnemonic)
    if width is None:
        return None
    parts = [p.strip() for p in ops.split(',')]
    if mnemonic in ('dcbz', 'dcbz_l'):
        a, b = (_reg(p) for p in parts[:2]) if len(parts) >= 2 else (None, None)
        base = 0 if a == 0 else regs.get(a)
        addr = None if base is None or b is None or regs.get(b) is None else (base + regs[b]) & ~31
        return addr & 0xFFFFFFFF if addr is not None else None, width
    if mnemonic == 'stmw':
        first = _reg(parts[0]) if parts else None
        width = 4 * (32 - first) if first is not None else 4
    m = re.fullmatch(r'(-?(?:0x)?[0-9a-fA-F]+)\((r\d+)\)', parts[1]) if len(parts) > 1 else None
    if m:                                   # d(rA)
        base_reg, disp = _reg(m.group(2)), _imm(m.group(1))
        base = 0 if base_reg == 0 and not mnemonic.endswith('u') else regs.get(base_reg)
        return ((base + disp) & 0xFFFFFFFF if base is not None and disp is not None else None), width
    if len(parts) >= 3:                     # rS, rA, rB (indexed)
        a, b = _reg(parts[1]), _reg(parts[2])
        base = 0 if a == 0 else regs.get(a)
        value = regs.get(b)
        return ((base + value) & 0xFFFFFFFF if base is not None and value is not None else None), width
    return None, width


def track(text, regs):
    """Constant tracking for the few instructions games use to build addresses (lis / addi / ori / mr / li)."""
    mnemonic, _, ops = text.partition(' ')
    parts = [p.strip() for p in ops.split(',')]
    dest = _reg(parts[0]) if parts else None
    if dest is None:
        return
    value = None
    if mnemonic == 'lis' and len(parts) == 2 and _imm(parts[1]) is not None:
        value = (_imm(parts[1]) << 16) & 0xFFFFFFFF
    elif mnemonic == 'li' and len(parts) == 2 and _imm(parts[1]) is not None:
        value = _imm(parts[1]) & 0xFFFFFFFF
    elif mnemonic in ('addi', 'addis') and len(parts) == 3:
        src, imm = _reg(parts[1]), _imm(parts[2])
        if src is not None and imm is not None and src in regs:
            value = (regs[src] + (imm << 16 if mnemonic == 'addis' else imm)) & 0xFFFFFFFF
    elif mnemonic == 'ori' and len(parts) == 3:
        src, imm = _reg(parts[1]), _imm(parts[2])
        if src is not None and imm is not None and src in regs:
            value = regs[src] | (imm & 0xFFFF)
    elif mnemonic == 'mr' and len(parts) == 2:
        src = _reg(parts[1])
        if src in regs:
            value = regs[src]
    if value is not None:
        regs[dest] = value
    else:
        regs.pop(dest, None)             # anything else overwrites the register with an unknown value


def block_writers(code_at, entry, end, watched, saved_regs):
    """Stores of the compiled block [entry, end) that cover `watched`.
    -> (verified: [(pc, text)], candidates: [(pc, text)])
    Registers the block itself loads (lis/addi/ori/li/mr) are trusted. The core's saved registers can be stale
    (the recompiler keeps live values in host registers), so a store whose address only they decide is checked
    with them and, when it does not fit, still kept as a candidate."""
    regs = dict(saved_regs)
    trusted = set()
    verified, candidates = [], []
    limit = min(end, entry + 4 * BLOCK_LIMIT) if end and end > entry else entry + 4 * BLOCK_LIMIT
    for pc, _word, text in disassemble(code_at(entry, limit - entry), entry):
        access = store_access(text, regs)
        if access is not None:
            address, width = access
            if address is not None and address <= watched < address + width:
                verified.append((pc, text))
            elif address is None or not _uses_only(text, trusted):
                candidates.append((pc, text))
        before = dict(regs)
        track(text, regs)
        for n in set(before) | set(regs):
            if regs.get(n) != before.get(n) or n not in regs:
                trusted.discard(n)
        dest = _dest(text)
        if dest is not None and dest in regs and regs.get(dest) != before.get(dest) or (
                dest is not None and text.split(' ')[0] in ('lis', 'li') and dest in regs):
            trusted.add(dest)
        mnemonic = text.split(' ')[0]
        if mnemonic in ('b', 'blr', 'bctr', 'rfi') or (mnemonic.startswith('b') and not end):
            break
    return verified, candidates


LOAD_WIDTH = {'lbz': 1, 'lbzu': 1, 'lbzx': 1, 'lbzux': 1, 'lhz': 2, 'lhzu': 2, 'lhzx': 2, 'lhzux': 2, 'lha': 2,
              'lhau': 2, 'lhax': 2, 'lhaux': 2, 'lhbrx': 2, 'lwz': 4, 'lwzu': 4, 'lwzx': 4, 'lwzux': 4, 'lwbrx': 4,
              'lwarx': 4, 'lfs': 4, 'lfsu': 4, 'lfsx': 4, 'lfsux': 4, 'lfd': 8, 'lfdu': 8, 'lfdx': 8, 'lfdux': 8,
              'psq_l': 8, 'psq_lu': 8, 'psq_lx': 8, 'psq_lux': 8, 'lmw': 4}
_X86 = None
_HOST_REG = {'r13': 'r13', 'rbp': 'rbp', 'rax': 'rax', 'rbx': 'rbx', 'rcx': 'rcx', 'rdx': 'rdx', 'rsi': 'rsi',
             'rdi': 'rdi', 'rsp': 'rsp', 'r8': 'r8', 'r9': 'r9', 'r10': 'r10', 'r11': 'r11', 'r12': 'r12',
             'r14': 'r14', 'r15': 'r15'}


def host_access(code, end, regs, host_lo, host_hi, membase='r13'):
    """The x86 instruction that ends at `end` (a data watch traps right after it) and touches [host_lo, host_hi).
    -> {'disp', 'size', 'write', 'text'} or None. Recompiled Wii U loads / stores are a single
    mov / movbe [membase + reg + d] whose d is the PowerPC instruction's own offset."""
    global _X86
    import capstone as cs
    from capstone import x86 as cx
    if _X86 is None:
        _X86 = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        _X86.detail = True
    for start in range(max(0, len(code) - 15), len(code)):
        insn = next(_X86.disasm(code[start:], end - len(code) + start, 1), None)
        if insn is None or insn.address + insn.size != end:
            continue
        for n, op in enumerate(insn.operands):
            if op.type != cx.X86_OP_MEM:
                continue
            base, index = insn.reg_name(op.mem.base) if op.mem.base else None, \
                insn.reg_name(op.mem.index) if op.mem.index else None
            if base == 'rip' and not index:                  # PCSX2 constant addresses: mov [rip + X]
                ea = insn.address + insn.size + op.mem.disp
                if not (ea < host_hi and ea + op.size > host_lo):
                    continue
                return {'disp': op.mem.disp, 'size': op.size, 'write': n == 0 and insn.mnemonic not in ('cmp', 'test'),
                        'text': f'{insn.mnemonic} {insn.op_str}', 'index': None, 'rip_relative': True, 'ea': ea}
            if (base and base not in _HOST_REG) or (index and index not in _HOST_REG):
                continue
            ea = op.mem.disp + (regs.get(base, 0) if base else 0) + (regs.get(index, 0) * op.mem.scale if index else 0)
            ea &= (1 << 64) - 1
            if not (ea < host_hi and ea + op.size > host_lo):
                continue
            write = n == 0 and insn.mnemonic not in ('cmp', 'test', 'push')
            index_value = regs.get(index) if index and index != membase else regs.get(base) if base and base != membase else None
            return {'disp': op.mem.disp, 'size': op.size, 'write': write, 'text': f'{insn.mnemonic} {insn.op_str}',
                    'index': index_value}
    return None


def host_order(code, start, end, access, membase='r13'):
    """How many host stores like `access` (same direction, offset, size, on the memory base) run from `start`
    before the one that ends at `end`, decoding forward from the block's first host instruction. None if the
    decode does not land exactly on `end`."""
    global _X86
    import capstone as cs
    from capstone import x86 as cx
    if _X86 is None:
        _X86 = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        _X86.detail = True
    count = 0
    for insn in _X86.disasm(code, start):
        if insn.address + insn.size == end:
            return count
        if insn.address + insn.size > end:
            return None
        for n, op in enumerate(insn.operands):
            on_base = op.type == cx.X86_OP_MEM and (insn.reg_name(op.mem.base) == membase or (
                membase == 'rbp' and op.mem.index and insn.reg_name(op.mem.index) == 'rbp' and op.mem.scale == 1))
            if (on_base and op.mem.disp == access['disp']
                    and op.size == access['size'] and (n == 0) == access['write']):
                count += 1
                break
    return None


def mem_form(text):
    """(kind 'store' / 'load', width, d or None for indexed forms) of a PowerPC memory instruction, else None."""
    mnemonic, _, ops = text.partition(' ')
    width, kind = STORE_WIDTH.get(mnemonic), 'store'
    if width is None:
        width, kind = LOAD_WIDTH.get(mnemonic), 'load'
    if width is None or mnemonic in ('dcbz', 'dcbz_l'):
        return None
    parts = [p.strip() for p in ops.split(',')]
    if mnemonic in ('stmw', 'lmw'):
        first = _reg(parts[0]) if parts else None
        width = 4 * (32 - first) if first is not None else 4
    m = re.fullmatch(r'(-?(?:0x)?[0-9a-fA-F]+)\((r\d+)\)', parts[1]) if len(parts) > 1 else None
    return kind, width, (_imm(m.group(1)) if m else None)


def exact_writers(code_at, lo, hi, access, watched_offset=0):
    """Wii U memory instructions in [lo, hi) that compile to `access` (the decoded host instruction):
    same direction, an offset d with 0 <= host d - d < width (a double is written as two words), host size
    <= width. Indexed forms only when the host offset is 0."""
    want = 'store' if access['write'] else 'load'
    out = []
    for pc, _word, text in disassemble(code_at(lo, hi - lo), lo):
        form = mem_form(text)
        if form is None or form[0] != want or access['size'] > form[1]:
            continue
        kind, width, d = form
        if d is None:
            if access['disp'] == 0:
                out.append((pc, text))
        elif 0 <= access['disp'] - d < width:
            out.append((pc, text))
    return out


def _dest(text):
    _, _, ops = text.partition(' ')
    return _reg(ops.split(',')[0]) if ops else None


def _uses_only(text, trusted):
    """True when every base / index register of this store is one the block itself set."""
    _, _, ops = text.partition(' ')
    used = [int(x) for x in re.findall(r'\(r(\d+)\)', ops)]
    parts = [p.strip() for p in ops.split(',')]
    if not used and len(parts) >= 3:
        used = [r for r in (_reg(parts[1]), _reg(parts[2])) if r is not None]
    return all(r == 0 or r in trusted for r in used)


class JitMap:
    """Host entry -> PPC address of Cemu's compiled blocks, read from the recompiler's jump table."""

    def __init__(self, pid, read):
        self.pid, self.read = pid, read
        self.table = None
        self.entries = []          # sorted [(host, ppc)]
        self.loaded = 0.0
        self.unvisited = None      # Cemu's "not compiled yet" stub (the most frequent table value)
        self.r15 = None

    def _exec_spans(self):
        spans = []
        with open(f'/proc/{self.pid}/maps') as stream:
            for line in stream:
                parts = line.split()
                if len(parts) >= 2 and 'x' in parts[1]:
                    a, b = (int(x, 16) for x in parts[0].split('-'))
                    spans.append((a, b))
        return spans

    def _rw_spans(self, lo, hi):
        out = []
        with open(f'/proc/{self.pid}/maps') as stream:
            for line in stream:
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith('rw'):
                    a, b = (int(x, 16) for x in parts[0].split('-'))
                    if b > lo and a < hi:
                        out.append((max(a, lo), min(b, hi)))
        return out

    def load(self, r15):
        exec_spans = self._exec_spans()
        executable = lambda v: any(a <= v < b for a, b in exec_spans)
        best = None
        known = self.table - self.r15 if self.table is not None and self.r15 is not None else None
        for offset in ((known,) if known is not None else ()) + tuple(o for o in TABLE_OFFSETS if o != known):
            table = r15 + offset
            lo, hi = table + CODE_LO * 2, table + CODE_HI * 2
            chunks = []
            for a, b in self._rw_spans(lo, hi):
                for at in range(a, b, 1 << 20):
                    try:
                        chunks.append((at, array.array('Q', self.read(self.pid, at, min(1 << 20, b - at)))))
                    except (OSError, ValueError):
                        continue
            if not chunks:
                continue
            # The unvisited / visited stubs fill most of the table: the most frequent values (counted in C)
            counts = collections.Counter()
            for _at, values in chunks:
                counts.update(values)
            common = counts.most_common(4)
            stubs = {v for v, n in common if n > 64} | {0}
            compiled = {v for v in counts if v not in stubs and executable(v)}
            if not compiled:
                continue
            entries = []
            for at, values in chunks:
                base_ppc = CODE_LO + (at - lo) // 2
                entries += [(v, base_ppc + 4 * i) for i, v in enumerate(values) if v in compiled]
            entries.sort()
            if best is None or len(entries) > len(best[1]):
                best = (table, entries, common[0][0])
            if len(entries) > 256:
                break
        if best is None:
            return False
        self.table, self.entries, self.unvisited = best
        self.r15 = r15
        self.loaded = time.monotonic()
        return True

    def load_from_threads(self, inst, stopper=None):
        """Reload the table. R15 (Cemu's ppcRecompilerInstanceData) comes from an earlier hit, else from Cemu's
        symbol table when its binary is readable, else from a Wii U core thread caught in compiled code."""
        if self.r15 is not None and self.load(self.r15):
            return True
        r15 = symbol_r15(self.pid, self.read)
        if r15 and self.load(r15):
            return True
        r15 = sample_r15(self.pid, inst.base, stopper)
        return bool(r15) and self.load(r15)

    def function_range(self, rip, entry):
        """The Wii U code range compiled around `rip`: entries of nearby host code clustered around `entry`."""
        lo = hi = entry
        i = bisect.bisect_right(self.entries, (rip, 1 << 64))
        for host, ppc in self.entries[max(0, i - 64):i + 8]:
            if abs(host - rip) <= 0x10000 and abs(ppc - entry) <= 0x2000:
                lo, hi = min(lo, ppc), max(hi, ppc)
        return lo, min(hi + 0x400, lo + 0x6000)

    def lookup(self, rip):
        """(ppc entry, next ppc entry or None) of the compiled block holding host address rip, or None."""
        k = bisect.bisect_right(self.entries, (rip, 1 << 64)) - 1
        if k < 0 or rip - self.entries[k][0] > 0x10000:
            return None
        nxt = self.entries[k + 1][1] if k + 1 < len(self.entries) else None
        entry = self.entries[k][1]
        return entry, (nxt if nxt and entry < nxt <= entry + 4 * BLOCK_LIMIT else None)


def _elf_symbol(path, name):
    """(value, is_pie) of a symbol in an ELF64's .symtab, or None. Reads only the section headers and tables."""
    with open(path, 'rb') as f:
        head = f.read(64)
        if head[:4] != b'\x7fELF' or head[4] != 2:
            return None
        e_type, = struct.unpack_from('<H', head, 16)
        shoff, = struct.unpack_from('<Q', head, 0x28)
        shentsize, shnum = struct.unpack_from('<HH', head, 0x3A)
        f.seek(shoff)
        table = f.read(shentsize * shnum)
        sections = [struct.unpack_from('<IIQQQQIIQQ', table, i * shentsize) for i in range(shnum)]
        for sec in sections:
            if sec[1] != 2:                     # SHT_SYMTAB
                continue
            strsec = sections[sec[6]]
            f.seek(strsec[4])
            strings = f.read(strsec[5])
            at = strings.find(b'\0' + name.encode() + b'\0')
            if at < 0:
                return None
            index = struct.pack('<I', at + 1)
            f.seek(sec[4])
            symbols = f.read(sec[5])
            k = symbols.find(index)
            while k >= 0 and k % 24:
                k = symbols.find(index, k + 1)
            if k < 0:
                return None
            value, = struct.unpack_from('<Q', symbols, k + 8)
            return value, e_type == 3
    return None


def tls_symbol_offset(pid):
    """Offset from the thread pointer of Cemu's thread-local ppcInterpreterCurrentInstance (x86-64 local-exec
    TLS: the executable's block ends at fs_base), from its symbol table; None when that is not readable."""
    try:
        found = _elf_symbol(f'/proc/{pid}/exe', 'ppcInterpreterCurrentInstance')
        if not found:
            return None
        with open(f'/proc/{pid}/exe', 'rb') as f:
            head = f.read(64)
            phoff, = struct.unpack_from('<Q', head, 0x20)
            phentsize, phnum = struct.unpack_from('<HH', head, 0x36)
            f.seek(phoff)
            table = f.read(phentsize * phnum)
        for i in range(phnum):
            p_type, = struct.unpack_from('<I', table, i * phentsize)
            if p_type == 7:                  # PT_TLS
                memsz, = struct.unpack_from('<Q', table, i * phentsize + 0x28)
                align, = struct.unpack_from('<Q', table, i * phentsize + 0x30)
                align = max(align, 1)
                return found[0] - ((memsz + align - 1) // align * align)
    except (OSError, struct.error):
        return None
    return None


def symbol_r15(pid, read):
    """The value of Cemu's ppcRecompilerInstanceData (what its compiled code keeps in R15), or None."""
    try:
        found = _elf_symbol(f'/proc/{pid}/exe', 'ppcRecompilerInstanceData')
        if not found:
            return None
        value, pie = found
        exe = os.readlink(f'/proc/{pid}/exe')
        base = 0
        if pie:
            with open(f'/proc/{pid}/maps') as stream:
                for line in stream:
                    parts = line.split(maxsplit=5)
                    if len(parts) == 6 and parts[5].strip() == exe and int(parts[2], 16) == 0:
                        base = int(parts[0].split('-')[0], 16)
                        break
            if not base:
                return None
        pointer, = struct.unpack('<Q', read(pid, base + value, 8))
        return pointer or None
    except (OSError, ValueError, struct.error, cemu.DirectUnavailable):
        return None


def core_threads(pid):
    """Thread ids of Cemu's Wii U cores (named OSSched[core=n] by Cemu's scheduler)."""
    found = []
    try:
        for tid in os.listdir(f'/proc/{pid}/task'):
            try:
                with open(f'/proc/{pid}/task/{tid}/comm', encoding='utf-8', errors='replace') as stream:
                    if stream.read().startswith('OSSched'):
                        found.append(int(tid))
            except OSError:
                continue
    except OSError:
        pass
    return found


def sample_r15(pid, base, stopper=None, seconds=3.0):
    """R15 of a Wii U core thread (OSSched[core=n]) caught inside compiled game code. Only those threads are paused,
    each for an instant."""
    from malory_cemu_code import _exec_spans
    from malory_rpcs3_live import AllStopped
    stopper = stopper or AllStopped
    spans = _exec_spans(pid)
    cores = core_threads(pid)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with (stopper(pid, cores) if cores else stopper(pid)) as stopped:
            for regs in stopped.regs.values():
                if regs[2] == base and any(a <= regs[16] < b for a, b in spans):
                    return regs[0]
        time.sleep(0.005)
    return None


class CemuDebug:
    """Async: watch_start / watch_hits / watch_stop / disassemble. RegLatch is shared through `lock`."""

    CODE_ACTIONS = ('registers', 'assemble', 'decode', 'live_apply', 'live_undo', 'live_undo_all', 'live_list',
                    'patch_list', 'patch_save', 'patch_toggle', 'patch_rename', 'patch_delete')
    PTRACE_ACTIONS = ('registers', 'live_apply', 'live_undo', 'live_undo_all', 'patch_save', 'patch_toggle',
                      'patch_delete')

    def __init__(self, service, bridge, lock=None, offload=None, settings_dir=None):
        from malory_cemu_code import CemuCode
        self.code = CemuCode(service, settings_dir)
        self.service, self.bridge = service, bridge
        self.lock = lock or asyncio.Lock()
        self.offload = offload or asyncio.to_thread
        self.state = None
        self.jit = None
        self._watch_lock = asyncio.Lock()

    async def _checked(self, action, args=None):
        reply = await self.bridge.request(action, args or {})
        if not reply.get('ok'):
            raise cemu.CemuError(str(reply.get('error') or action + ' failed'))
        return reply.get('result')

    async def request(self, action, args):
        args = args if isinstance(args, dict) else {}
        try:
            async with self._watch_lock:
                if action == 'start':
                    return {'ok': True, 'result': await self._start(args)}
                if action == 'hits':
                    return {'ok': True, 'result': await self._hits()}
                if action == 'stop':
                    return {'ok': True, 'result': await self._stop()}
                if action == 'disassemble':
                    return {'ok': True, 'result': await self.offload(self._disassemble, args)}
                if action == 'status':
                    status = await self.offload(self.code.status)
                    return {'ok': True, 'result': {**status, 'watch': self._view()['watch'] if self.state else None}}
                if action == 'probe':
                    return {'ok': True, 'result': await self.offload(self._probe)}
                if action in self.CODE_ACTIONS:
                    if action in self.PTRACE_ACTIONS and self.state and self.state.get('running'):
                        if action == 'registers':
                            raise cemu.CemuError('Stop the watch first (reading registers also pauses Cemu for an '
                                                 'instant). A watch hit shows its own registers in its details.')
                        await self._stop()            # the code change and the watch both need ptrace
                    if self.jit is not None and (self.code.jit is None or self.code.jit.pid == self.jit.pid):
                        self.code.jit = self.jit      # share the table found by the watch
                    result = await self.offload(getattr(self.code, action), args)
                    if self.code.jit is not None:
                        self.jit = self.code.jit
                    return {'ok': True, 'result': result}
        except (cemu.CemuError, cemu.DirectUnavailable, ValueError, OSError, RuntimeError, KeyError) as exc:
            return {'ok': False, 'error': str(exc)}
        except Exception as exc:                     # CodeError and friends
            if type(exc).__name__ in ('CodeError', 'LiveError', 'Rpcs3DebugError', 'Rpcs3Error'):
                return {'ok': False, 'error': str(exc)}
            raise
        return {'ok': False, 'error': 'Unsupported Wii U debug request'}

    def _probe(self):
        steps = []
        add = lambda name, ok, detail: steps.append({'step': name, 'ok': ok, 'detail': detail})
        try:
            inst = self.service.instance()
        except cemu.CemuError as exc:
            add('Cemu game', False, str(exc))
            return {'steps': steps}
        add('Cemu game', True, f'{inst.title or inst.serial} · PID {inst.pid} · Wii U memory at 0x{inst.base:X}')
        status = self.code.status()
        add('Patch checksum', bool(status['exe_hash']), f'{status["module"]} {status["exe_hash"]}' if status['exe_hash']
            else 'Not in Cemu\'s log yet (saving patches needs it)')
        add('Patch folder', bool(status['patch_folder']), status['patch_folder'] or 'Cemu\'s data folder not found')
        jit = self.jit if self.jit is not None and self.jit.pid == inst.pid else JitMap(inst.pid, self.service.read_fn)
        try:
            ok = jit.load_from_threads(inst)
        except Exception as exc:
            ok, jit.entries = False, []
            add('Compiled-code table', False, str(exc))
        else:
            add('Compiled-code table', ok, f'{len(jit.entries):,} compiled blocks at R15{jit.table - jit.r15:+#x}'
                if ok else 'Not found (no core was running compiled game code)')
        if ok:
            self.jit = jit
        return {'steps': steps}

    # ------------------------------------------------------------------ code
    def _disassemble(self, args):
        """Rows from the address (minus `before` instructions), as the PS3 / other code views expect."""
        inst = self.service.instance()
        address = self.service._guest(args.get('address')) & ~3
        count = max(1, min(96, int(args.get('count', 24))))
        before = max(0, min(48, int(args.get('before', 0))))
        start = max(0, address - 4 * before)
        try:
            data = self.service.read_fn(inst.pid, inst.base + start, 4 * (count + before))
        except (OSError, cemu.DirectUnavailable) as exc:
            raise cemu.CemuError(f'0x{start:08X} is not mapped in this game right now') from exc
        rows = []
        for pc, word, text in disassemble(data, start):
            mnemonic, _, op_str = text.partition(' ')
            row = {'address': f'0x{pc:08X}', 'bytes': f'{word:08X}', 'size': 4, 'text': text,
                   'mnemonic': mnemonic, 'op_str': op_str.strip()}
            target = re.search(r'(?:^|,\s*)(0x[0-9a-fA-F]+)$', row['op_str']) if mnemonic.startswith('b') else None
            if target:
                row['target'] = f'0x{int(target.group(1), 16):08X}'
            rows.append(row)
        return {'address': f'0x{address:08X}', 'rows': rows, 'region': cemu.region_name(address),
                'decoder': 'Capstone · PowerPC 32 big-endian + paired singles (Espresso)'}

    # ------------------------------------------------------------------ watch
    def _prepare(self, address, width, mode):
        inst = self.service.instance()
        guest = self.service._guest(address)
        if width not in (1, 2, 4, 8) or guest % width:
            raise ValueError('Watch 1, 2, 4 or 8 bytes at an address aligned to the size')
        before = self.service.read_fn(inst.pid, inst.base + guest, width)
        return {'pid': inst.pid, 'started': inst.started, 'base': inst.base, 'guest': guest, 'width': width,
                'mode': mode, 'host': inst.base + guest, 'before': before.hex().upper()}

    TLS_WINDOW = 0x400

    def _captures(self, target, width):
        """Read by RegLatch while the hit thread is still stopped (0.1.4-alpha.4 register captures):
        the watched value, the core state at RSP, a window of thread-local storage below the thread pointer
        (to learn where Cemu keeps its current-core pointer), and, once that is known, the core state it points
        to (for writes from Cemu's own code)."""
        from malory_cemu_code import HCPU_SIZE
        caps = [{'address': f'0x{target["host"]:X}', 'length': width},
                {'register': 'rsp', 'offset': 0, 'length': HCPU_SIZE},
                {'register': 'fs_base', 'offset': -self.TLS_WINDOW, 'length': self.TLS_WINDOW}]
        if getattr(self, '_tls_pid', None) != target['pid']:
            self._tls_pid, self._tls_offset, self._tls_guess = target['pid'], tls_symbol_offset(target['pid']), None
        if self._tls_offset is not None:
            caps.append({'register': 'fs_base', 'offset': self._tls_offset, 'deref': True, 'deref_offset': 0,
                         'length': HCPU_SIZE})
        return caps

    async def _start(self, args):
        width = args.get('length', 4)
        mode = 'access' if args.get('mode') == 'access' else 'write'
        if type(width) is not int:
            raise ValueError('Watch 1, 2, 4 or 8 bytes')
        target = await self.offload(self._prepare, args.get('address'), width, mode)
        async with self.lock:
            current = await self._checked('debug_state')
            attached = (current or {}).get('pid') or 0
            if attached and attached != target['pid']:
                raise cemu.CemuError('The debugger is busy with another process (another watch?). Stop it first.')
            if self.state and self.state.get('running'):
                await self._release(self.state)
                attached = 0
            if not attached:
                await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                await self._checked('debug_attach')
            history = []
            for attempt in (0, 1):
                try:
                    history = await self._checked('debug_events', {'brief': True}) or []
                    await self._checked('watch_set', {'slot': 0, 'address': f'0x{target["host"]:X}',
                                                      'length': width, 'mode': mode, 'max_hits': MAX_HITS,
                                                      'seconds': SECONDS,
                                                      'captures': self._captures(target, width)})
                    break
                except cemu.CemuError as exc:
                    # alpha.68: the previous watch ended and RegLatch let go in between: attach again once
                    if attempt == 0 and 'attach' in str(exc):
                        await self._checked('select', {'pid': target['pid'], 'starttime': target['started']})
                        await self._checked('debug_attach')
                        continue
                    await self.bridge.request('debug_detach', {})
                    raise
        if self.jit is None or self.jit.pid != target['pid']:
            self.jit = JitMap(target['pid'], self.service.read_fn)
        self.state = {**target, 'running': True, 'armed_at': time.monotonic(), 'sites': {}, 'order': [],
                      'hits': 0, 'last': target['before'], 'ended': '',
                      'seen': max((int(e.get('sequence') or 0) for e in history), default=0)}
        return self._view()

    async def _hits(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen']}) or []
                dbg = await self._checked('debug_state')
            await self.offload(self._take, events)
            if (dbg or {}).get('pid') != state['pid']:
                state['running'] = False
                state['ended'] = state['ended'] or 'The watch has ended.'
        return self._view()

    def _writer(self, regs):
        """The PPC writer for one hit (host registers) -> dict."""
        state = self.state
        rip, r13, r15 = regs.get('rip'), regs.get('r13'), regs.get('r15')
        if rip is None or r13 != state['base'] or r15 is None:
            return {'kind': 'cemu', **self._cemu_caller(regs)}
        jit = self.jit
        found = jit.lookup(rip) if jit.entries else None
        if found is None and time.monotonic() - jit.loaded > 1.0:
            jit.load(r15)                    # newly compiled code: read the table again (at most once a second)
            found = jit.lookup(rip)
        if found is None:
            return {'kind': 'compiled'}
        entry, end = found
        inst = self.service.instance()
        code_at = lambda at, n: self.service.read_fn(inst.pid, inst.base + at, n)
        saved = {}
        rsp = regs.get('rsp')                # REG_RESV_HCPU: the core's PPCInterpreter_t (gpr[] at +4)
        from malory_cemu_code import hcpu_registers, HCPU_SIZE
        caps = regs.get('_caps') or []
        hcpu = caps[1] if len(caps) > 1 and len(caps[1]) == HCPU_SIZE else None   # read at the hit
        if hcpu is None and rsp:
            try:
                hcpu = self.service.read_fn(inst.pid, rsp, HCPU_SIZE)
            except (OSError, cemu.DirectUnavailable):
                hcpu = None
        if hcpu:
            saved = {i: v for i, v in enumerate(struct.unpack_from('<32I', hcpu, 4))}
            self._learn_tls(regs, rsp)
        verified, candidates = block_writers(code_at, entry, end, state['guest'], saved)
        exact = []
        try:                                 # alpha.65: the host store itself names the PowerPC offset and size
            host = self.service.read_fn(inst.pid, rip - 15, 15)
            lo = inst.base + state['guest']
            access = host_access(host, rip, regs, lo, lo + state['width'])
        except (OSError, cemu.DirectUnavailable):
            access = None
        if access:
            region_lo, region_hi = jit.function_range(rip, entry)
            exact = exact_writers(code_at, region_lo, region_hi, access)
            if len(exact) > 1:               # several with the same offset: the one in the block the hit ran in
                stop = end if end and end > entry else entry + 4 * BLOCK_LIMIT
                in_block = [x for x in exact if entry <= x[0] < stop]
                checked = [x for x in exact if x in verified]
                if len(in_block) > 1:        # same offset twice in the block: Cemu keeps the stores in order
                    k = self._host_index(inst, jit, entry, rip, access)
                    if k is not None and k < len(in_block):
                        in_block = [sorted(in_block)[k]]
                exact = in_block if len(in_block) == 1 else (checked or in_block or exact)
        if not access:                       # no host evidence: never a ✓ from the (possibly stale) saved registers
            verified, candidates = [], verified + [c for c in candidates if c not in verified]
        elif len(exact) == 1:
            verified, candidates = exact, []
        elif exact:
            verified, candidates = [x for x in exact if x in verified], [x for x in exact if x not in verified]
        registers = None
        if hcpu:
            try:
                registers = hcpu_registers(hcpu, verified[0][0] if len(verified) == 1 else None)
            except struct.error:
                registers = None
        if registers and access and len(verified) == 1 and access.get('index') is not None:
            m = re.search(r'\((r\d+)\)', verified[0][1])     # d(rA): the host index register holds rA itself
            if m and m.group(1) != 'r0':
                value = access['index'] & 0xFFFFFFFF
                for row in registers:
                    if row[0] == m.group(1):
                        signed = value if value < 0x80000000 else value - (1 << 32)
                        row[1] = f'0x{value:08X} · {signed} (at the store)'
        return {'kind': 'compiled', 'block': entry, 'verified': verified[:1] if len(verified) == 1 else [],
                'candidates': candidates if len(verified) == 1 else verified + candidates,
                'registers': registers, 'host_text': access['text'] if access else ''}

    def _host_index(self, inst, jit, entry, rip, access):
        hosts = [h for h, p in jit.entries if p == entry and h <= rip]
        if not hosts or rip - max(hosts) > 0x10000:
            return None
        start = max(hosts)
        try:
            code = self.service.read_fn(inst.pid, start, rip - start)
        except (OSError, cemu.DirectUnavailable):
            return None
        return host_order(code, start, rip, access)

    # alpha.65: writes done by Cemu's own code (memcpy, file loads...) are named by the game code that called it.
    # The core's PPCInterpreter_t is Cemu's thread-local ppcInterpreterCurrentInstance; its offset from the
    # thread pointer (fs_base) is learnt at a compiled-code hit, where RSP is that same PPCInterpreter_t.
    def _learn_tls(self, regs, hcpu):
        if getattr(self, '_tls_offset', None) is not None:
            return
        caps = regs.get('_caps') or []
        block = caps[2] if len(caps) > 2 and len(caps[2]) == self.TLS_WINDOW else b''
        if not block:
            return
        hits = {i - self.TLS_WINDOW for i in range(0, len(block) - 7, 8) if struct.unpack_from('<Q', block, i)[0] == hcpu}
        known = getattr(self, '_tls_guess', None)
        guess = hits if known is None else known & hits
        self._tls_guess = guess
        if len(guess) == 1 and known is not None:
            self._tls_offset = next(iter(guess))

    def _cemu_caller(self, regs):
        """For a write from Cemu's own code: the game instruction that called it, from the core state that the
        thread-local current-core pointer named at the hit."""
        from malory_cemu_code import HCPU_SIZE
        caps = regs.get('_caps') or []
        core = caps[3] if len(caps) > 3 and len(caps[3]) == HCPU_SIZE else None
        offset = getattr(self, '_tls_offset', None)
        guesses = sorted(getattr(self, '_tls_guess', None) or ())
        if offset is None and len(guesses) == 1:
            offset = guesses[0]
        pid = self.state['pid']
        if core is None and offset is not None and len(caps) > 2 and len(caps[2]) == self.TLS_WINDOW \
                and -self.TLS_WINDOW <= offset < 0:
            pointer, = struct.unpack_from('<Q', caps[2], offset + self.TLS_WINDOW)
            try:                             # the pointer is from the hit; its contents are read a moment later
                core = self.service.read_fn(pid, pointer, HCPU_SIZE)
            except (OSError, cemu.DirectUnavailable):
                core = None
        if not core:
            return {}
        ip, = struct.unpack_from('<I', core, 0)
        lr, = struct.unpack_from('<I', core, 0x2B8)
        if not (CODE_LO <= lr < CODE_HI):
            return {}
        try:
            inst = self.service.instance()
            text = disassemble(self.service.read_fn(pid, inst.base + lr - 4, 4), lr - 4)[0][2]
        except (OSError, IndexError, cemu.DirectUnavailable, cemu.CemuError):
            text = ''
        return {'caller': lr - 4, 'caller_text': text, 'hle': ip}

    def _take(self, events):
        state = self.state
        for e in events:
            if not isinstance(e, dict):
                continue
            seq = int(e.get('sequence') or 0)
            if seq <= state['seen']:
                continue
            state['seen'] = seq
            kind = e.get('kind')
            if kind == 'trace_auto_stop':
                state['running'] = False
                details = str(e.get('details') or '')
                state['ended'] = (f'Stopped after {MAX_HITS} hits (to keep the game smooth). Start again for more.'
                                  if f'Captured {MAX_HITS}' in details else
                                  f'Stopped after {SECONDS} s.' if 'expired' in details else details)
                continue
            if kind in ('exited', 'detached'):
                state['running'] = False
                state['ended'] = state['ended'] or 'Cemu exited or the debugger let go.'
                continue
            if kind != 'watchpoint':
                continue
            try:                                     # alpha.69: only this watch's hits (a previous watch's late
                at = int(str(e.get('address') or ''), 16)   # events once leaked in and named its writer)
            except ValueError:
                at = None
            if at is not None and at not in ({state['host']}):
                continue
            try:
                regs = {str(k).lower(): int(str(v), 16) for k, v in (e.get('registers') or {}).items()
                        if str(v).lower().startswith('0x')}
            except ValueError:
                regs = {}
            rip = regs.get('rip', 0)
            key = rip
            writer = None
            captures = [bytes.fromhex(x) if isinstance(x, str) and x else b'' for x in (e.get('captures') or [])]
            regs['_caps'] = captures
            if regs.get('r13') != state['base']:          # Cemu's own code: one row per calling game code
                writer = self._writer(regs)
                key = (rip, writer.get('caller'))
            site = state['sites'].get(key)
            previous_writer = site['writer'] if site else None
            if site is None:
                writer = writer or self._writer(regs)
                site = state['sites'][key] = {'rip': rip, 'count': 0, 'writer': writer, 'tries': 1,
                                              'module': e.get('module') or ''}
                state['order'].append(key)
            elif (site['tries'] < 4 and site['writer'].get('kind') == 'compiled'
                  and not site['writer'].get('verified')):
                site['tries'] += 1                          # e.g. the block was compiled after the first hit
                retry = self._writer(regs)
                if retry.get('verified') or len(retry.get('candidates') or ()) > len(site['writer'].get('candidates') or ()):
                    site['writer'] = retry
            site['count'] += 1
            # Store the value pair and register snapshot from the same event. The
            # expensive JIT lookup can be reused without relabelling old registers.
            caps = regs.get('_caps') or []
            raw = caps[0] if caps and len(caps[0]) == state['width'] else None
            value = raw.hex().upper() if raw else None
            if previous_writer is not site['writer']:
                site['sample_hit'] = site['count']
                site['before'] = None if state.get('sample_missing') else state['last']
                site['after'] = value
            state['sample_missing'] = value is None
            if value is not None:
                state['last'] = value
            state['hits'] += 1

    def _view(self):
        state = self.state
        sites = []
        for key in state['order'][:SITES_SHOWN]:
            s = state['sites'][key]
            w, rip = s['writer'], s['rip']
            row = {'id': f'0x{rip:X}' + (f'-{w["caller"]:X}' if w.get('caller') else ''), 'count': s['count'],
                   'host': f'0x{rip:X}', 'module': s['module']}
            row.update(sample_hit=s.get('sample_hit'), before=s.get('before'), after=s.get('after'))
            if len(w.get('verified') or []) > 1:
                row.update(pc='', instruction='', verified=False,
                           candidates=[{'pc': f'0x{pc:08X}', 'text': text} for pc, text in w['verified'][:8]],
                           note='Multiple instructions match this access.')
            elif w.get('verified'):
                pc, text = w['verified'][0]
                row.update({'pc': f'0x{pc:08X}', 'instruction': text, 'verified': True,
                            'note': '' if len(w['verified']) == 1 else f'{len(w["verified"])} stores here fit'})
            elif w.get('candidates'):
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'candidates': [{'pc': f'0x{pc:08X}', 'text': text} for pc, text in w['candidates'][:8]],
                            'note': 'One of these stores (their address could not be worked out here)'})
            elif w.get('kind') == 'cemu' and w.get('caller'):
                row.update(pc='', instruction='', verified=False,
                           candidates=[{'pc': f'0x{w["caller"]:08X}', 'text': w.get('caller_text') or 'call'}],
                           note='Cemu system function. The caller is known, the accessing instruction is unresolved.')
            elif w.get('kind') == 'cemu':
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'note': 'Written by Cemu itself (a system function such as memcpy, or its interpreter). '
                                    'Once a game-code hit has been seen, these name the game code that called it.'})
            else:
                row.update({'pc': '', 'instruction': '', 'verified': False,
                            'note': ('No store in the compiled block at 0x%08X could be matched' % w['block'])
                                    if w.get('block') is not None else 'Compiled game code (block not found yet)'})
            if w.get('block') is not None:
                row['block'] = f'0x{w["block"]:08X}'
            if w.get('registers'):
                row['registers'] = w['registers']
            if w.get('host_text'):
                row['host_text'] = w['host_text']
            sites.append(row)
        return {'watch': {'address': f'0x{state["guest"]:08X}', 'length': state['width'], 'mode': state['mode'],
                          'hits': state['hits'], 'running': state['running'],
                          'elapsed': int(time.monotonic() - state['armed_at']), 'ended': state['ended'],
                          'value': '0x' + state['last'], 'start_value': '0x' + state['before'], 'sites': sites,
                          'dropped': max(0, len(state['order']) - SITES_SHOWN),
                          'max_hits': MAX_HITS, 'seconds': SECONDS}}

    async def _release(self, state):
        current = await self.bridge.request('debug_state', {})
        if ((current.get('result') or {}).get('pid') if current.get('ok') else None) == state['pid']:
            await self.bridge.request('watch_remove', {'slot': 0})
            await self.bridge.request('debug_detach', {})
        state['running'] = False

    async def _stop(self):
        state = self.state
        if not state:
            return {'watch': None}
        if state['running']:
            async with self.lock:
                events = await self._checked('debug_events', {'since': state['seen']}) or []
                await self.offload(self._take, events)
                await self._release(state)
        state['ended'] = state['ended'] or 'Stopped.'
        return self._view()

    async def close(self):
        async with self._watch_lock:
            try:
                await self.offload(self.code.undo_everything)
            except Exception:
                pass
            if self.state and self.state.get('running'):
                try:
                    async with self.lock:
                        await self._release(self.state)
                except (cemu.CemuError, OSError, RuntimeError):
                    pass
