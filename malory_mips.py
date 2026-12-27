"""MIPS-I (PlayStation R3000A) disassembly, memory-access analysis and assembly helpers for Malory. GPL-3.0-or-later.

Capstone (the project's bundled copy) decodes the integer ISA; it does not know the PS1-specific RFE or the GTE (COP2)
command words, so those are decoded here. Everything else a debugger needs is also here and independent of Capstone:
which instructions touch memory, their effective address, the exact bytes touched (lwl/lwr/swl/swr), which register an
instruction writes, and branch-delay-slot marking.
"""
from __future__ import annotations

import re
import struct

from malory_azahar_gdb import AzaharDebugError, _arm64_assembler, _capstone

ABI = ('zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7',
       's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 'fp', 'ra')
COP0 = {3: 'BPC', 5: 'BDA', 6: 'JUMPDEST', 7: 'DCIC', 8: 'BadVaddr', 9: 'BDAM', 11: 'BPCM', 12: 'SR', 13: 'CAUSE',
        14: 'EPC', 15: 'PRID'}
# N64 VR4300 COP0 (0.9.4-alpha.37)
COP0_VR4300 = {0: 'Index', 1: 'Random', 2: 'EntryLo0', 3: 'EntryLo1', 4: 'Context', 5: 'PageMask', 6: 'Wired',
               8: 'BadVAddr', 9: 'Count', 10: 'EntryHi', 11: 'Compare', 12: 'Status', 13: 'Cause', 14: 'EPC',
               15: 'PRId', 16: 'Config', 17: 'LLAddr', 18: 'WatchLo', 19: 'WatchHi', 20: 'XContext', 26: 'PErr',
               27: 'CacheErr', 28: 'TagLo', 29: 'TagHi', 30: 'ErrorEPC'}
GTE_FUNCT = {0x01: 'rtps', 0x06: 'nclip', 0x0C: 'op', 0x10: 'dpcs', 0x11: 'intpl', 0x12: 'mvmva', 0x13: 'ncds',
             0x14: 'cdp', 0x16: 'ncdt', 0x1B: 'nccs', 0x1C: 'cc', 0x1E: 'ncs', 0x20: 'nct', 0x28: 'sqr',
             0x29: 'dcpl', 0x2A: 'dpct', 0x2D: 'avsz3', 0x2E: 'avsz4', 0x30: 'rtpt', 0x3D: 'gpf', 0x3E: 'gpl',
             0x3F: 'ncct'}
_BRANCH = re.compile(r'^(?:b|beq|bne|beqz|bnez|blez|bgtz|bltz|bgez|bltzal|bgezal|bal|j|jal|jr|jalr|bc0[ft]|bc2[ft]|'
                     r'beql|bnel|beqzl|bnezl|blezl|bgtzl|bltzl|bgezl|bltzall|bgezall|bc[012][ft]l?)$')
_TARGETED = re.compile(r'^(?:b|beq|bne|beqz|bnez|blez|bgtz|bltz|bgez|bltzal|bgezal|bal|j|jal|'
                       r'beql|bnel|beqzl|bnezl|blezl|bgtzl|bltzl|bgezl)$')
_LOAD_OPS = {32, 33, 34, 35, 36, 37, 38, 26, 27, 30, 39, 55}       # GPR loads (PS2/R5900: ldl ldr lq lwu ld)
_WIDTH = {32: 1, 36: 1, 40: 1, 33: 2, 37: 2, 41: 2, 35: 4, 43: 4, 50: 4, 58: 4, 34: 4, 38: 4, 42: 4, 46: 4,
          # R5900 (PS2) only; these opcodes are reserved on the PS1, so they never decode there
          26: 8, 27: 8, 30: 16, 31: 16, 39: 4, 44: 8, 45: 8, 49: 4, 54: 16, 55: 8, 57: 4, 62: 16, 63: 8,
          # VR4300 (N64) FPU doubles: ldc1 / sdc1 (alpha.39)
          53: 8, 61: 8}
_STORE_OPS = {40, 41, 42, 43, 46, 58, 31, 44, 45, 57, 62, 63, 61}
_PARTIAL = {34, 38, 42, 46, 26, 27, 44, 45}
_QUAD = {30, 31, 54, 62}


def _row(address, raw, mnemonic, operands, target=None, delay=False):
    text = f'{mnemonic} {operands}'.strip()
    return {'address': f'0x{address:08X}', 'bytes': raw.hex().upper(), 'size': 4, 'mnemonic': mnemonic,
            'operands': operands, 'text': text, 'target': target, 'delay': delay}


def _word_row(address, raw):
    word = int.from_bytes(raw, 'little')
    return _row(address, raw, '.word', f'0x{word:08X}')


def _custom(word):
    """(mnemonic, operands) for words Capstone cannot decode on a PS1, else None."""
    if word == 0x42000010:
        return 'rfe', ''
    op, rs = word >> 26, (word >> 21) & 31
    if op == 0x12:
        rt, rd = (word >> 16) & 31, (word >> 11) & 31
        if word & 0x02000000:                                  # GTE command
            name = GTE_FUNCT.get(word & 0x3F)
            if name is None:
                return None
            fields = [f'sf={(word >> 19) & 1}', f'lm={(word >> 10) & 1}']
            if name == 'mvmva':
                fields += [f'mx={(word >> 17) & 3}', f'v={(word >> 15) & 3}', f'cv={(word >> 13) & 3}']
            return name, ' '.join(fields)
        names = {0: ('mfc2', f'{ABI[rt]}, gte_d{rd}'), 2: ('cfc2', f'{ABI[rt]}, gte_c{rd}'),
                 4: ('mtc2', f'{ABI[rt]}, gte_d{rd}'), 6: ('ctc2', f'{ABI[rt]}, gte_c{rd}')}
        return names.get(rs)
    return None


def _clean(op_str):
    return op_str.replace('$', '')


def _cop0_names(mnemonic, op_str, names=None):
    names = COP0 if names is None else names
    if mnemonic in ('mfc0', 'mtc0', 'dmfc0', 'dmtc0'):
        parts = [p.strip() for p in op_str.split(',')]
        if len(parts) == 3 and parts[2] == '0':
            # Capstone shows the coprocessor register as a GPR alias: map it back to its number and PS1 name.
            alias = parts[1].lstrip('$')
            number = ABI.index(alias) if alias in ABI else None
            if number is not None:
                return f'{parts[0]}, {names.get(number, f"cop0_r{number}")}'
    return op_str


_EE_QUAD = {30: 'lq', 31: 'sq'}


def _ee_custom(word):
    """R5900 words Capstone gets wrong or does not know: lq/sq, lqc2/sqc2 and the MMI group (shown raw)."""
    op, rs, rt, imm = word >> 26, (word >> 21) & 31, (word >> 16) & 31, word & 0xFFFF
    signed = imm - 0x10000 if imm & 0x8000 else imm
    if op in _EE_QUAD:
        return _EE_QUAD[op], f'{ABI[rt]}, {signed}({ABI[rs]})'
    if op in (54, 62):
        return ('lqc2' if op == 54 else 'sqc2'), f'vf{rt}, {signed}({ABI[rs]})'
    if op == 28:
        return 'mmi', f'0x{word:08X}'
    return None


def decode_mips(data, address, ee=False, vr4300=False):
    """Decode little-endian MIPS words into UI rows (same shape as decode_arm, plus ``delay``).

    ee=True: PS2 Emotion Engine (MIPS III 64-bit integer ops + R5900 extensions).
    vr4300=True: N64 (MIPS III, 64-bit integer ops and FPU doubles; VR4300 COP0 names; alpha.37)."""
    cs, _ = _capstone()
    engine = cs.Cs(cs.CS_ARCH_MIPS, (cs.CS_MODE_MIPS64 if ee or vr4300 else cs.CS_MODE_MIPS32) +
                   cs.CS_MODE_LITTLE_ENDIAN)
    rows, at, in_delay = [], 0, False
    while at + 4 <= len(data):
        raw = bytes(data[at:at + 4])
        word = int.from_bytes(raw, 'little')
        pc = address + at
        custom = (None if vr4300 else
                  (_ee_custom(word) or (_custom(word) if word == 0x42000010 else None)) if ee else _custom(word))
        if custom:
            row = _row(pc, raw, custom[0], custom[1], None, in_delay)
        else:
            insn = next(engine.disasm(raw, pc, 1), None)
            if insn is None:
                row = _word_row(pc, raw)
                row['delay'] = in_delay
            else:
                ops = _clean(_cop0_names(insn.mnemonic, insn.op_str, COP0_VR4300 if vr4300 else None))
                target = None
                if _TARGETED.match(insn.mnemonic):
                    found = re.findall(r'0x[0-9a-fA-F]+', ops)
                    if found:
                        target = f'0x{int(found[-1], 16):08X}'
                row = _row(pc, raw, insn.mnemonic, ops, target, in_delay)
        rows.append(row)
        in_delay = bool(_BRANCH.match(row['mnemonic'])) and not in_delay
        at += 4
    return rows


# --------------------------------------------------------------- memory access analysis
def _fields(word):
    return word >> 26, (word >> 21) & 31, (word >> 16) & 31, word & 0xFFFF


def mem_access(word):
    """{'kind','width','base','imm','partial'} when ``word`` loads or stores memory, else None.

    COP2 loads/stores (lwc2/swc2) count; partial=True for lwl/lwr/swl/swr."""
    op, rs, rt, imm = _fields(word)
    if op not in _WIDTH:
        return None
    kind = 'store' if op in _STORE_OPS else 'load'
    return {'kind': kind, 'width': _WIDTH[op], 'base': rs, 'imm': imm - 0x10000 if imm & 0x8000 else imm,
            'partial': op in _PARTIAL, 'op': op}


def effective_address(word, regs):
    """Effective address of a load/store given regs {'r0'..'r31': int}; None when ``word`` is not one."""
    info = mem_access(word)
    if info is None:
        return None
    base = regs.get(f"r{info['base']}")
    if base is None:
        return None
    ea = (base + info['imm']) & 0xFFFFFFFF
    return ea & ~15 if info['op'] in _QUAD else ea            # lq/sq ignore the low four address bits


def touched_range(word, address):
    """(first, last_inclusive) bytes really touched by the access at ``address`` (little-endian PS1)."""
    info = mem_access(word)
    if info is None:
        return None
    if not info['partial']:
        return address, address + info['width'] - 1
    if info['width'] == 8:                        # ldl/ldr/sdl/sdr: some bytes of the aligned doubleword
        return address & ~7, (address & ~7) + 7
    aligned, k = address & ~3, address & 3
    if info['op'] in (34, 42):                    # lwl / swl: bytes from the aligned start up to the address
        return aligned, address
    return address, aligned + 3                   # lwr / swr: from the address to the end of the word


def written_regs(word):
    """General registers an instruction writes (for 'is the base register still intact' checks)."""
    op, rs, rt, imm = _fields(word)
    rd, funct = (word >> 11) & 31, word & 0x3F
    if op == 0:
        if funct in (8, 12, 13, 17, 19, 24, 25, 26, 27):
            return set()
        return {rd} - {0}
    if op in (3,):
        return {31}
    if op == 1:
        return {31} if rt in (16, 17) else set()
    if 8 <= op <= 15 or op in (24, 25) or op in _LOAD_OPS:
        return {rt} - {0}
    if op == 28:                                           # R5900 MMI: rd
        return {rd} - {0}
    if op in (0x10, 0x12) and rs in (0, 2):                # mfc0 / mfc2 / cfc2
        return {rt} - {0}
    return set()


def find_access(entries, pc, regs, mode, data_address, length):
    """Which instruction made the watched access?

    ``entries`` = [(address, word)] consecutive words that END just before ``pc``'s fetch (pc is the NEXT instruction,
    DuckStation reports it that way). The previous word is tried first (exact in the normal case); earlier words are
    candidates for delay-slot/branch situations and are reported with ``skid`` and unconfirmed unless their effective
    address, computed from registers the intervening instructions did not change, hits the watch.
    Returns {'address','word','kind','ea','confirmed','skid'} or None."""
    want = {'write': 'store', 'read': 'load'}.get(mode)
    lo, hi = data_address, data_address + length - 1
    clobbered, found = set(), []
    for skid, (address, word) in enumerate(reversed(entries)):
        info = mem_access(word)
        if info and (want is None or info['kind'] == want):
            ea = effective_address(word, regs) if info['base'] not in clobbered else None
            rng = touched_range(word, ea) if ea is not None else None
            hit = bool(rng) and rng[0] <= hi and lo <= rng[1]
            found.append({'address': address, 'word': word, 'kind': info['kind'], 'ea': ea,
                          'confirmed': hit, 'skid': skid})
            if hit:
                return found[-1]
        clobbered |= written_regs(word)
    unknown = [f for f in found if f['ea'] is None]
    return (unknown or found or [None])[0]


# --------------------------------------------------------------------------- assembler
_ABS = r'(0x[0-9a-fA-F]+|\d+)'
_REGEX = {name: re.compile(p, re.I) for name, p in {
    'rr': rf'^(beq|bne)\s+\$?(\w+)\s*,\s*\$?(\w+)\s*,\s*{_ABS}$',
    'r': rf'^(beqz|bnez|blez|bgtz|bltz|bgez)\s+\$?(\w+)\s*,\s*{_ABS}$',
    'b': rf'^b\s+{_ABS}$'}.items()}


def _reg(name):
    name = name.lower().lstrip('$')
    if name in ABI:
        return ABI.index(name)
    if name == 's8':
        return 30
    if re.fullmatch(r'r\d+|\d+', name) and 0 <= int(name.lstrip('r')) < 32:
        return int(name.lstrip('r'))
    raise AzaharDebugError(f'Unknown MIPS register "{name}"')


def _branch(op, rs, rt, target, address):
    offset = (target - (address + 4)) >> 2
    if target % 4 or not -0x8000 <= offset < 0x8000:
        raise AzaharDebugError('Branch target is not reachable (word aligned, within +/-128 KiB)')
    return struct.pack('<I', (op << 26) | (rs << 21) | (rt << 16) | (offset & 0xFFFF))


# ---------------------------------------------------------------------------- per-CPU instruction legality
# Keystone assembles for a generic MIPS32/MIPS64, so it happily encodes instructions the console's CPU does not have
# (movn on a PS1, mul on an N64). Every assembled word is checked against the target CPU by its encoding
# (0.9.5-alpha.46, standalone QA finding 5):
#   r3000    PlayStation (MIPS I, no FPU, COP2 = GTE)
#   ee       PlayStation 2 Emotion Engine (MIPS III without ll/sc/dmult/ddiv, MIPS IV movn/movz/pref, MMI, single FPU)
#   vr4300   Nintendo 64 (MIPS III, FPU single and double, no COP2)
#   allegrex PSP (MIPS II-ish + Allegrex extensions; single FPU; SPECIAL2 forms are not MIPS32's)
CPUS = ('r3000', 'ee', 'vr4300', 'allegrex')
_SPECIAL_I = {0x00, 0x02, 0x03, 0x04, 0x06, 0x07, 0x08, 0x09, 0x0C, 0x0D, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19,
              0x1A, 0x1B, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B}
_SPECIAL_TRAPS = {0x30, 0x31, 0x32, 0x33, 0x34, 0x36}
_SPECIAL_III = {0x14, 0x16, 0x17, 0x1C, 0x1D, 0x1E, 0x1F, 0x2C, 0x2D, 0x2E, 0x2F, 0x38, 0x3A, 0x3B, 0x3C, 0x3E, 0x3F}
_SPECIAL = {
    'r3000': _SPECIAL_I,
    'vr4300': _SPECIAL_I | {0x0F} | _SPECIAL_TRAPS | _SPECIAL_III,
    'ee': _SPECIAL_I | {0x0F, 0x0A, 0x0B, 0x28, 0x29} | _SPECIAL_TRAPS |
          (_SPECIAL_III - {0x1C, 0x1D, 0x1E, 0x1F}),
    'allegrex': _SPECIAL_I | {0x0F, 0x0A, 0x0B, 0x16, 0x17, 0x2C, 0x2D, 0x2E, 0x2F},
}
_REGIMM = {
    'r3000': {0x00, 0x01, 0x10, 0x11},
    'vr4300': {0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0E, 0x10, 0x11, 0x12, 0x13},
    'ee': {0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0E, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19},
    'allegrex': {0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12, 0x13},
}
_OPS_I = {0x02, 0x03} | set(range(0x04, 0x10)) | {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2A, 0x2B,
                                                  0x2E, 0x10}
_OPS = {
    'r3000': _OPS_I | {0x12, 0x32, 0x3A},                                         # COP2 = GTE, lwc2 / swc2
    'vr4300': _OPS_I | {0x11, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x27, 0x2C, 0x2D, 0x2F, 0x30, 0x31,
                        0x34, 0x35, 0x37, 0x38, 0x39, 0x3C, 0x3D, 0x3F},
    'ee': _OPS_I | {0x11, 0x12, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1E, 0x1F, 0x27, 0x2C, 0x2D, 0x2F,
                    0x31, 0x33, 0x36, 0x37, 0x39, 0x3E, 0x3F},
    'allegrex': _OPS_I | {0x11, 0x12, 0x14, 0x15, 0x16, 0x17, 0x1F, 0x2F, 0x30, 0x31, 0x38, 0x39},
}
_CPU_NAMES = {'r3000': 'the PlayStation CPU (R3000A, MIPS I)', 'ee': 'the PS2 Emotion Engine',
              'vr4300': 'the N64 CPU (VR4300, MIPS III)', 'allegrex': 'the PSP CPU (Allegrex)'}


def mips_legal(word, cpu):
    """True when the 32-bit instruction word exists on `cpu` (see CPUS)."""
    op = word >> 26
    if op == 0x00:
        funct, rs, sa = word & 0x3F, (word >> 21) & 0x1F, (word >> 6) & 0x1F
        if funct not in _SPECIAL[cpu]:
            return False
        if funct in (0x02, 0x06):                       # srl / srlv: rs / sa bit 0 selects rotr / rotrv (MIPS32r2)
            bit = rs if funct == 0x02 else sa
            return bit == 0 or (cpu == 'allegrex' and bit == 1)
        return True
    if op == 0x01:
        return (word >> 16) & 0x1F in _REGIMM[cpu]
    if op not in _OPS[cpu]:
        return False
    if op == 0x10:                                      # COP0
        rs, funct = (word >> 21) & 0x1F, word & 0x3F
        if rs & 0x10:                                   # CO: tlb* / rfe / eret / wait
            if funct == 0x10:
                return cpu == 'r3000'                   # rfe
            if funct == 0x18:
                return cpu != 'r3000'                   # eret
            return funct in (0x01, 0x02, 0x06, 0x08) and cpu != 'allegrex'
        return rs in (0, 4) or (rs in (1, 5) and cpu in ('vr4300', 'ee')) or (rs == 8 and cpu != 'allegrex')
    if op == 0x11:                                      # COP1
        fmt = (word >> 21) & 0x1F
        if cpu in ('ee', 'allegrex') and fmt in (0x01, 0x05, 0x11, 0x15):   # dmfc1 / dmtc1 / .d / .l
            return False
    return True


def _check_jump(word, text, address):
    """j / jal reach only their own 256 MiB region: refuse a target the encoding would silently change (finding 3)."""
    if word >> 26 not in (2, 3):
        return
    m = re.match(r'^\s*(?:jal|j)\s+(0x[0-9a-fA-F]+|\d+)\s*$', text, re.I)
    if not m:
        return
    target = int(m.group(1), 0)
    encoded = ((address + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
    if target % 4:
        raise AzaharDebugError(f'Jump target 0x{target:08X} is not word aligned')
    if target & 0xFFFFFFFF != encoded:
        raise AzaharDebugError(f'j / jal at 0x{address:08X} can only reach 0x{(address + 4) & 0xF0000000:08X}–'
                               f'0x{((address + 4) & 0xF0000000) | 0x0FFFFFFC:08X}; 0x{target:08X} is outside. '
                               'Use lui + jr for a far jump')


def check_words(data, cpu, text='', address=0):
    """Refuse any 4-byte little-endian word of `data` that `cpu` cannot run."""
    for i in range(0, len(data) - 3, 4):
        word = struct.unpack_from('<I', data, i)[0]
        if not mips_legal(word, cpu):
            raise AzaharDebugError(f'"{text}" assembles to an instruction {_CPU_NAMES[cpu]} does not have'
                                   if text else f'That instruction does not exist on {_CPU_NAMES[cpu]}')
        if i == 0 and text:
            _check_jump(word, text, address)


def assemble_mips(text, address, vr4300=False, cpu=None):
    """Assemble ONE instruction (4 bytes). Keystone's automatic delay-slot nop is removed; branches are encoded here
    because Keystone rejects absolute branch targets. vr4300=True: MIPS III (N64: ld/sd, dadd..., alpha.41).
    cpu: one of CPUS (default r3000, or vr4300 with vr4300=True); the result is checked against it."""
    cpu = cpu or ('vr4300' if vr4300 else 'r3000')
    data = _assemble_mips(text, address, vr4300)
    check_words(data, cpu, text.strip(), address)
    return data


def _assemble_mips(text, address, vr4300=False):
    text = text.strip().rstrip(';').strip()
    if ';' in text or '\n' in text:
        raise AzaharDebugError('Assemble one instruction at a time')
    m = _REGEX['rr'].match(text)
    if m:
        return _branch(4 if m.group(1).lower() == 'beq' else 5, _reg(m.group(2)), _reg(m.group(3)), int(m.group(4), 0), address)
    m = _REGEX['r'].match(text)
    if m:
        name, reg, target = m.group(1).lower(), _reg(m.group(2)), int(m.group(3), 0)
        if name in ('beqz', 'bnez'):
            return _branch(4 if name == 'beqz' else 5, reg, 0, target, address)
        if name in ('blez', 'bgtz'):
            return _branch(6 if name == 'blez' else 7, reg, 0, target, address)
        return _branch(1, reg, 0 if name == 'bltz' else 1, target, address)
    m = _REGEX['b'].match(text)
    if m:
        return _branch(4, 0, 0, int(m.group(1), 0), address)
    if text.lower() == 'rfe':
        return struct.pack('<I', 0x42000010)
    ks = _arm64_assembler()
    engine = ks.Ks(ks.KS_ARCH_MIPS, (ks.KS_MODE_MIPS64 if vr4300 else ks.KS_MODE_MIPS32) + ks.KS_MODE_LITTLE_ENDIAN)
    if vr4300:
        # Keystone's MIPS64 mode reads register names the n64-ABI way (t0 = $12); N64 code and Malory's
        # disassembly use the o32 names (t0 = $8), so every name is given to it as its number.
        cop0 = {name.lower(): number for number, name in COP0_VR4300.items()}
        if re.match(r'^\s*d?m[ft]c0\b', text, re.I):           # mtc0 t0, Status: the COP0 name as its number
            text = re.sub(r'(,\s*)([A-Za-z]\w*)\s*$', lambda m: m.group(1) + ('$' + str(cop0[m.group(2).lower()])
                          if m.group(2).lower() in cop0 else m.group(2)), text)
        source = re.sub(r'\$?\b(zero|at|v[01]|a[0-3]|t[0-9]|s[0-8]|k[01]|gp|sp|fp|ra)\b',
                        lambda m: '$' + str(_reg(m.group(1))), text)
        source = re.sub(r'(?<![\w$])f(\d{1,2})\b', r'$f\1', source)                 # FPU registers
    else:
        source = text if '$' in text else re.sub(r'\b(zero|at|[vatsk][0-9p]|gp|sp|fp|ra)\b', r'$\1', text)
    try:
        encoded, _ = engine.asm(source, address)
    except Exception as exc:  # keystone raises KsError
        raise AzaharDebugError(f'Cannot assemble "{text}": {exc}') from exc
    if encoded is None:                                         # Keystone reports some errors by returning None
        raise AzaharDebugError(f'Cannot assemble "{text}" for this CPU')
    data = bytes(encoded)
    if len(data) == 8 and data[4:] == bytes(4):
        data = data[:4]                                          # drop the delay-slot nop Keystone appends to jumps
    if len(data) != 4:
        raise AzaharDebugError('That needs more than one instruction; patch one instruction at a time')
    return data
