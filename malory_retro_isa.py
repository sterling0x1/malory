"""Disassemblers and same-span assemblers for the RetroArch wave-1 CPUs (0.9.5-alpha.42).

CPUs: 6502 (NES), 65C816 (SNES), SM83 (Game Boy), Z80 (Master System / Game Gear), 68000 (Mega Drive),
ARM7TDMI ARM + Thumb (GBA).

Decoding: the NES table (malory_nes_asm), Malory's own tables for 65C816 / SM83 / Z80, Capstone for 68000 and ARM.

Assembling never trusts a hand-written encoder. For the table CPUs and the 68000 every instruction form is listed
once as a template (fixed bytes + operand bytes). A typed instruction is matched against the template whose
decoded text has the same shape, its operands are encoded every plausible way, and a candidate is accepted only
when decoding it gives back exactly the typed instruction. ARM / Thumb go through Keystone and the result is
checked the same way with Capstone. So whatever Malory writes always disassembles to what was typed.
"""
from __future__ import annotations

import functools
import itertools
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'vendor'))

import malory_nes_asm  # noqa: E402

CPUS = ('6502', '65816', 'sm83', 'z80', '68000', 'arm', 'thumb', 'arm9', 'thumb9', 'mips', 'allegrex', 'r3000', 'sh4', 'sh2')
NOP = {'6502': b'\xEA', '65816': b'\xEA', 'sm83': b'\x00', 'z80': b'\x00', '68000': b'\x4E\x71',
       'arm': b'\x00\x00\xA0\xE1', 'thumb': b'\xC0\x46',
       'arm9': b'\x00\x00\xA0\xE1', 'thumb9': b'\xC0\x46', 'mips': b'\x00\x00\x00\x00', 'allegrex': b'\x00\x00\x00\x00', 'r3000': b'\x00\x00\x00\x00', 'sh4': b'\x09\x00',
       'sh2': b'\x00\x09'}
ALIGN = {'68000': 2, 'arm': 4, 'thumb': 2, 'arm9': 4, 'thumb9': 2, 'mips': 4, 'allegrex': 4, 'r3000': 4, 'sh4': 2, 'sh2': 2}
BIG_ENDIAN = {'68000', 'mips', 'sh2'}
# Capstone's SH-2 mode also decodes SH-2A additions; the Saturn's SH7604 has none of them (alpha.56)
SH2A_ONLY = ('movmu', 'movml', 'movrt', 'movu', 'nott', 'clips', 'clipu', 'divs', 'divu', 'resbank', 'ldbank',
             'stbank', 'bclr', 'bset', 'bst', 'bld', 'band', 'bor', 'bxor', 'bandnot', 'bornot', 'bldnot', 'movi20',
             'mulr', 'rts/n', 'jsr/n', 'rtv/n')


class IsaError(ValueError):
    pass


# ---------------------------------------------------------------------------------------------------------------
# 65C816

_816_NAMES = """
BRK ORA COP ORA TSB ORA ASL ORA PHP ORA ASL PHD TSB ORA ASL ORA
BPL ORA ORA ORA TRB ORA ASL ORA CLC ORA INC TCS TRB ORA ASL ORA
JSR AND JSL AND BIT AND ROL AND PLP AND ROL PLD BIT AND ROL AND
BMI AND AND AND BIT AND ROL AND SEC AND DEC TSC BIT AND ROL AND
RTI EOR WDM EOR MVP EOR LSR EOR PHA EOR LSR PHK JMP EOR LSR EOR
BVC EOR EOR EOR MVN EOR LSR EOR CLI EOR PHY TCD JML EOR LSR EOR
RTS ADC PER ADC STZ ADC ROR ADC PLA ADC ROR RTL JMP ADC ROR ADC
BVS ADC ADC ADC STZ ADC ROR ADC SEI ADC PLY TDC JMP ADC ROR ADC
BRA STA BRL STA STY STA STX STA DEY BIT TXA PHB STY STA STX STA
BCC STA STA STA STY STA STX STA TYA STA TXS TXY STZ STA STZ STA
LDY LDA LDX LDA LDY LDA LDX LDA TAY LDA TAX PLB LDY LDA LDX LDA
BCS LDA LDA LDA LDY LDA LDX LDA CLV LDA TSX TYX LDY LDA LDX LDA
CPY CMP REP CMP CPY CMP DEC CMP INY CMP DEX WAI CPY CMP DEC CMP
BNE CMP CMP CMP PEI CMP DEC CMP CLD CMP PHX STP JML CMP DEC CMP
CPX SBC SEP SBC CPX SBC INC SBC INX SBC NOP XBA CPX SBC INC SBC
BEQ SBC SBC SBC PEA SBC INC SBC SED SBC PLX XCE JSR SBC INC SBC
""".split()
_816_MODES = """
#8 dx #8 ds d d d [d] i #M A i a a a al
r dy (d) dsy d dX dX [d]y i aY A i a aX aX alX
a dx al ds d d d [d] i #M A i a a a al
r dy (d) dsy dX dX dX [d]y i aY A i aX aX aX alX
i dx #8 ds mv d d [d] i #M A i a a a al
r dy (d) dsy mv dX dX [d]y i aY i i al aX aX alX
i dx rl ds d d d [d] i #M A i (a) a a al
r dy (d) dsy dX dX dX [d]y i aY i i (aX) aX aX alX
r dx rl ds d d d [d] i #M i i a a a al
r dy (d) dsy dX dX dY [d]y i aY i i a aX aX alX
#X dx #X ds d d d [d] i #M i i a a a al
r dy (d) dsy dX dX dY [d]y i aY i i aX aX aY alX
#X dx #8 ds d d d [d] i #M i i a a a al
r dy (d) dsy (d) dX dX [d]y i aY i i [a] aX aX alX
#X dx #8 ds d d d [d] i #M i i a a a al
r dy (d) dsy a dX dX [d]y i aY i i (aX) aX aX alX
""".split()
_816_FORMAT = {
    'i': '', 'A': 'A', '#8': '#${:02X}', 'd': '${:02X}', 'dX': '${:02X},X', 'dY': '${:02X},Y',
    '(d)': '(${:02X})', 'dx': '(${:02X},X)', 'dy': '(${:02X}),Y', '[d]': '[${:02X}]', '[d]y': '[${:02X}],Y',
    'ds': '${:02X},S', 'dsy': '(${:02X},S),Y', 'a': '${:04X}', 'aX': '${:04X},X', 'aY': '${:04X},Y',
    '(a)': '(${:04X})', '(aX)': '(${:04X},X)', '[a]': '[${:04X}]', 'al': '${:06X}', 'alX': '${:06X},X',
}


def _816_length(mode, m16, x16):
    if mode in ('i', 'A'):
        return 1
    if mode == '#M':
        return 3 if m16 else 2
    if mode == '#X':
        return 3 if x16 else 2
    if mode in ('a', 'aX', 'aY', '(a)', '(aX)', '[a]', 'rl', 'mv'):
        return 3
    if mode in ('al', 'alX'):
        return 4
    return 2


def _decode_65816(data, address, m16=False, x16=False):
    opcode = data[0]
    name, mode = _816_NAMES[opcode], _816_MODES[opcode]
    size = _816_length(mode, m16, x16)
    if len(data) < size:
        return None
    value = int.from_bytes(data[1:size], 'little')
    bank = address & 0xFF0000
    if mode in ('#M', '#X'):
        text = f'#${value:0{2 * (size - 1)}X}'
    elif mode == 'r':
        text = f'${bank | ((address + 2 + (value - 256 if value & 0x80 else value)) & 0xFFFF):06X}'
    elif mode == 'rl':
        text = f'${bank | ((address + 3 + (value - 65536 if value & 0x8000 else value)) & 0xFFFF):06X}'
    elif mode == 'mv':
        text = f'${data[2]:02X},${data[1]:02X}'            # source bank, destination bank (encoded dst, src)
    else:
        text = _816_FORMAT[mode].format(value)
    return size, f'{name} {text}'.strip()


# ---------------------------------------------------------------------------------------------------------------
# SM83 (Game Boy)

_R8 = ('B', 'C', 'D', 'E', 'H', 'L', '(HL)', 'A')
_ALU = ('ADD A,', 'ADC A,', 'SUB ', 'SBC A,', 'AND ', 'XOR ', 'OR ', 'CP ')
_SM83_BASE = {
    0x00: 'NOP', 0x01: 'LD BC,nn', 0x02: 'LD (BC),A', 0x03: 'INC BC', 0x07: 'RLCA', 0x08: 'LD (nn),SP',
    0x09: 'ADD HL,BC', 0x0A: 'LD A,(BC)', 0x0B: 'DEC BC', 0x0F: 'RRCA', 0x10: 'STOP n', 0x11: 'LD DE,nn',
    0x12: 'LD (DE),A', 0x13: 'INC DE', 0x17: 'RLA', 0x18: 'JR e', 0x19: 'ADD HL,DE', 0x1A: 'LD A,(DE)',
    0x1B: 'DEC DE', 0x1F: 'RRA', 0x20: 'JR NZ,e', 0x21: 'LD HL,nn', 0x22: 'LD (HL+),A', 0x23: 'INC HL',
    0x27: 'DAA', 0x28: 'JR Z,e', 0x29: 'ADD HL,HL', 0x2A: 'LD A,(HL+)', 0x2B: 'DEC HL', 0x2F: 'CPL',
    0x30: 'JR NC,e', 0x31: 'LD SP,nn', 0x32: 'LD (HL-),A', 0x33: 'INC SP', 0x37: 'SCF', 0x38: 'JR C,e',
    0x39: 'ADD HL,SP', 0x3A: 'LD A,(HL-)', 0x3B: 'DEC SP', 0x3F: 'CCF', 0x76: 'HALT',
    0xC0: 'RET NZ', 0xC1: 'POP BC', 0xC2: 'JP NZ,nn', 0xC3: 'JP nn', 0xC4: 'CALL NZ,nn', 0xC5: 'PUSH BC',
    0xC8: 'RET Z', 0xC9: 'RET', 0xCA: 'JP Z,nn', 0xCC: 'CALL Z,nn', 0xCD: 'CALL nn', 0xD0: 'RET NC',
    0xD1: 'POP DE', 0xD2: 'JP NC,nn', 0xD4: 'CALL NC,nn', 0xD5: 'PUSH DE', 0xD8: 'RET C', 0xD9: 'RETI',
    0xDA: 'JP C,nn', 0xDC: 'CALL C,nn', 0xE0: 'LDH (h),A', 0xE1: 'POP HL', 0xE2: 'LD ($FF00+C),A',
    0xE5: 'PUSH HL', 0xE8: 'ADD SP,s', 0xE9: 'JP HL', 0xEA: 'LD (nn),A', 0xF0: 'LDH A,(h)', 0xF1: 'POP AF',
    0xF2: 'LD A,($FF00+C)', 0xF3: 'DI', 0xF5: 'PUSH AF', 0xF8: 'LD HL,SP+s', 0xF9: 'LD SP,HL',
    0xFA: 'LD A,(nn)', 0xFB: 'EI',
}
for _i, _r in enumerate(_R8):
    _SM83_BASE[0x04 + 8 * _i] = f'INC {_r}'
    _SM83_BASE[0x05 + 8 * _i] = f'DEC {_r}'
    _SM83_BASE[0x06 + 8 * _i] = f'LD {_r},n'
for _i, _r in enumerate(_ALU):
    _SM83_BASE[0xC6 + 8 * _i] = f'{_r}n'
    _SM83_BASE[0xC7 + 8 * _i] = f'RST ${8 * _i:02X}'
for _op in range(0x40, 0xC0):
    if _op != 0x76:
        _SM83_BASE[_op] = (f'LD {_R8[(_op >> 3) & 7]},{_R8[_op & 7]}' if _op < 0x80
                           else f'{_ALU[(_op >> 3) & 7]}{_R8[_op & 7]}')
_CB_OPS = ('RLC', 'RRC', 'RL', 'RR', 'SLA', 'SRA', 'SWAP', 'SRL')


def _cb(op, z80):
    r = _R8[op & 7]
    group, n = op >> 6, (op >> 3) & 7
    if group == 0:
        return f'{("RLC", "RRC", "RL", "RR", "SLA", "SRA", "SLL", "SRL")[n] if z80 else _CB_OPS[n]} {r}'
    return f'{("BIT", "RES", "SET")[group - 1]} {n},{r}'


def _fill(pattern, data, address, size):
    """Replace operand placeholders in a table pattern with values from `data` (operands start after the opcode
    bytes; `size` is the whole instruction)."""
    operand = data[size - _operand_bytes(pattern):size]
    if 'nn' in pattern:
        return pattern.replace('nn', f'${int.from_bytes(operand, "little"):04X}')
    if pattern.endswith(',e') or pattern.startswith(('JR e', 'DJNZ e')):
        rel = operand[0] - 256 if operand[0] & 0x80 else operand[0]
        return pattern[:-1] + f'${(address + size + rel) & 0xFFFF:04X}'
    if '(h)' in pattern:
        return pattern.replace('(h)', f'(${0xFF00 | operand[0]:04X})')
    if pattern.endswith('s'):
        rel = operand[0] - 256 if operand[0] & 0x80 else operand[0]
        head = pattern[:-1]
        if rel < 0:
            return (head[:-1] if head.endswith('+') else head) + f'-${-rel:02X}'
        return head + f'${rel:02X}'
    if pattern.endswith('n') and pattern[-2] in ' ,(':
        return pattern[:-1] + f'${operand[0]:02X}'
    if '(n)' in pattern:
        return pattern.replace('(n)', f'(${operand[0]:02X})')
    return pattern


def _operand_bytes(pattern):
    if 'nn' in pattern:
        return 2
    if (pattern.endswith((',e', ' e', ',n', ' n', ',s', '+s')) or '(h)' in pattern or '(n)' in pattern):
        return 1
    return 0


def _decode_sm83(data, address):
    op = data[0]
    if op == 0xCB:
        return (2, _cb(data[1], False)) if len(data) >= 2 else None
    pattern = _SM83_BASE.get(op)
    if pattern is None:
        return 1, f'DB ${op:02X}'
    size = 1 + _operand_bytes(pattern)
    if len(data) < size:
        return None
    if op == 0x10:
        return 2, 'STOP' if data[1] == 0 else f'STOP ${data[1]:02X}'
    return size, _fill(pattern, data, address, size)


# ---------------------------------------------------------------------------------------------------------------
# Z80

_Z80_BASE = dict((k, v) for k, v in _SM83_BASE.items() if k not in (
    0x08, 0x10, 0x22, 0x2A, 0x32, 0x3A, 0xD9, 0xE0, 0xE2, 0xE8, 0xEA, 0xF0, 0xF2, 0xF8, 0xFA, 0xE9))
_Z80_BASE.update({
    0x08: "EX AF,AF'", 0x10: 'DJNZ e', 0x22: 'LD (nn),HL', 0x2A: 'LD HL,(nn)', 0x32: 'LD (nn),A',
    0x3A: 'LD A,(nn)', 0xD3: 'OUT (n),A', 0xD9: 'EXX', 0xDB: 'IN A,(n)', 0xE0: 'RET PO', 0xE2: 'JP PO,nn',
    0xE3: 'EX (SP),HL', 0xE4: 'CALL PO,nn', 0xE8: 'RET PE', 0xE9: 'JP (HL)', 0xEA: 'JP PE,nn', 0xEB: 'EX DE,HL',
    0xEC: 'CALL PE,nn', 0xF0: 'RET P', 0xF2: 'JP P,nn', 0xF4: 'CALL P,nn', 0xF8: 'RET M', 0xF9: 'LD SP,HL',
    0xFA: 'JP M,nn', 0xFC: 'CALL M,nn',
})
_Z80_ED = {
    0x44: 'NEG', 0x45: 'RETN', 0x4D: 'RETI', 0x46: 'IM 0', 0x56: 'IM 1', 0x5E: 'IM 2', 0x47: 'LD I,A',
    0x4F: 'LD R,A', 0x57: 'LD A,I', 0x5F: 'LD A,R', 0x67: 'RRD', 0x6F: 'RLD', 0x70: 'IN (C)', 0x71: 'OUT (C),0',
    0xA0: 'LDI', 0xA1: 'CPI', 0xA2: 'INI', 0xA3: 'OUTI', 0xA8: 'LDD', 0xA9: 'CPD', 0xAA: 'IND', 0xAB: 'OUTD',
    0xB0: 'LDIR', 0xB1: 'CPIR', 0xB2: 'INIR', 0xB3: 'OTIR', 0xB8: 'LDDR', 0xB9: 'CPDR', 0xBA: 'INDR', 0xBB: 'OTDR',
}
for _i, _rp in enumerate(('BC', 'DE', 'HL', 'SP')):
    _Z80_ED[0x42 + 16 * _i] = f'SBC HL,{_rp}'
    _Z80_ED[0x4A + 16 * _i] = f'ADC HL,{_rp}'
    _Z80_ED[0x43 + 16 * _i] = f'LD (nn),{_rp}'
    _Z80_ED[0x4B + 16 * _i] = f'LD {_rp},(nn)'
for _i, _r in enumerate(_R8):
    if _r != '(HL)':
        _Z80_ED[0x40 + 8 * _i] = f'IN {_r},(C)'
        _Z80_ED[0x41 + 8 * _i] = f'OUT (C),{_r}'


def _index_form(pattern, ix):
    """The DD/FD form of an HL instruction, or None when the prefix does not apply."""
    if pattern in ('EX DE,HL',) or 'HL' not in pattern and 'H' not in pattern.split(' ', 1)[-1] \
            and 'L' not in pattern.split(' ', 1)[-1]:
        return None
    if '(HL)' in pattern:
        return pattern.replace('(HL)', f'({ix}+d)')           # H / L stay H / L next to (IX+d)
    if pattern == 'JP (HL)':
        return f'JP ({ix})'
    if 'HL' in pattern:
        return pattern.replace('HL', ix)
    mnemonic, _, rest = pattern.partition(' ')
    if mnemonic in ('LD', 'INC', 'DEC') or mnemonic in ('ADD', 'ADC', 'SUB', 'SBC', 'AND', 'XOR', 'OR', 'CP'):
        parts = re.split(r'(,)', rest)
        changed = [(ix + 'H' if p == 'H' else ix + 'L' if p == 'L' else p) for p in parts]
        if changed != parts:
            return mnemonic + ' ' + ''.join(changed)
    return None


def _decode_z80(data, address):
    op = data[0]
    if op == 0xCB:
        return (2, _cb(data[1], True)) if len(data) >= 2 else None
    if op == 0xED:
        if len(data) < 2:
            return None
        pattern = _Z80_ED.get(data[1])
        if pattern is None:
            return 2, f'DB $ED,${data[1]:02X}'
        size = 2 + _operand_bytes(pattern)
        return (size, _fill(pattern, data, address, size)) if len(data) >= size else None
    if op in (0xDD, 0xFD):
        ix = 'IX' if op == 0xDD else 'IY'
        if len(data) < 2:
            return None
        if data[1] == 0xCB:
            if len(data) < 4:
                return None
            d = data[2] - 256 if data[2] & 0x80 else data[2]
            text = _cb(data[3], True)
            if data[3] & 7 != 6:
                return 4, f'DB ${op:02X},$CB,${data[2]:02X},${data[3]:02X}'
            return 4, text.replace('(HL)', f'({ix}{"-" if d < 0 else "+"}${abs(d):02X})')
        pattern = _Z80_BASE.get(data[1])
        form = _index_form(pattern, ix) if pattern else None
        if form is None:
            return 1, f'DB ${op:02X}'
        disp = 1 if '+d)' in form else 0
        size = 2 + disp + _operand_bytes(form.replace('+d)', ')'))
        if len(data) < size:
            return None
        text = form
        if disp:
            d = data[2] - 256 if data[2] & 0x80 else data[2]
            text = text.replace('+d)', f'{"-" if d < 0 else "+"}${abs(d):02X})')
        rest = _operand_bytes(form.replace('+d)', ')'))
        if rest:
            text = _fill(text, data, address, size)
        return size, text
    pattern = _Z80_BASE.get(op)
    if pattern is None:
        return 1, f'DB ${op:02X}'
    size = 1 + _operand_bytes(pattern)
    return (size, _fill(pattern, data, address, size)) if len(data) >= size else None


# ---------------------------------------------------------------------------------------------------------------
# Capstone CPUs

@functools.lru_cache(maxsize=None)
def _capstone(cpu):
    import capstone as cs
    if cpu == '68000':
        return cs.Cs(cs.CS_ARCH_M68K, cs.CS_MODE_M68K_000)
    if cpu == 'sh4':                                         # Dreamcast SH-4, little-endian
        return cs.Cs(cs.CS_ARCH_SH, cs.CS_MODE_SH4 + cs.CS_MODE_LITTLE_ENDIAN)
    if cpu == 'sh2':                                         # Saturn SH7604 (SH-2), big-endian
        return cs.Cs(cs.CS_ARCH_SH, cs.CS_MODE_SH2 + cs.CS_MODE_BIG_ENDIAN)
    cpu = {'arm9': 'arm', 'thumb9': 'thumb'}.get(cpu, cpu)
    if cpu == 'arm':
        return cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    if cpu == 'thumb':
        return cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    raise IsaError(cpu)


def _decode_capstone(cpu, data, address):
    insn = next(_capstone(cpu).disasm(bytes(data), address, 1), None)
    if insn is not None and cpu == 'sh2' and insn.mnemonic.split('.')[0] in SH2A_ONLY:
        insn = None
    if insn is None:
        width = ALIGN.get(cpu, 2)
        return (width, f'.word ${int.from_bytes(data[:width], "big" if cpu in BIG_ENDIAN else "little"):0{2 * width}X}'
                ) if len(data) >= width else None
    return insn.size, f'{insn.mnemonic} {insn.op_str}'.strip()


# ---------------------------------------------------------------------------------------------------------------
# public decode

def decode(cpu, data, address, flags=None):
    """(size, text) of the instruction at `address`, or None when `data` is too short."""
    flags = flags or {}
    data = bytes(data)
    if not data:
        return None
    if cpu == '6502':
        rows = malory_nes_asm.disassemble(address & 0xFFFF, data, limit=1)['rows']
        return (len(rows[0]['bytes'].split()), rows[0]['text']) if rows else None
    if cpu == '65816':
        return _decode_65816(data, address, bool(flags.get('m16')), bool(flags.get('x16')))
    if cpu == 'sm83':
        return _decode_sm83(data, address)
    if cpu == 'z80':
        return _decode_z80(data, address)
    if cpu in ('68000', 'arm', 'thumb', 'arm9', 'thumb9', 'sh4', 'sh2'):
        return _decode_capstone(cpu, data, address)
    if cpu == 'mips':                                        # N64 VR4300 (MIPS III), big-endian words in guest order
        if len(data) < 4:
            return None
        import malory_mips
        row = malory_mips.decode_mips(bytes(data[:4])[::-1], address & 0xFFFFFFFF, vr4300=True)[0]
        return 4, row['text']
    if cpu in ('allegrex', 'r3000'):                         # PSP / PS1: little-endian MIPS words
        if len(data) < 4:
            return None
        import malory_mips
        return 4, malory_mips.decode_mips(bytes(data[:4]), address & 0xFFFFFFFF)[0]['text']
    raise IsaError(f'Unknown CPU {cpu}')


def disassemble(cpu, address, data, limit=16, flags=None, format_address=None):
    """Rows {address, text, bytes, length} for up to `limit` instructions of `data` starting at `address`."""
    rows, index = [], 0
    fmt = format_address or (lambda a: f'0x{a:X}')
    while index < len(data) and len(rows) < limit:
        got = decode(cpu, data[index:index + 16], address + index, flags)
        if got is None:
            break
        size, text = got
        rows.append({'address': fmt(address + index), 'text': text, 'bytes': data[index:index + size].hex(' ').upper(),
                     'length': size})
        index += size
    return rows


# ---------------------------------------------------------------------------------------------------------------
# verified assembler

_NUMBER = re.compile(r'(?<![A-Za-z0-9_.\'])(-?)(\$[0-9A-Fa-f]+|0[xX][0-9A-Fa-f]+|[0-9]+)(?![A-Za-z0-9_])')


def _shape(text):
    """(skeleton, numbers): the instruction with numbers replaced by '#', and the numbers as ints."""
    numbers = []

    def keep(match):
        token = match.group(2)
        value = int(token[1:], 16) if token[0] == '$' else int(token, 0) if token[:2].lower() == '0x' \
            else int(token, 10)
        numbers.append(-value if match.group(1) else value)
        return '\0'
    clean = re.sub(r'\s+', ' ', text.strip())
    clean = re.sub(r'(?<=[A-Za-z0-9)])-\s*(?=[$0-9])', '+-', clean)      # (IX-$05) -> (IX+-$05)
    skeleton = _NUMBER.sub(keep, clean).lower()
    skeleton = re.sub(r'\s*([,()\[\]+\-])\s*', r'\1', skeleton).replace('\0', '#')
    return skeleton, numbers


_M68K_REG = r'[ad][0-7]'
_M68K_LIST = re.compile(rf'(?<![\w$(])({_M68K_REG}(?:-{_M68K_REG})?(?:/{_M68K_REG}(?:-{_M68K_REG})?)*)(?![\w.()])', re.I)
_M68K_INDEX = re.compile(r'(-?\$[0-9a-f]+|-?\d+)?\(\s*(a[0-7]|pc)\s*,\s*([ad])([0-7])\.([wl])\s*\)', re.I)


def _m68k_norm(text, address):
    """Canonical 68000 text: register lists -> '#$mask' (the movem extension word), indexed operands ->
    '$ext(base,X)' (the brief extension word). Applied to typed and decoded text alike."""
    def reg_number(name):
        return (8 if name[0].lower() == 'a' else 0) + int(name[1])

    def index(match):
        disp, base, kind, num, size = match.groups()
        value = 0
        if disp:
            magnitude = disp.lstrip('-')
            value = int(magnitude[1:], 16) if magnitude.startswith('$') else int(magnitude)
            value = -value if disp.startswith('-') else value
        if base.lower() == 'pc':
            value -= address + 2
        ext = (0x8000 if kind.lower() == 'a' else 0) | int(num) << 12 | (0x800 if size.lower() == 'l' else 0) | (value & 0xFF)
        return f'${ext:04X}({base},X)'
    text = _M68K_INDEX.sub(index, text)
    mnemonic, _, operands = text.strip().partition(' ')
    if mnemonic.lower().startswith('movem'):
        def mask(match):
            bits = 0
            for part in match.group(1).split('/'):
                first, _, last = part.partition('-')
                for reg in range(reg_number(first), reg_number(last or first) + 1):
                    bits |= 1 << reg
            if '-(' in operands:
                bits = int(f'{bits:016b}'[::-1], 2)          # predecrement: a7 is bit 0
            return f'#${bits:X}'
        operands = _M68K_LIST.sub(mask, operands)
        text = f'{mnemonic} {operands}'
    return text


def _mips_norm(text):
    """'$t0' -> 't0'; beq/bne against zero -> beqz/bnez (the decoder prints the alias)."""
    text = text.replace('$', '').strip()
    m = re.fullmatch(r'(beq|bne)\s+(\w+)\s*,\s*(?:zero|r0|0)\s*,\s*(.+)', text, re.I)
    return f'{m.group(1)}z {m.group(2)}, {m.group(3)}' if m else text


_ARM_COND = r'(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?'


def _arm_norm(text):
    """Common ARM spellings to Capstone's (alpha.45): swi = svc, ldmia / stmia = ldm / stm, ldmfd sp! = pop,
    stmfd / stmdb sp! = push, cpsr in mrs = apsr, 'movs r0, r1, lsl #3' = 'lsls r0, r1, #3', and branch targets
    with or without '#'."""
    t = ' '.join(text.lower().replace(', ', ',').split())
    m = re.match(r'(\S+)\s*(.*)', t)
    if not m:
        return t
    mn, ops = m.groups()
    mn = re.sub(r'^swi', 'svc', mn)
    mn = re.sub(rf'^(ldm|stm)({_ARM_COND})ia$', r'\1\2', mn)
    if re.fullmatch(rf'(ldm({_ARM_COND})(fd)?)', mn) and ops.startswith('sp!,'):
        mn, ops = 'pop' + re.sub(r'^ldm(fd)?', '', mn), ops[4:]
    if re.fullmatch(rf'stm({_ARM_COND})(fd|db)', mn) and ops.startswith('sp!,'):
        mn, ops = 'push' + re.sub(r'^stm|(fd|db)$', '', mn), ops[4:]
    if mn.startswith('mrs'):
        ops = ops.replace('cpsr', 'apsr')
    sh = re.fullmatch(r'(r\d+|sb|sl|fp|ip|sp|lr),(r\d+|sb|sl|fp|ip|sp|lr),(lsl|lsr|asr|ror)\s*(#?\S+)', ops)
    mv = re.fullmatch(rf'mov(s?)({_ARM_COND})', mn)
    if sh and mv:
        mn, ops = sh.group(3) + mv.group(1) + mv.group(2), f'{sh.group(1)},{sh.group(2)},{sh.group(4)}'
    if re.fullmatch(rf'(b|bl|blx){_ARM_COND}(\.[nw])?', mn):
        ops = ops.lstrip('#')
    return f'{mn} {ops}'.strip()


def _same(typed, decoded, cpu=None, address=0):
    if cpu in ('arm', 'thumb', 'arm9', 'thumb9'):
        typed, decoded = _arm_norm(typed), _arm_norm(decoded)
    if cpu in ('mips', 'allegrex', 'r3000'):
        typed, decoded = _mips_norm(typed), _mips_norm(decoded)
    if cpu == '68000':
        typed, decoded = _m68k_norm(typed, address), _m68k_norm(decoded, address)
    a, b = _shape(typed), _shape(decoded)
    if a[0] != b[0] or len(a[1]) != len(b[1]):
        return False
    return all(x == y or x % (1 << 32) == y % (1 << 32) for x, y in zip(a[1], b[1]))


def _templates(cpu, flags):
    """(fixed prefix, operand length, fixed suffix) for every instruction form of a table CPU."""
    out = []
    if cpu == '6502':
        for op in range(256):
            got = decode(cpu, bytes([op, 0, 0]), 0)
            if got and op not in malory_nes_asm._UNOFFICIAL:
                out.append((bytes([op]), got[0] - 1, b''))
    elif cpu == '65816':
        for op in range(256):
            out.append((bytes([op]), _816_length(_816_MODES[op], flags.get('m16'), flags.get('x16')) - 1, b''))
    elif cpu in ('sm83', 'z80'):
        base = _SM83_BASE if cpu == 'sm83' else _Z80_BASE
        for op, pattern in base.items():
            out.append((bytes([op]), _operand_bytes(pattern) if op != 0x10 or cpu == 'z80' else 1, b''))
        out.extend((bytes([0xCB, op]), 0, b'') for op in range(256))
        if cpu == 'z80':
            out.extend((bytes([0xED, op]), _operand_bytes(p), b'') for op, p in _Z80_ED.items())
            for prefix in (0xDD, 0xFD):
                for op, pattern in _Z80_BASE.items():
                    form = _index_form(pattern, 'IX')
                    if form:
                        out.append((bytes([prefix, op]), ('+d)' in form) + _operand_bytes(form.replace('+d)', ')')), b''))
                for op in range(256):
                    if op & 7 == 6:
                        out.append((bytes([prefix, 0xCB]), 1, bytes([op])))
    return out


@functools.lru_cache(maxsize=8)
def _index(cpu, m16=False, x16=False):
    """skeleton -> templates, built by decoding each template with zero operands."""
    flags = {'m16': m16, 'x16': x16}
    index = {}
    if cpu in ('sh4', 'sh2'):                                # one 16-bit word per instruction, operands inside
        md = _capstone(cpu)
        for word in range(0x10000):
            code = word.to_bytes(2, 'little' if cpu == 'sh4' else 'big')
            insn = next(md.disasm(code, 0x1000, 1), None)
            if insn is not None and cpu == 'sh2' and insn.mnemonic.split('.')[0] in SH2A_ONLY:
                insn = None
            if insn is not None:
                index.setdefault(_shape(f'{insn.mnemonic} {insn.op_str}')[0], []).append((code, 0, b''))
        return index
    if cpu == '68000':
        md = _capstone('68000')
        for word in range(0x10000):
            # Extension words of 0x0011 make every extension operand print as a number (a zero displacement would
            # print '(a0)', the same as plain indirect) without setting the 68020 full-format bit.
            code = word.to_bytes(2, 'big') + b'\x00\x11' * 4
            insn = next(md.disasm(code, 0x1000, 1), None)
            if insn is None:
                continue
            text = f'{insn.mnemonic} {insn.op_str}'
            if '[' in text or '*' in text or 'invalid' in text or insn.size - 2 > 8:
                continue                                     # 68020+ addressing: not a 68000 instruction
            skeleton = _shape(_m68k_norm(text, 0x1000))[0]
            index.setdefault(skeleton, []).append((code[:2], insn.size - 2, b''))
        return index
    for template in _templates(cpu, flags):
        prefix, length, suffix = template
        got = decode(cpu, prefix + bytes(length) + suffix + bytes(4), 0x1000, flags)
        if got:
            index.setdefault(_shape(got[1])[0], []).append(template)
    return index


def _operand_candidates(numbers, length, address, size, big):
    """Byte strings of `length` that could encode the typed numbers (absolute, relative or truncated)."""
    if length == 0:
        yield b''
        return
    orders = [numbers] + ([list(reversed(numbers))] if len(numbers) == 2 else [])
    for order in orders:
        options = []
        for value in order:
            values = {value, *(value - address - k for k in range(0, 11))}
            options.append(values)
        for count in range(1, min(len(order), length) + 1):
            for chosen in itertools.combinations(range(len(order)), count):
                for widths in itertools.product(range(1, length + 1), repeat=count):
                    if sum(widths) != length:
                        continue
                    pools = []
                    for i, width in zip(chosen, widths):
                        mask = (1 << (8 * width)) - 1
                        pools.append({(v & mask).to_bytes(width, 'big' if big else 'little') for v in options[i]})
                    for parts in itertools.product(*pools):
                        yield b''.join(parts)


def assemble(cpu, text, address, size, flags=None):
    """Encode one instruction that fits in `size` bytes, padded with the CPU's NOP. The result always decodes back
    to the typed instruction."""
    flags = flags or {}
    if cpu not in CPUS:
        raise IsaError(f'Unknown CPU {cpu}')
    text = str(text).strip()
    if not text:
        raise IsaError('Enter an instruction')
    nop = NOP[cpu]
    if cpu in ('arm', 'thumb', 'arm9', 'thumb9'):
        encoded = _keystone(cpu, text, address)
    elif cpu == 'mips':
        import malory_mips
        try:
            encoded = bytes(malory_mips.assemble_mips(text.replace('$', ''), address & 0xFFFFFFFF, vr4300=True))[::-1]
        except Exception as exc:                            # malory_mips raises its own error types
            raise IsaError(str(exc)) from exc
        if len(encoded) != 4:
            raise IsaError('Enter one machine instruction')
    elif cpu in ('allegrex', 'r3000'):
        import malory_mips
        try:
            encoded = bytes(malory_mips.assemble_mips(text.replace('$', ''), address & 0xFFFFFFFF, cpu=cpu))
        except Exception as exc:
            raise IsaError(str(exc)) from exc
        if len(encoded) != 4:
            raise IsaError('Enter one machine instruction')
    elif cpu == '6502':
        try:
            padded = malory_nes_asm.assemble(text, address & 0xFFFF, size)
        except ValueError as exc:
            raise IsaError(str(exc)) from exc
        encoded = padded[:decode(cpu, padded, address)[0]]
    else:
        try:
            encoded = _search(cpu, text, address, size, flags)
        except IsaError:
            mnemonic, _, rest = text.partition(' ')
            if cpu != '68000' or '.' in mnemonic:
                raise
            text = f'{mnemonic}.w {rest}'.strip()           # 68000 assemblers default to word size
            encoded = _search(cpu, text, address, size, flags)
    got = decode(cpu, encoded + bytes(8), address, flags)
    is_nop = re.fullmatch(r'\s*nop\s*', text, re.I) and encoded == nop       # ARM NOP decodes as 'mov r0, r0'
    if not got or got[0] != len(encoded) or not (is_nop or _same(text, got[1], cpu, address)):
        raise IsaError(f'Could not encode "{text}" exactly')
    if len(encoded) > size:
        raise IsaError(f'"{text}" needs {len(encoded)} bytes; only {size} are selected')
    pad = size - len(encoded)
    if pad % len(nop):
        raise IsaError(f'The {len(encoded)}-byte instruction leaves {pad} bytes that a {cpu} NOP cannot fill')
    return encoded + nop * (pad // len(nop))


def _search(cpu, text, address, size, flags):
    skeleton, numbers = _shape(_m68k_norm(text, address) if cpu == '68000' else text)
    big = cpu in BIG_ENDIAN
    templates = _index(cpu, bool(flags.get('m16')), bool(flags.get('x16'))).get(skeleton, [])
    if not templates:
        raise IsaError(f'Unknown {cpu} instruction or addressing mode: {text}')
    best, too_long = None, None
    for prefix, length, suffix in sorted(templates, key=lambda t: len(t[0]) + t[1] + len(t[2])):
        total = len(prefix) + length + len(suffix)
        if total > size:
            if too_long is None:
                for operand in _operand_candidates(numbers, length, address, total, big):
                    got = decode(cpu, prefix + operand + suffix + bytes(8), address, flags)
                    if got and got[0] == total and _same(text, got[1], cpu, address):
                        too_long = total
                        break
            continue
        if best and total >= len(best):
            continue
        for operand in _operand_candidates(numbers, length, address, total, big):
            code = prefix + operand + suffix
            got = decode(cpu, code + bytes(8), address, flags)
            if got and got[0] == total and _same(text, got[1], cpu, address):
                best = code
                break
    if best is None:
        if too_long:
            raise IsaError(f'"{text}" needs {too_long} bytes; only {size} are selected')
        raise IsaError(f'Instruction or operand is invalid: {text}')
    return best


# ARMv5 and later. The GBA's ARM7TDMI is ARMv4T, and Keystone/Capstone accept the newer forms silently.
_NOT_V4T = ('blx', 'clz', 'qadd', 'qsub', 'qdadd', 'qdsub', 'smla', 'smul', 'smlaw', 'smulw', 'ldrd', 'strd', 'pld',
            'bkpt', 'mrrc', 'mcrr', 'ldrex', 'strex', 'rev', 'sxt', 'uxt', 'sel', 'ssat', 'usat', 'dmb', 'dsb', 'isb',
            'yield', 'wfe', 'wfi', 'sev', 'movw', 'movt', 'bfi', 'bfc', 'ubfx', 'sbfx', 'rbit', 'mls', 'sdiv', 'udiv',
            'cps', 'srs', 'rfe', 'setend', 'pkh', 'cbz', 'cbnz', 'it', 'tbb', 'tbh', 'clrex', 'dbg', 'hint', 'nop',
            'uadd', 'sadd', 'usub', 'ssub', 'uqadd', 'qasx', 'umaal', 'mcr2', 'mrc2', 'cdp2', 'ldc2', 'stc2')


# ARMv6 and later: not on the DS's ARM946E-S (ARMv5TE)
_NOT_V5TE = ('ldrex', 'strex', 'rev', 'sxt', 'uxt', 'sel', 'ssat', 'usat', 'dmb', 'dsb', 'isb', 'yield', 'wfe', 'wfi',
             'sev', 'movw', 'movt', 'bfi', 'bfc', 'ubfx', 'sbfx', 'rbit', 'mls', 'sdiv', 'udiv', 'cps', 'srs', 'rfe',
             'setend', 'pkh', 'cbz', 'cbnz', 'it', 'tbb', 'tbh', 'clrex', 'dbg', 'hint', 'nop', 'uadd', 'sadd',
             'usub', 'ssub', 'uqadd', 'qasx', 'umaal', 'smmul', 'smmla', 'smuad', 'smlad', 'usad')


def _arm_word_ok(w, v5):
    """Allow-list of ARM encodings by bit pattern (ARM ARM, ARMv4T; ARMv5TE additions when v5). Anything not
    listed (ARMv6 media / exclusive / MOVW, VFP, coprocessors on the GBA, ...) is refused, whatever the
    disassembler calls it (alpha.45, QA finding 4)."""
    cond, op = w >> 28, (w >> 25) & 7
    if cond == 0xF:                                            # unconditional space
        if not v5:
            return False
        if op == 0b101:
            return True                                        # BLX <imm>
        if (w & 0x0D70F000) == 0x0550F000:
            return True                                        # PLD
        return (w >> 25) & 7 in (0b110, 0b111) and (w >> 8) & 0xF == 15   # *2 forms on CP15
    if op == 0b000:
        if w & 0x90 == 0x90:                                   # multiplies and extra loads / stores
            sh = (w >> 5) & 3
            if sh == 0:
                if (w >> 22) & 0x3F == 0:
                    return True                                # MUL / MLA
                if (w >> 23) & 0x1F == 0b00001:
                    return True                                # UMULL / UMLAL / SMULL / SMLAL
                if (w >> 23) & 0x1F == 0b00010 and (w >> 20) & 3 == 0 and (w >> 8) & 0xF == 0:
                    return True                                # SWP / SWPB
                return False                                   # LDREX / STREX / UMAAL ...
            if (w >> 20) & 1 == 0 and sh in (2, 3):
                return v5                                      # LDRD / STRD
            return True                                        # LDRH / STRH / LDRSB / LDRSH
        if (w >> 23) & 3 == 0b10 and not (w >> 20) & 1:        # misc space (TST/TEQ/CMP/CMN without S)
            low = (w >> 4) & 0xF
            if low == 0:
                return True                                    # MRS / MSR (register)
            if (w & 0x0FFFFFF0) == 0x012FFF10:
                return True                                    # BX
            if v5 and ((w & 0x0FFFFFF0) == 0x012FFF30           # BLX <reg>
                       or (w & 0x0FFF0FF0) == 0x016F0F10        # CLZ
                       or (w & 0x0FF000F0) == 0x01200070        # BKPT
                       or low == 5                                     # QADD / QSUB / QDADD / QDSUB
                       or w & 0x90 == 0x80):                    # SMLAxy / SMLAWy / SMULWy / SMLALxy / SMULxy
                return True
            return False
        return True                                            # data processing (register)
    if op == 0b001:
        if (w >> 23) & 3 == 0b10 and not (w >> 20) & 1:
            return (w >> 21) & 1 == 1                          # MSR <imm>; MOVW / MOVT are ARMv6T2
        return True
    if op == 0b010:
        return True                                            # LDR / STR immediate
    if op == 0b011:
        return not (w >> 4) & 1                                # register offset; bit 4 = ARMv6 media
    if op in (0b100, 0b101):
        return True                                            # LDM / STM, B / BL
    if op == 0b111 and (w >> 24) & 1:
        return True                                            # SWI
    # coprocessor: the GBA has none; the DS ARM9 has CP15 (system control) only
    return v5 and (w >> 8) & 0xF == 15 and (op == 0b111 or (op == 0b110 and (w >> 21) & 0x7 == 0b010))


def _thumb_half_ok(h, v5):
    """16-bit Thumb allow-list (ARMv4T; ARMv5T adds BLX <reg> and BKPT)."""
    if h >> 10 == 0b010001:                                    # hi-register ops / BX / BLX
        op, h1, h2 = (h >> 8) & 3, (h >> 7) & 1, (h >> 6) & 1
        if op == 3:
            return h & 7 == 0 and (not h1 or v5)               # BX / BLX <reg>
        return bool(h1 or h2)                                  # ADD / CMP / MOV: low-low is unpredictable
    if h >> 12 == 0b1011:                                      # miscellaneous
        if h >> 8 == 0b10110000:
            return True                                        # ADD / SUB SP
        if (h >> 9) & 3 == 0b10:
            return True                                        # PUSH / POP
        return v5 and h >> 8 == 0b10111110                     # BKPT
    if h >> 12 == 0b1101 and (h >> 8) & 0xF == 0b1110:
        return False                                           # undefined condition
    return True


def _check_arm(cpu, encoded):
    v5 = cpu in ('arm9', 'thumb9')
    name = 'the DS ARM9 (ARMv5TE)' if v5 else 'the GBA CPU (ARM7TDMI, ARMv4T)'
    if cpu in ('arm', 'arm9'):
        for at in range(0, len(encoded), 4):
            if not _arm_word_ok(int.from_bytes(encoded[at:at + 4], 'little'), v5):
                raise IsaError(f'That instruction does not exist on {name}')
        return
    at = 0
    while at < len(encoded):
        half = int.from_bytes(encoded[at:at + 2], 'little')
        top = half >> 11
        if top == 0b11110:                                     # BL / BLX prefix: needs its suffix
            pair = int.from_bytes(encoded[at + 2:at + 4], 'little') if at + 4 <= len(encoded) else 0
            if pair >> 11 != 0b11111 and not (v5 and pair >> 11 == 0b11101 and not pair & 1):
                raise IsaError(f'That is a Thumb-2 instruction; {name} runs 16-bit Thumb with BL'
                               f'{" / BLX" if v5 else ""}')
            at += 4
            continue
        if top in (0b11101, 0b11111) or not _thumb_half_ok(half, v5):
            raise IsaError(f'That instruction does not exist on {name}')
        at += 2


def _check_v5te(cpu, encoded):
    """ARM9 (DS): ARMv5TE. Thumb is 16-bit plus the BL / BLX prefix pairs; no Thumb-2."""
    _check_arm(cpu, encoded)
    insn = next(_capstone(cpu).disasm(encoded, 0, 1), None)
    if insn is None or any(insn.mnemonic.startswith(bad) for bad in _NOT_V5TE):
        raise IsaError(f'"{insn.mnemonic if insn else "?"}" is not an ARM946E-S (ARMv5TE) instruction')


def _check_v4t(cpu, encoded):
    """Refuse encodings the ARM7TDMI cannot run (a 'nop' hint, Thumb-2, ARMv5+ instructions)."""
    _check_arm(cpu, encoded)
    insn = next(_capstone(cpu).disasm(encoded, 0, 1), None)
    long_multiply = insn is not None and re.fullmatch(rf'(smull|smlal)s?{_ARM_COND}(\.w)?', insn.mnemonic)
    if insn is None or not long_multiply and any(insn.mnemonic.startswith(bad) for bad in _NOT_V4T):
        raise IsaError(f'"{insn.mnemonic if insn else "?"}" is not an ARM7TDMI (ARMv4T) instruction')


def _keystone(cpu, text, address):
    if re.fullmatch(r'\s*nop\s*', text, re.I):
        return NOP[cpu]                                      # mov r0, r0 / mov r8, r8: the ARMv4T NOPs
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_THUMB, KsError
    try:
        encoding, _ = Ks(KS_ARCH_ARM, KS_MODE_ARM if cpu in ('arm', 'arm9') else KS_MODE_THUMB).asm(text, address)
    except KsError as exc:
        raise IsaError(f'Keystone: {exc}') from exc
    if not encoding:
        raise IsaError('Keystone could not encode that instruction (an unpredictable form, or not one instruction)')
    (_check_v5te if cpu in ('arm9', 'thumb9') else _check_v4t)(cpu, bytes(encoding))
    return bytes(encoding)
