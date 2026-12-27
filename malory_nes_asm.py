"""Ricoh 2A03 instruction encoding and decoding.

Opcode metadata follows Mesen's NesDisUtils.cpp by Sour and Mesen contributors
(GPL-3.0). Formatting and the same-span edit encoder are Malory's.
"""
import re

_NAMES = """
BRK ORA STP SLO NOP ORA ASL SLO PHP ORA ASL ANC NOP ORA ASL SLO
BPL ORA STP SLO NOP ORA ASL SLO CLC ORA NOP SLO NOP ORA ASL SLO
JSR AND STP RLA BIT AND ROL RLA PLP AND ROL ANC BIT AND ROL RLA
BMI AND STP RLA NOP AND ROL RLA SEC AND NOP RLA NOP AND ROL RLA
RTI EOR STP SRE NOP EOR LSR SRE PHA EOR LSR ALR JMP EOR LSR SRE
BVC EOR STP SRE NOP EOR LSR SRE CLI EOR NOP SRE NOP EOR LSR SRE
RTS ADC STP RRA NOP ADC ROR RRA PLA ADC ROR ARR JMP ADC ROR RRA
BVS ADC STP RRA NOP ADC ROR RRA SEI ADC NOP RRA NOP ADC ROR RRA
NOP STA NOP SAX STY STA STX SAX DEY NOP TXA ANE STY STA STX SAX
BCC STA STP SHA STY STA STX SAX TYA STA TXS TAS SHY STA SHX SHA
LDY LDA LDX LAX LDY LDA LDX LAX TAY LDA TAX LAX LDY LDA LDX LAX
BCS LDA STP LAX LDY LDA LDX LAX CLV LDA TSX LAS LDY LDA LDX LAX
CPY CMP NOP DCP CPY CMP DEC DCP INY CMP DEX SBX CPY CMP DEC DCP
BNE CMP STP DCP NOP CMP DEC DCP CLD CMP NOP DCP NOP CMP DEC DCP
CPX SBC NOP ISC CPX SBC INC ISC INX SBC NOP SBC CPX SBC INC ISC
BEQ SBC STP ISC NOP SBC INC ISC SED SBC NOP ISC NOP SBC INC ISC
""".split()
_MODES = """
Imp IndX None IndX Zero Zero Zero Zero Imp Imm Acc Imm Abs Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
Abs IndX None IndX Zero Zero Zero Zero Imp Imm Acc Imm Abs Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
Imp IndX None IndX Zero Zero Zero Zero Imp Imm Acc Imm Abs Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
Imp IndX None IndX Zero Zero Zero Zero Imp Imm Acc Imm Ind Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
Imm IndX Imm IndX Zero Zero Zero Zero Imp Imm Imp Imm Abs Abs Abs Abs
Rel IndYW None IndYW ZeroX ZeroX ZeroY ZeroY Imp AbsYW Imp AbsYW AbsXW AbsXW AbsYW AbsYW
Imm IndX Imm IndX Zero Zero Zero Zero Imp Imm Imp Imm Abs Abs Abs Abs
Rel IndY None IndY ZeroX ZeroX ZeroY ZeroY Imp AbsY Imp AbsY AbsX AbsX AbsY AbsY
Imm IndX Imm IndX Zero Zero Zero Zero Imp Imm Imp Imm Abs Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
Imm IndX Imm IndX Zero Zero Zero Zero Imp Imm Imp Imm Abs Abs Abs Abs
Rel IndY None IndYW ZeroX ZeroX ZeroX ZeroX Imp AbsY Imp AbsYW AbsX AbsX AbsXW AbsXW
""".split()
_UNOFFICIAL = {
    0x02, 0x03, 0x04, 0x07, 0x0B, 0x0C, 0x0F,
    0x12, 0x13, 0x14, 0x17, 0x1A, 0x1B, 0x1C, 0x1F,
    0x22, 0x23, 0x27, 0x2B, 0x2F,
    0x32, 0x33, 0x34, 0x37, 0x3A, 0x3B, 0x3C, 0x3F,
    0x42, 0x43, 0x44, 0x47, 0x4B, 0x4F,
    0x52, 0x53, 0x54, 0x57, 0x5A, 0x5B, 0x5C, 0x5F,
    0x62, 0x63, 0x64, 0x67, 0x6B, 0x6F,
    0x72, 0x73, 0x74, 0x77, 0x7A, 0x7B, 0x7C, 0x7F,
    0x80, 0x82, 0x83, 0x87, 0x89, 0x8B, 0x8F,
    0x92, 0x93, 0x97, 0x9B, 0x9C, 0x9E, 0x9F,
    0xA3, 0xA7, 0xAB, 0xAF,
    0xB2, 0xB3, 0xB7, 0xBB, 0xBF,
    0xC2, 0xC3, 0xC7, 0xCB, 0xCF,
    0xD2, 0xD3, 0xD4, 0xD7, 0xDA, 0xDB, 0xDC, 0xDF,
    0xE2, 0xE3, 0xE7, 0xEB, 0xEF,
    0xF2, 0xF3, 0xF4, 0xF7, 0xFA, 0xFB, 0xFC, 0xFF,
}
_FORMAT = {
    'Imp': (1, ''), 'None': (1, ''), 'Acc': (1, 'A'),
    'Rel': (2, '${:04X}'), 'Zero': (2, '${:02X}'), 'ZeroX': (2, '${:02X},X'),
    'ZeroY': (2, '${:02X},Y'), 'Imm': (2, '#${:02X}'), 'IndX': (2, '(${:02X},X)'),
    'IndY': (2, '(${:02X}),Y'), 'IndYW': (2, '(${:02X}),Y'),
    'Abs': (3, '${:04X}'), 'AbsX': (3, '${:04X},X'), 'AbsY': (3, '${:04X},Y'),
    'AbsXW': (3, '${:04X},X'), 'AbsYW': (3, '${:04X},Y'), 'Ind': (3, '(${:04X})'),
}


def disassemble(address, data, offsets=(), limit=10):
    rows = []
    index = 0
    while index < len(data) and len(rows) < limit:
        opcode = data[index]
        mode = _MODES[opcode]
        size, template = _FORMAT[mode]
        if index + size > len(data):
            break
        raw = data[index:index + size]
        value = int.from_bytes(raw[1:], 'little')
        pc = address + index
        if mode == 'Rel':
            value = (pc + 2 + value - (256 if value >= 128 else 0)) & 0xFFFF
        mapped = offsets[index:index + size]
        physical = (mapped[0] if len(mapped) == size and mapped[0] is not None
                    and list(mapped) == list(range(mapped[0], mapped[0] + size)) else None)
        rows.append({'address': f'0x{pc:04X}', 'text': f'{_NAMES[opcode]} {template.format(value)}'.strip(),
                     'bytes': raw.hex(' ').upper(), 'offset': physical})
        index += size
    return {'rows': rows, 'next': f'0x{address + index:04X}' if rows and address + index <= 0xFFFF else None}


def assemble(text, address, size):
    """Encode one instruction, padding a shorter encoding with NOPs."""
    match = re.fullmatch(r'([A-Z]{3})(?:\s+(.+))?', text.strip().upper())
    if not match:
        raise ValueError('Enter one NES instruction, for example DEC $0736,X')
    name, operand = match.group(1), re.sub(r'\s', '', match.group(2) or '')
    if name in ('ASL', 'LSR', 'ROL', 'ROR') and not operand:
        operand = 'A'
    for opcode, mnemonic in enumerate(_NAMES):
        if mnemonic != name or opcode in _UNOFFICIAL:
            continue
        mode = _MODES[opcode]
        length, template = _FORMAT[mode]
        if length > size:
            continue
        if '{' not in template:
            if operand == template:
                return bytes([opcode]) + bytes([0xEA]) * (size - 1)
            continue
        number = r'([0-9A-F]{1,2})' if '{:02X}' in template else r'([0-9A-F]{1,4})'
        pattern = re.escape(template).replace(re.escape('{:02X}'), number).replace(re.escape('{:04X}'), number)
        matched = re.fullmatch(pattern, operand)
        if not matched:
            continue
        value = int(matched.group(1), 16)
        if mode == 'Rel':
            value = (value - address - 2) & 0xFFFF
            if 0x80 <= value < 0xFF80:
                raise ValueError('Branch target is out of range')
            value &= 0xFF
        return (bytes([opcode]) + value.to_bytes(length - 1, 'little') +
                bytes([0xEA]) * (size - length))
    raise ValueError('Instruction or operand is invalid, or the replacement does not fit')
