"""Profiling ROMs: load distinctive register values, then loop forever at known addresses."""
import os, struct, sys
sys.path.insert(0, '.')
import roms

def snes():
    rom = bytearray(roms.snes())
    # $8000: SEI CLC XCE REP #$30 LDA #$1234 LDX #$5678 LDY #$9ABC  loop: INC $0010 (abs) BRA loop
    code = bytes([0x78, 0x18, 0xFB, 0xC2, 0x30,            # SEI CLC XCE REP #$30
                  0xA9, 0x23, 0x01, 0x5B,                    # LDA #$0123 TCD        (D = $0123)
                  0xA2, 0x80, 0x1F, 0x9A,                    # LDX #$1F80 TXS        (S = $1F80)
                  0xE2, 0x20, 0xA9, 0x7E, 0x48, 0xAB,        # SEP #$20 LDA #$7E PHA PLB  (DB = $7E)
                  0xC2, 0x20,                                # REP #$20
                  0xA9, 0x34, 0x12, 0xA2, 0x78, 0x56, 0xA0, 0xBC, 0x9A,
                  0xEE, 0x10, 0x00, 0x80, 0xFB])             # loop: INC $0010 / BRA
    rom[0:len(code)] = code              # loop at $801E (INC) / $8021 (BRA)
    rom[0x7FDC:0x7FE0] = b'\0\0\0\0'
    total = (sum(rom) + 0x1FE) & 0xFFFF
    rom[0x7FDC:0x7FE0] = struct.pack('<HH', total ^ 0xFFFF, total)
    return bytes(rom)

def genesis():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    import malory_retro_isa as isa
    rom = bytearray(roms.genesis())
    lines = ['move #$2700, sr'] + [f'move.l #${0xD0D00000 + 0x10 * n:X}, d{n}' for n in range(8)] + \
            [f'movea.l #${0xA0A00000 + 0x10 * n:X}, a{n}' for n in range(7)]
    at, code = 0x200, b''
    for line in lines:
        for size in (2, 4, 6, 8):
            try:
                enc = isa.assemble('68000', line, at, size); break
            except isa.IsaError:
                continue
        code += enc; at += len(enc)
    loop = at
    code += isa.assemble('68000', 'addq.w #$1, $ff0010.l', at, 6); at += 6
    code += isa.assemble('68000', f'bra.b ${loop:X}', at, 2)
    rom[0x200:0x200 + len(code)] = code
    print('md loop at', hex(loop), hex(loop + 6))
    return bytes(rom)

def sms():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    import malory_retro_isa as isa
    rom = bytearray(roms.sms())
    lines = ['DI', 'LD SP,$DFF0', 'LD BC,$BC01', 'LD DE,$DE02', 'LD IX,$1A55', 'LD IY,$C000', 'LD HL,$4C03',
             'LD A,$A7']
    at, code = 0, b''
    for line in lines:
        for size in (1, 2, 3, 4):
            try:
                enc = isa.assemble('z80', line, at, size); break
            except isa.IsaError:
                continue
        code += enc; at += len(enc)
    loop = at
    code += isa.assemble('z80', 'INC (IY+$10)', at, 3); at += 3
    code += isa.assemble('z80', f'JR ${loop:04X}', at, 2)
    rom[0:len(code)] = code
    print('sms loop at', hex(loop))
    return bytes(rom)

def gba():
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
    rom = bytearray(roms.gba())
    regs = ''.join(f'mov r{n}, #0x{0xA0 + n:X}000000\n orr r{n}, r{n}, #0x{n:X}0\n' for n in range(4, 13))
    src = 'mov r0, #0x03000000\n' + regs + 'loop:\n ldr r3, [r0]\n add r3, r3, #1\n str r3, [r0]\n b loop\n'
    code, _ = Ks(KS_ARCH_ARM, KS_MODE_ARM).asm(src, 0x080000C0)
    rom[0xC0:0xC0 + len(code)] = bytes(code)
    print('gba loop at', hex(0x080000C0 + len(code) - 16))
    return bytes(rom)

def gb():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    import malory_retro_isa as isa
    rom = bytearray(roms.gb())
    start = 0x150
    lines = ['DI', 'LD SP,$DFF0', 'LD BC,$BC01', 'LD DE,$DE02', 'LD HL,$C010', 'LD A,$A7']
    at, code = start, b''
    for line in lines:
        for size in (1, 2, 3):
            try:
                enc = isa.assemble('sm83', line, at, size); break
            except isa.IsaError:
                continue
        code += enc; at += len(enc)
    loop = at
    code += isa.assemble('sm83', 'INC (HL)', at, 1); at += 1
    code += bytes(7); at += 7                                  # 8 NOPs: frame ends land on many different PCs
    code += isa.assemble('sm83', f'JR ${loop:04X}', at, 2)
    rom[start:start + len(code)] = code
    rom[0x100:0x104] = bytes([0x00, 0xC3, 0x50, 0x01])        # entry: NOP; JP $0150
    rom[0x14D] = (-sum(rom[0x134:0x14D]) - 25) & 0xFF
    print('gb loop at', hex(loop))
    return bytes(rom)

def gb_mbc(bank):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    import malory_retro_isa as isa
    base = bytearray(gb())
    rom = bytearray(0x20000)                         # 128 KiB, MBC1, 8 banks
    rom[0:0x8000] = base
    rom[0x147], rom[0x148] = 0x01, 0x02
    for b in range(1, 8):
        rom[b * 0x4000:b * 0x4000 + 4] = bytes([0xB0 + b] * 4)       # each bank starts with its number
    lines = ['DI', 'LD SP,$DFF0', f'LD A,${bank:02X}', 'LD ($2000),A', 'LD A,$A5', 'LDH ($FF90),A', 'LD A,$5A',
             'LDH ($FF91),A', 'LD A,$C3', 'LDH ($FF92),A', 'LD A,$3C', 'LDH ($FF93),A', 'LD HL,$C010']
    at, code = 0x150, b''
    for line in lines:
        for size in (1, 2, 3):
            try:
                enc = isa.assemble('sm83', line, at, size); break
            except isa.IsaError:
                continue
        code += enc; at += len(enc)
    loop = at
    code += isa.assemble('sm83', 'INC (HL)', at, 1) + bytes(7); at += 8
    code += isa.assemble('sm83', f'JR ${loop:04X}', at, 2)
    rom[0x150:0x150 + len(code)] = code
    rom[0x14D] = (-sum(rom[0x134:0x14D]) - 25) & 0xFF
    return bytes(rom)

def nes():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
    import malory_retro_isa as isa
    rom = bytearray(roms.nes())
    prg = 16
    lines = ['SEI', 'CLD', 'LDX #$F3', 'TXS', 'LDA #$A7', 'LDX #$5C', 'LDY #$3D']
    at, code = 0xC000, b''
    for line in lines:
        for size in (1, 2, 3):
            try:
                enc = isa.assemble('6502', line, at, size); break
            except isa.IsaError:
                continue
        code += enc; at += len(enc)
    loop = at
    code += isa.assemble('6502', 'INC $10', at, 2) + bytes([0xEA] * 7); at += 9
    code += isa.assemble('6502', f'JMP ${loop:04X}', at, 3)
    rom[prg:prg + len(code)] = code
    print('nes loop at', hex(loop))
    return bytes(rom)

if __name__ == '__main__':
    open('roms/prof.nes', 'wb').write(nes())
    open('roms/mbc5.gb', 'wb').write(gb_mbc(5))
    open('roms/mbc6.gb', 'wb').write(gb_mbc(6))
    open('roms/prof.gb', 'wb').write(gb())
    open('roms/prof.gba', 'wb').write(gba())
    open('roms/prof.sms', 'wb').write(sms())
    open('roms/prof.sfc', 'wb').write(snes())
    open('roms/prof.md', 'wb').write(genesis())
    print('ok')
