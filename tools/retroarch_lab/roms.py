"""Tiny test ROMs: each copies MARKER into console RAM and then increments a counter forever.
NES: marker $0300, counter $0010 (8-bit).  SNES: marker $7E0300, counter $7E0010 (16-bit).
GB: marker $C100, counter $C010.  SMS: marker $C100, counter $C010.  Genesis: marker $FF0100, counter $FF0010 (16-bit).
GBA: marker EWRAM $02000000 and IWRAM $03000100, counter IWRAM $03000000 (32-bit)."""
import struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
MARKER = b'MALORY-LAB-TEST!'

def nes():
    prg = bytearray(0x4000)
    code = bytes([0x78, 0xD8, 0xA2, 0xFF, 0x9A, 0xA2, 0x00,
                  0xBD, 0x20, 0xC0, 0x9D, 0x00, 0x03, 0xE8, 0xE0, 0x10, 0xD0, 0xF5,
                  0xE6, 0x10, 0x4C, 0x12, 0xC0, 0x40])
    prg[0:len(code)] = code
    prg[0x20:0x30] = MARKER
    prg[0x3FFA:0x4000] = struct.pack('<HHH', 0xC017, 0xC000, 0xC017)
    return b'NES\x1a' + bytes([1, 1, 0, 0]) + bytes(8) + bytes(prg) + bytes(0x2000)

def gb():
    rom = bytearray(0x8000)
    rom[0x100:0x104] = bytes([0x00, 0xC3, 0x50, 0x01])
    rom[0x134:0x13F] = b'MALORYLAB\0\0'
    # Header logo checked by gambatte and mGBA; read from a lab core so it is not stored here.
    data = open('../cores/gearboy_libretro.so', 'rb').read()
    at = data.find(bytes.fromhex('CEED6666CC0D000B'))
    rom[0x104:0x134] = data[at:at + 48]
    code = bytes([0xF3, 0x31, 0xFE, 0xFF, 0x21, 0x00, 0xC1, 0x11, 0x00, 0x02, 0x06, 0x10,
                  0x1A, 0x22, 0x13, 0x05, 0x20, 0xFA,
                  0x21, 0x10, 0xC0, 0x34, 0x18, 0xFD])
    rom[0x150:0x150 + len(code)] = code
    rom[0x200:0x210] = MARKER
    x = 0
    for b in rom[0x134:0x14D]:
        x = (x - b - 1) & 0xFF
    rom[0x14D] = x
    return bytes(rom)

def sms():
    rom = bytearray(0x8000)
    code = bytes([0xF3, 0x31, 0xF0, 0xDF, 0x21, 0x00, 0xC1, 0x11, 0x00, 0x01, 0x06, 0x10,
                  0x1A, 0x77, 0x23, 0x13, 0x10, 0xFA,
                  0x21, 0x10, 0xC0, 0x34, 0x18, 0xFD])
    rom[0:len(code)] = code
    rom[0x100:0x110] = MARKER
    rom[0x7FF0:0x7FF8] = b'TMR SEGA'
    rom[0x7FFF] = 0x4C            # SMS export, 32 KiB
    return bytes(rom)

def genesis():
    rom = bytearray(0x20000)
    rom[0:8] = struct.pack('>II', 0x00FFFE00, 0x200)
    for v in range(2, 64):
        rom[v * 4:v * 4 + 4] = struct.pack('>I', 0x21E)      # every other vector: the main loop
    rom[0x100:0x110] = b'SEGA MEGA DRIVE '
    rom[0x150:0x160] = b'MALORY LAB      '
    rom[0x1F0:0x1F3] = b'JUE'
    code = bytes.fromhex('46FC2700' '41F900FF0100' '43F900000300' '700F' '10D9' '51C8FFFC'
                         '527900FF0010' '60F8')
    rom[0x200:0x200 + len(code)] = code
    rom[0x300:0x310] = MARKER
    rom[0x1A0:0x1A8] = struct.pack('>II', 0, len(rom) - 1)
    rom[0x1A8:0x1B0] = struct.pack('>II', 0xFF0000, 0xFFFFFF)
    return bytes(rom)

def snes():
    rom = bytearray(0x8000)
    code = bytes([0x78, 0x18, 0xFB, 0xC2, 0x30, 0xA2, 0x00, 0x00,
                  0xBD, 0x40, 0x80, 0x9D, 0x00, 0x03, 0xE8, 0xE8, 0xE0, 0x10, 0x00, 0xD0, 0xF3,
                  0xEE, 0x10, 0x00, 0x80, 0xFB])
    rom[0:len(code)] = code
    rom[0x40:0x50] = MARKER
    rom[0x7FC0:0x7FD5] = b'MALORY LAB'.ljust(21, b' ')
    rom[0x7FD5:0x7FDA] = bytes([0x20, 0x00, 0x05, 0x00, 0x01])
    rom[0x7FFC:0x7FFE] = struct.pack('<H', 0x8000)
    rom[0x7FEA:0x7FEC] = struct.pack('<H', 0x801A)          # NMI -> RTI below
    rom[0x1A] = 0x40
    total = sum(rom) & 0xFFFF
    rom[0x7FDC:0x7FE0] = struct.pack('<HH', total ^ 0xFFFF, total)
    total = (sum(rom) - sum(rom[0x7FDC:0x7FE0]) + 0x1FE) & 0xFFFF
    rom[0x7FDC:0x7FE0] = struct.pack('<HH', total ^ 0xFFFF, total)
    return bytes(rom)

def gba():
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
    ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    src = """
        mov r0, #0x03000000
        mov r1, #0x02000000
        mov r5, #0x03000000
        add r5, r5, #0x100
        mov r2, #0x08000000
        add r2, r2, #0x200
        mov r4, #16
    copy:
        ldrb r3, [r2], #1
        strb r3, [r1], #1
        strb r3, [r5], #1
        subs r4, r4, #1
        bne copy
    main:
        ldr r3, [r0]
        add r3, r3, #1
        str r3, [r0]
        b main
    """
    code, _ = ks.asm(src, 0x080000C0)
    rom = bytearray(0x400)
    rom[0:4] = struct.pack('<I', 0xEA00002E)          # b 0x080000C0
    rom[0xA0:0xAC] = b'MALORYLAB\0\0\0'
    rom[0xB2] = 0x96
    rom[0xBD] = (-(sum(rom[0xA0:0xBD]) + 0x19)) & 0xFF
    rom[0xC0:0xC0 + len(code)] = bytes(code)
    rom[0x200:0x210] = MARKER                          # copied to EWRAM +0 and IWRAM +0x100
    return bytes(rom)

if __name__ == '__main__':
    import os
    os.makedirs('roms', exist_ok=True)
    for name, fn, ext in (('nes', nes, 'nes'), ('gb', gb, 'gb'), ('sms', sms, 'sms'), ('genesis', genesis, 'md'),
                          ('snes', snes, 'sfc'), ('gba', gba, 'gba')):
        open(f'roms/lab.{ext}', 'wb').write(fn())
        print(name, 'ok')
