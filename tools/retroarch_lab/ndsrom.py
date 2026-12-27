"""Minimal NDS homebrew: ARM9 code at 0x02000000 writes the marker to 0x02100000 and increments 0x02100100."""
import os, struct, sys, binascii
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'vendor'))
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
MARKER = b'MALORY-LAB-TEST!'
arm9 = 'mov r0, #0x02000000\n orr r0, r0, #0x100000\n'
for i, w in enumerate(struct.unpack('<4I', MARKER)):
    arm9 += f'ldr r1, =0x{w:08X}\n str r1, [r0, #{4 * i}]\n'
arm9 += ''.join(f'mov r{n}, #0x{0xA0 + n:X}000000\n orr r{n}, r{n}, #0x{n:X}0\n' for n in range(4, 13))
arm9 += 'loop:\n ldr r3, [r0, #0x100]\n add r3, r3, #1\n str r3, [r0, #0x100]\n nop\n nop\n nop\n nop\n b loop\n .ltorg\n'
ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
c9, _ = ks.asm(arm9, 0x02000000); c9 = bytes(c9)
c7, _ = ks.asm('loop: b loop', 0x037F8000); c7 = bytes(c7)
rom = bytearray(0x10000)
rom[0:12] = b'MALORYLAB\0\0\0'; rom[0xC:0x10] = b'NMLE'; rom[0x10:0x12] = b'00'
rom[0x14] = 0                                        # device capacity (128 KiB)
struct.pack_into('<IIII', rom, 0x20, 0x4000, 0x02000000, 0x02000000, len(c9))   # arm9 rom off, entry, ram, size
struct.pack_into('<IIII', rom, 0x30, 0x8000, 0x037F8000, 0x037F8000, len(c7))   # arm7
struct.pack_into('<I', rom, 0x80, len(rom))          # total used ROM size
struct.pack_into('<I', rom, 0x84, 0x4000)            # header size
# Header logo (checked by melonDS, CRC 0xCF56): read from a lab core at build time, never stored here
data = open('../cores/gpsp_libretro.so', 'rb').read()
at = data.find(bytes.fromhex('24FFAE51699AA221'))
rom[0xC0:0xC0 + 156] = data[at:at + 156]
struct.pack_into('<H', rom, 0x15C, 0xCF56)
rom[0x4000:0x4000 + len(c9)] = c9
rom[0x8000:0x8000 + len(c7)] = c7
crc = binascii.crc_hqx(bytes(rom[:0x15E]), 0xFFFF)   # placeholder; real header CRC is CRC16-MODBUS, set below
def crc16_modbus(data):
    c = 0xFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA001 if c & 1 else c >> 1
    return c
struct.pack_into('<H', rom, 0x15E, crc16_modbus(rom[:0x15E]))
open('roms/lab.nds', 'wb').write(rom)
print('nds arm9', len(c9), 'bytes; loop at', hex(0x02000000 + len(c9) - 4 * 8 - 16))
