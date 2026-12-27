#!/usr/bin/env python3
"""Builds rrp_test2.nds: original homebrew whose ARM9 loop is THUMB code and whose ARM7 also counts.

ARM9 (0x02000000):                          ARM7 (0x03800000):
  00 mov r0, #0x02000000                      00 mov r0, #0x03800000
  04 add r0, r0, #0x100                       04 add r0, r0, #0x100
  08 add r1, pc, #1                           08 ldr r2, [r0]      <- loop
  0c bx  r1            (to Thumb)             0c add r2, r2, #1
  10 ldr r2, [r0]      <- Thumb loop          10 str r2, [r0]
  12 adds r2, #1                              14 b 0x08
  14 str r2, [r0]
  16 b 0x10
Counters: ARM9 word at 0x02000100, ARM7 word at 0x03800100.   Usage: make_rom2.py [out.nds]
"""
import struct
import sys

from make_rom import crc16


def build():
    arm9 = struct.pack('<4I', 0xE3A00402, 0xE2800C01, 0xE28F1001, 0xE12FFF11)
    arm9 += struct.pack('<4H', 0x6802, 0x3201, 0x6002, 0xE7FB)
    arm9 += bytes(0x40 - len(arm9))
    arm7 = struct.pack('<8I', 0xE3A00638, 0xE2800C01, 0xE5902000, 0xE2822001, 0xE5802000, 0xEAFFFFFB, 0, 0)
    header = bytearray(0x4000)
    header[0:12] = b'RRPLUSTEST2\0'
    header[0x0C:0x10] = b'RRP2'
    header[0x10:0x12] = b'01'
    struct.pack_into('<8I', header, 0x20, 0x8000, 0x02000000, 0x02000000, len(arm9),
                     0x8200, 0x03800000, 0x03800000, len(arm7))
    struct.pack_into('<II', header, 0x60, 0x00586000, 0x001808F8)
    struct.pack_into("<II", header, 0x80, 0x8400, 0x4000)
    header[0xC0:0xC0 + 156] = bytes((i * 7 + 3) & 0xFF for i in range(156))
    struct.pack_into('<H', header, 0x15C, 0xCF56)
    struct.pack_into('<H', header, 0x15E, crc16(header[:0x15E]))
    rom = bytearray(0x10000)
    rom[:0x4000] = header
    rom[0x8000:0x8000 + len(arm9)] = arm9
    rom[0x8200:0x8200 + len(arm7)] = arm7
    return bytes(rom)


if __name__ == '__main__':
    open(sys.argv[1] if len(sys.argv) > 1 else 'rrp_test2.nds', 'wb').write(build())
