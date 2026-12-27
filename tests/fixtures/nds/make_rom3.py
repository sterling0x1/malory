#!/usr/bin/env python3
"""Builds rrp_test3.nds: like rrp_test.nds, but the counters live on pages that contain NO code.

Why it matters: melonDS's JIT write-protects 4 KiB pages that hold compiled code, so a store to data sitting in the same
page as code takes the slow path (through the main mapping). Real games keep data and code on different pages, where the
JIT stores through its per-CPU fastmem views instead. rrp_test.nds only ever exercised the slow path.

ARM9 (0x02000000):                          ARM7 (0x03800000):
  00 mov r0, #0x02000000                      00 mov r0, #0x03800000
  04 add r0, r0, #0x100000                    04 add r0, r0, #0x8000
  08 ldr r2, [r0]      <- loop                08 ldr r2, [r0]      <- loop
  0c add r2, r2, #1                           0c add r2, r2, #1
  10 str r2, [r0]                             10 str r2, [r0]
  14 b 0x08                                   14 b 0x08
Counters: ARM9 word at 0x02100000, ARM7 word at 0x03808000.   Usage: make_rom3.py [out.nds]
"""
import struct
import sys

from make_rom import crc16


def build():
    arm9 = struct.pack('<6I', 0xE3A00402, 0xE2800601, 0xE5902000, 0xE2822001, 0xE5802000, 0xEAFFFFFB)
    arm9 += bytes(0x40 - len(arm9))
    arm7 = struct.pack('<6I', 0xE3A00638, 0xE2800C80, 0xE5902000, 0xE2822001, 0xE5802000, 0xEAFFFFFB)
    arm7 += bytes(0x40 - len(arm7))
    header = bytearray(0x4000)
    header[0:12] = b'RRPLUSTEST3\0'
    header[0x0C:0x10] = b'RRP3'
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
    open(sys.argv[1] if len(sys.argv) > 1 else 'rrp_test3.nds', 'wb').write(build())
