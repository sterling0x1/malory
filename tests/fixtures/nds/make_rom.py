#!/usr/bin/env python3
"""Builds rrp_test.nds: a tiny original ARM9 homebrew for Malory melonDS tests (no copyrighted data).

ARM9 (loaded at 0x02000000) increments the word at 0x02000100 forever:
    02000000 mov r0, #0x02000000
    02000004 add r0, r0, #0x100
    02000008 ldr r2, [r0]        <- loop
    0200000c add r2, r2, #1
    02000010 str r2, [r0]        <- the store a write watch must find (next PC 0x02000014)
    02000014 b   0x02000008
ARM7 spins on `b .`.  Header title RRPLUSTEST, game code RRPT, valid header CRC16.
Usage: make_rom.py [out.nds]
"""
import struct
import sys


def crc16(data, init=0xFFFF):
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def build():
    arm9 = struct.pack('<6I', 0xE3A00402, 0xE2800C01, 0xE5902000, 0xE2822001, 0xE5802000, 0xEAFFFFFB)
    arm9 += bytes(0x40 - len(arm9))
    arm7 = struct.pack('<I', 0xEAFFFFFE) + bytes(0x1C)
    header = bytearray(0x4000)
    header[0:12] = b'RRPLUSTEST\0\0'
    header[0x0C:0x10] = b'RRPT'
    header[0x10:0x12] = b'01'
    struct.pack_into('<8I', header, 0x20, 0x8000, 0x02000000, 0x02000000, len(arm9),
                     0x8200, 0x037F8000, 0x037F8000, len(arm7))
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
    open(sys.argv[1] if len(sys.argv) > 1 else 'rrp_test.nds', 'wb').write(build())
