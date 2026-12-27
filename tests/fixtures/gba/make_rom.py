"""Build tests/fixtures/gba/rrp_test.gba: a tiny GBA program for debugger-backend tests.

Memory map of the program (all addresses are GBA guest addresses):
  0x08000000  ARM  b start
  0x080000C0  ARM  start/main loop (see MAIN below)
  0x08000200  Thumb routine  thumb_fn: reads 0x02000100, writes 0x02000104
  0x03000000  ARM  routine copied from ROM at boot: 'mov r6,#7 ; bx lr' (patchable RAM code)
  0x02000100  money   (u32, starts 5000, main loop subtracts 10 each pass)
  0x02000104  counter (u32, Thumb routine stores money+1 here)
Not a game, no copyrighted data; assembled with the bundled Keystone.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from malory_eden_guest import _arm64_assembler  # noqa: E402

MAIN = """
start:
    mov r0, #0x02000000
    add r0, r0, #0x100
    mov r1, #0x1000
    add r1, r1, #0x388
    str r1, [r0]
    mov r4, #0x08000000
    add r4, r4, #0x300
    mov r5, #0x03000000
    ldmia r4, {r6, r7}
    stmia r5, {r6, r7}
main:
    ldr r2, [r0]
    sub r2, r2, #10
    str r2, [r0]
    mov r3, #0x08000000
    add r3, r3, #0x200
    add r3, r3, #1
    mov lr, pc
    bx r3
    mov r5, #0x03000000
    mov lr, pc
    bx r5
    b main
"""
THUMB = """
    ldr r2, [r0, #0]
    adds r2, #1
    str r2, [r0, #4]
    bx lr
"""
IWRAM = """
    mov r6, #7
    bx lr
"""


def build():
    ks = _arm64_assembler()
    arm = ks.Ks(ks.KS_ARCH_ARM, ks.KS_MODE_ARM)
    thumb = ks.Ks(ks.KS_ARCH_ARM, ks.KS_MODE_THUMB)
    rom = bytearray(0x400)
    entry, _ = arm.asm('b 0x080000c0', 0x08000000)
    rom[0:4] = bytes(entry)
    rom[0xA0:0xAC] = b'RRPLUSTEST\0\0'
    rom[0xAC:0xB0] = b'RRPT'
    rom[0xB0:0xB2] = b'01'
    rom[0xB2] = 0x96
    rom[0xBD] = (-sum(rom[0xA0:0xBD]) - 0x19) & 0xFF
    main, _ = arm.asm(MAIN, 0x080000C0)
    rom[0xC0:0xC0 + len(main)] = bytes(main)
    t, _ = thumb.asm(THUMB, 0x08000200)
    rom[0x200:0x200 + len(t)] = bytes(t)
    iw, _ = arm.asm(IWRAM, 0x03000000)
    rom[0x300:0x300 + len(iw)] = bytes(iw)
    return bytes(rom)


if __name__ == '__main__':
    out = Path(__file__).with_name('rrp_test.gba')
    out.write_bytes(build())
    print('wrote', out, out.stat().st_size)
