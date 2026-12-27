"""Build a tiny GameCube .dol for the Dolphin lab (no devkitPPC needed). GPL-3.0-or-later.

Counters it keeps changing (all at 0x80400000 +):
  +0x00 word  bumped in `bump` (stw), +0x10 half (sth), +0x12 byte (stb)
  +0x04 word  loop counter (stw in the main loop)
  +0x20 float (stfs) and +0x28 double (stfd) from the counter
  +0x40.. a 16-byte block copied word by word in `copy` (same offset 0 store, twice, in one block)
  +0x50 stw with a base register set in the same block (Dolphin folds the address: offset 0 on the host)
  +0x58 stwx with both registers known in the block, +0x64 stwu whose base is not known in the block
Usage: python3 mkdol.py out.dol
"""
import re
import struct
import sys

sys.path[:0] = [__file__.rsplit('/tools/', 1)[0] + '/vendor']
import keystone  # noqa: E402

ENTRY = 0x80003100
SRC = '''
start:
    lis r31, 0x8040
    lis r28, 0x8040
    ori r28, r28, 0x40
    li r30, 0
    lis r3, 0x4330
    stw r3, 0x30(r31)
loop:
    bl bump
    addi r30, r30, 1
    stw r30, 4(r31)
    stw r30, 0x34(r31)
    lfd f1, 0x30(r31)
    stfd f1, 0x28(r31)
    frsp f2, f1
    stfs f2, 0x20(r31)
    lis r29, 0x8040
    stw r30, 0x50(r29)
    li r27, 0x58
    stwx r30, r29, r27
    addi r26, r31, 0x60
    stwu r30, 4(r26)
    bl copy
    lis r3, 0x0004
    mtctr r3
delay:
    bdnz delay
    b loop
bump:
    lwz r4, 0(r31)
    addi r4, r4, 1
    stw r4, 0(r31)
    sth r4, 0x10(r31)
    stb r4, 0x12(r31)
    blr
copy:
    mr r5, r28
    lwz r6, 0(r31)
    stw r6, 0(r5)
    addi r5, r5, 4
    stw r30, 0(r5)
    addi r5, r5, 4
    stw r6, 0(r5)
    blr
'''


def main(out):
    ks = keystone.Ks(keystone.KS_ARCH_PPC, keystone.KS_MODE_PPC32 + keystone.KS_MODE_BIG_ENDIAN)
    source = re.sub(r'\b[rf](\d+)\b', r'\1', SRC)        # Keystone wants bare register numbers
    code = bytes(ks.asm(source, ENTRY)[0])
    text = code + b'\0' * (-len(code) % 32)
    header = bytearray(0x100)
    struct.pack_into('>I', header, 0x00, 0x100)            # text0 file offset
    struct.pack_into('>I', header, 0x48, ENTRY)            # text0 address
    struct.pack_into('>I', header, 0x90, len(text))        # text0 size
    struct.pack_into('>II', header, 0xD8, 0x80400000, 0x1000)   # bss
    struct.pack_into('>I', header, 0xE0, ENTRY)            # entry point
    open(out, 'wb').write(bytes(header) + text)
    print(f'{out}: {len(code) // 4} instructions at 0x{ENTRY:08X}')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'malory-lab.dol')


APPLOADER = '''
entry:
    lis 6, 0x8120
    ori 6, 6, init - 0x81200000
    stw 6, 0(3)
    lis 6, 0x8120
    ori 6, 6, main - 0x81200000
    stw 6, 0(4)
    lis 6, 0x8120
    ori 6, 6, close - 0x81200000
    stw 6, 0(5)
    blr
init:
    blr
main:
    lis 6, 0x8120
    ori 6, 6, state - 0x81200000
    lwz 7, 0(6)
    cmpwi 7, 0
    bne done
    li 7, 1
    stw 7, 0(6)
    lis 7, 0x8000
    ori 7, 7, {entry}
    stw 7, 0(3)
    lis 7, 0
    ori 7, 7, {size}
    stw 7, 0(4)
    lis 7, 1
    stw 7, 0(5)
    li 3, 1
    blr
done:
    li 3, 0
    blr
close:
    lis 3, 0x8000
    ori 3, 3, {entry}
    blr
state:
    .long 0
'''
ISO_ENTRY = 0x80004000          # Dolphin's HLE boot hands the apploader its pointer slots at 0x80003100


def make_iso(out, game_id=b'MLRY01', name=b'Malory Lab'):
    """A minimal GameCube disc: header + apploader that loads the lab program to 0x80004000 (disc 0x10000)."""
    ks = keystone.Ks(keystone.KS_ARCH_PPC, keystone.KS_MODE_PPC32 + keystone.KS_MODE_BIG_ENDIAN)
    code = bytes(ks.asm(re.sub(r'\b[rf](\d+)\b', r'\1', SRC), ISO_ENTRY)[0])
    code += b'\0' * (-len(code) % 32)
    loader = bytes(ks.asm(APPLOADER.replace('{size}', str(len(code))).replace('{entry}', str(ISO_ENTRY & 0xFFFF)),
                          0x81200000)[0])
    loader += b'\0' * (-len(loader) % 32)
    disc = bytearray(0x20000)
    disc[0:6] = game_id
    struct.pack_into('>I', disc, 0x1C, 0xC2339F3D)                  # GameCube disc magic
    disc[0x20:0x20 + len(name)] = name
    struct.pack_into('>III', disc, 0x420, 0, 0x8000, 0x0C)          # DOL offset (unused), FST offset, FST size
    struct.pack_into('>I', disc, 0x42C, 0x0C)                       # max FST size
    disc[0x2440:0x2450] = b'2026/12/06\0\0\0\0\0\0'
    struct.pack_into('>III', disc, 0x2450, 0x81200000, len(loader), 0)
    disc[0x2460:0x2460 + len(loader)] = loader
    struct.pack_into('>BBBBII', disc, 0x8000, 1, 0, 0, 0, 0, 1)     # FST: root directory, 1 entry
    disc[0x10000:0x10000 + len(code)] = code
    open(out, 'wb').write(bytes(disc))
    print(f'{out}: GameCube disc {game_id.decode()} with {len(code) // 4} words of lab code')
