"""Minimal Dreamcast ELF (SH-4 LE), hand-encoded: marker at 0x8C100000, counter at 0x8C100100."""
import struct
BASE = 0x8C010000
def movl_pc(n, disp):  return 0xD000 | n << 8 | disp           # mov.l @(disp*4,PC),Rn
def movl_st(m, n):     return 0x2002 | n << 8 | m << 4         # mov.l Rm,@Rn
def movl_ld(m, n):     return 0x6002 | n << 8 | m << 4         # mov.l @Rm,Rn
def add_imm(i, n):     return 0x7000 | n << 8 | (i & 0xFF)     # add #i,Rn
def bra(d):            return 0xA000 | (d & 0xFFF)             # bra (PC+4+2d)
NOP = 0x0009
lits = [0x8C100000, 0x8C100100] + list(struct.unpack('<4I', b'MALORY-LAB-TEST!')) + [0xA4A40044 + 0x01000000 * n for n in range(4)]
# code: r1 = marker addr, r2 = counter addr, r0 = scratch; r8..r11 distinctive
code = []
def lit_index(v): return lits.index(v)
# literal pool placed after code at an aligned address; mov.l @(disp,PC): addr = (PC & ~3) + 4 + disp*4
body = [('lit', 1, 0x8C100000), ('lit', 2, 0x8C100100)]
for i, w in enumerate(struct.unpack('<4I', b'MALORY-LAB-TEST!')):
    body += [('lit', 0, w), ('st', 0, 1)]
    if i < 3: body += [('add', 4, 1)]
for n in range(4): body += [('lit', 8 + n, 0xA4A40044 + 0x01000000 * n)]
body += [('loop',), ('ld', 2, 3), ('add', 1, 3), ('st', 3, 2), ('nop',), ('nop',), ('bra_loop',), ('nop',)]
n_insn = sum(1 for b in body if b[0] != 'loop')
pool_at = BASE + ((n_insn * 2 + 3) & ~3) + 4
words, loop_at, pc = [], None, BASE
for b in body:
    if b[0] == 'loop': loop_at = pc; continue
    if b[0] == 'lit': words.append(movl_pc(b[1], (pool_at + 4 * lit_index(b[2]) - ((pc & ~3) + 4)) // 4))
    elif b[0] == 'st': words.append(movl_st(b[1], b[2]))
    elif b[0] == 'ld': words.append(movl_ld(b[1], b[2]))
    elif b[0] == 'add': words.append(add_imm(b[1], b[2]))
    elif b[0] == 'nop': words.append(NOP)
    elif b[0] == 'bra_loop': words.append(bra((loop_at - (pc + 4)) // 2))
    pc += 2
code = b''.join(struct.pack('<H', w) for w in words)
code += bytes(pool_at - BASE - len(code)) + b''.join(struct.pack('<I', v) for v in lits)
ehsize, phentsize = 52, 32
names = b'\0.text\0.shstrtab\0'
off_names = 0x100 + len(code)
off_sh = (off_names + len(names) + 3) & ~3
elf = bytearray(off_sh + 3 * 40)
elf[0x100:0x100 + len(code)] = code
elf[off_names:off_names + len(names)] = names
elf[0:16] = b'\x7fELF\x01\x01\x01' + bytes(9)
struct.pack_into('<HHIIIIIHHHHHH', elf, 16, 2, 42, 1, BASE, ehsize, off_sh, 0, ehsize, phentsize, 1, 40, 3, 2)
sh = lambda name, typ, flags, addr, off, size: struct.pack('<IIIIIIIIII', name, typ, flags, addr, off, size, 0, 0, 4, 0)
elf[off_sh:off_sh + 120] = bytes(40) + sh(1, 1, 6, BASE, 0x100, len(code)) + sh(7, 3, 0, 0, off_names, len(names))
struct.pack_into('<IIIIIIII', elf, ehsize, 1, 0x100, BASE, BASE, len(code), len(code), 7, 4)
open('roms/lab.elf.dc', 'wb').write(elf)
import shutil; shutil.copy('roms/lab.elf.dc', 'roms/dclab.elf')
print('dc elf', len(elf), 'bytes; loop at', hex(loop_at), 'store at', hex(loop_at + 4))
