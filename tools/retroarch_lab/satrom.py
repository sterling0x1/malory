"""Saturn lab disc: IP.BIN whose application initial program (AIP) writes MALORY-LAB-TEST! to high work RAM
(0x06080000), loads r8..r14 with 0xA00n000n, and increments a counter at 0x06080100 forever. The security code
and the US area segment are copied from the BIOS in /tmp/rasys (mpr-17933.bin) at build time, never stored."""
import struct
bios = open('/tmp/rasys/mpr-17933.bin', 'rb').read()
sec = bios[0x6200:0x6F00]
assert sec.endswith(b'ALL RIGHTS RESERVED     ') and len(sec) == 0xD00
area = bios[0x6F40:0x6F60]
assert b'For USA' in area
BASE = 0x06002000
hdr = bytearray(b' ' * 0x100)
def put(at, text): hdr[at:at + len(text)] = text
put(0x00, b'SEGA SEGASATURN '); put(0x10, b'SEGA ENTERPRISES'); put(0x20, b'T-00000   '); put(0x2A, b'V1.000')
put(0x30, b'19940101'); put(0x38, b'CD-1/1  '); put(0x40, b'U         '); put(0x50, b'J               ')
put(0x60, b'MALORY LAB'.ljust(112))
hdr[0xD0:0x100] = bytes(0x30)
aip_at = BASE + 0x100 + len(sec) + len(area)
# --- AIP (SH-2, big-endian), literal pool after the code
code, lits = [], []
def emit(w): code.append(w)
def ldl(n, value):                 # mov.l @(disp,PC),Rn  (patched once the pool position is known)
    lits.append(value); emit(('ldl', n, len(lits) - 1))
marker = struct.unpack('>4I', b'MALORY-LAB-TEST!')
ldl(1, 0x06080000)
for i, w in enumerate(marker):
    ldl(2, w); emit(0x2122 if i == 0 else None) if False else None
    emit(0x2122)                   # mov.l r2,@r1
    emit(0x7104)                   # add #4,r1
for n in range(8, 15):
    ldl(n, 0xA0000000 | (n << 16) | n)
ldl(4, 0x06080100)
loop = len(code)
import os as _os
VARIANT = _os.environ.get('SATVARIANT') == '2'
emit(0x6342)                       # loop: mov.l @r4,r3
emit(0x7301)                       # add #1,r3
if VARIANT:                        # mov.w r3,@(4,r4)... as mov.w r0 form needs r0: use r5 = r4+8 for a byte store
    emit(0x6543)                   # mov r4,r5
    emit(0x7508)                   # add #8,r5
    emit(0x2530)                   # mov.b r3,@r5
    emit(0x0009)
    emit(('bra', loop)); emit(0x2432)   # bra loop; mov.l r3,@r4 (delay slot)
else:
    emit(0x2432)                   # mov.l r3,@r4
    emit(0x0009); emit(0x0009)     # nop; nop
    emit(('bra', loop)); emit(0x0009)  # bra loop; nop
if len(code) % 2: emit(0x0009)
pool = len(code) * 2               # byte offset of the pool from the AIP start (4-aligned: AIP start is)
assert (aip_at + pool) % 4 == 0
out = bytearray()
for i, w in enumerate(code):
    pc = aip_at + 2 * i
    if isinstance(w, tuple) and w[0] == 'ldl':
        target = aip_at + pool + 4 * w[2]
        disp = (target - ((pc & ~3) + 4)) // 4
        assert 0 <= disp < 256
        w = 0xD000 | (w[1] << 8) | disp
    elif isinstance(w, tuple):
        disp = (aip_at + 2 * w[1] - (pc + 4)) // 2
        w = 0xA000 | (disp & 0xFFF)
    out += struct.pack('>H', w)
for v in lits:
    out += struct.pack('>I', v)
ip = hdr + sec + area + out
ip += bytes(-len(ip) % 0x800)
struct.pack_into('>I', ip, 0xE0, len(ip))            # IP size
struct.pack_into('>IIII', ip, 0xE8, 0, 0, 0x06004000, 0x800)
def both16(v): return struct.pack('<H', v) + struct.pack('>H', v)
def both32(v): return struct.pack('<I', v) + struct.pack('>I', v)
def dirent(lba, size, name, flags):
    rec = bytearray(33 + len(name) + (1 - len(name) % 2))
    rec[0] = len(rec); rec[2:10] = both32(lba); rec[10:18] = both32(size)
    rec[18:25] = bytes([94, 1, 1, 0, 0, 0, 0]); rec[25] = flags; rec[28:32] = both16(1)
    rec[32] = len(name); rec[33:33 + len(name)] = name
    return bytes(rec)
SECTORS = 300
iso = bytearray(0x800 * SECTORS)
iso[0:len(ip)] = ip
root_lba, file_lba = 20, 21
first = bytes(0x800)                              # 1st read file (never reached: the AIP loops)
iso[file_lba * 0x800:file_lba * 0x800 + len(first)] = first
root = dirent(root_lba, 0x800, b'\x00', 2) + dirent(root_lba, 0x800, b'\x01', 2) + dirent(file_lba, len(first), b'0.BIN;1', 0)
iso[root_lba * 0x800:root_lba * 0x800 + len(root)] = root
pvd = bytearray(0x800)
pvd[0] = 1; pvd[1:6] = b'CD001'; pvd[6] = 1
pvd[8:40] = b'SEGA SEGASATURN'.ljust(32); pvd[40:72] = b'MALORYLAB'.ljust(32)
pvd[80:88] = both32(SECTORS); pvd[120:124] = both16(1); pvd[124:128] = both16(1); pvd[128:132] = both16(0x800)
pt = bytes([1, 0]) + struct.pack('<I', root_lba) + struct.pack('<H', 1) + b'\x00\x00'
ptm = bytes([1, 0]) + struct.pack('>I', root_lba) + struct.pack('>H', 1) + b'\x00\x00'
pvd[132:140] = both32(len(pt)); pvd[140:144] = struct.pack('<I', 18); pvd[148:152] = struct.pack('>I', 19)
pvd[156:190] = dirent(root_lba, 0x800, b'\x00', 2)
pvd[190:318] = b' ' * 128; pvd[318:446] = b' ' * 128; pvd[446:574] = b' ' * 128; pvd[574:702] = b' ' * 128
pvd[702:739] = b'0.BIN;1'.ljust(37)                # copyright file id
pvd[739:776] = b' ' * 37; pvd[776:813] = b' ' * 37
for at in (813, 830, 847, 864):
    pvd[at:at + 17] = b'0000000000000000' + b'\x00'
pvd[881] = 1
iso[16 * 0x800:17 * 0x800] = pvd
iso[17 * 0x800:17 * 0x800 + 7] = b'\xffCD001\x01'
iso[18 * 0x800:18 * 0x800 + len(pt)] = pt
iso[19 * 0x800:19 * 0x800 + len(ptm)] = ptm
disc = bytes(iso)
name = 'satlab2' if VARIANT else 'satlab'
open(f'roms/{name}.iso', 'wb').write(disc)
open(f'roms/{name}.cue', 'w').write(f'FILE "{name}.iso" BINARY\n  TRACK 01 MODE1/2048\n    INDEX 01 00:00:00\n')
print('AIP at', hex(aip_at), 'counter loop at', hex(aip_at + 2 * loop), 'IP', hex(len(ip)))
