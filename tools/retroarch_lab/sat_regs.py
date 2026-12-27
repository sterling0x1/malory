import os, re, struct, subprocess, sys, time
p = subprocess.Popen(['./harness', '../cores/mednafen_saturn_libretro.so', os.path.abspath('roms/satlab.cue'), '1500'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys', HARNESS_NOGL='1', HARNESS_NOPTRS='1'))
base = None
for l in p.stdout:
    m = re.match(r'core .* image (0x[0-9a-f]+)', l)
    if m: base = int(m[1], 16)
    if l.startswith('ready'): break
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
needle = struct.pack('<7I', *[0xA0000000 | (n << 16) | n for n in range(8, 15)])
for l in open(f'/proc/{p.pid}/maps'):
    r = l.split()
    if not r[1].startswith('rw'): continue
    a, b = (int(x, 16) for x in r[0].split('-'))
    if b - a > 600 << 20: continue
    try: d = os.pread(fd, b - a, a)
    except OSError: continue
    i = d.find(needle)
    while i >= 0:
        R = a + i - 8 * 4
        print('R[0] at', hex(R), 'core+%#x' % (R - base))
        blob = os.pread(fd, 0x200, R)
        w = struct.unpack('<128I', blob)
        print('  R', [hex(x) for x in w[:16]])
        print('  after', [(hex(4 * k), hex(w[k])) for k in range(16, 64) if 0x06002E20 <= w[k] <= 0x06002E60])
        i = d.find(needle, i + 1)
os.close(fd); p.kill(); p.wait()
