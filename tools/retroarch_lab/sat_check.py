import os, re, subprocess, sys, time
frames = sys.argv[1] if len(sys.argv) > 1 else '900'
p = subprocess.Popen(['./harness', '../cores/mednafen_saturn_libretro.so', os.path.abspath('roms/satlab.cue'), frames] + sys.argv[2:], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys', HARNESS_NOGL='1', HARNESS_NOPTRS='1'))
ram = None
for l in p.stdout:
    m = re.match(r'mem system (0x[0-9a-f]+)', l)
    if m: ram = int(m[1], 16)
    if l.startswith('ready'): break
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
d = os.pread(fd, 0x200000, ram)
for pat in (b'MALORY-LAB-TEST!', b'AMOLYRL-BAT-SE!T', b'MALORY', b'SEGA SEGASATURN', b'ESAGS GESASUTNR', b'For USA', b'oF rSU'):
    print(pat, [hex(m.start()) for m in re.finditer(re.escape(pat), d)][:4])
hi = d[0x100000:]
print('high wram nonzero bytes', sum(1 for b in hi if b), 'low', sum(1 for b in d[:0x100000] if b))
os.close(fd); p.kill(); p.wait()
