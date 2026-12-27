import os, struct, subprocess, sys, time
core, rom = sys.argv[1], sys.argv[2]
needle = struct.pack('<' + 'I' * 4, *[int(x, 16) for x in sys.argv[3].split(',')])
p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', rom, '60'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
for l in p.stdout:
    if l.startswith('ready'): break
time.sleep(0.3)
path = os.path.realpath(f'../cores/{core}_libretro.so')
rows = [l.split() for l in open(f'/proc/{p.pid}/maps')]
base = min(int(r[0].split('-')[0], 16) for r in rows if len(r) > 5 and r[5] == path)
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
for r in rows:
    if not r[1].startswith('rw'): continue
    a, b = (int(x, 16) for x in r[0].split('-'))
    if b - a > 256 << 20: continue
    try: d = os.pread(fd, b - a, a)
    except OSError: continue
    i = d.find(needle)
    while i >= 0:
        blob = d[i - 0x20:i + 0x80]
        print(hex(a + i), 'core+' + hex(a + i - base), (r[5] if len(r) > 5 else '')[-12:])
        for k in range(0, len(blob), 4): print(f' {k-0x20:+03x}:{struct.unpack_from("<I", blob, k)[0]:08x}', end='' if (k // 4) % 8 != 7 else '\n')
        print()
        i = d.find(needle, i + 1)
os.close(fd); p.terminate(); p.wait()
