"""Find where a core keeps guest CPU registers: values that must all sit within a small window."""
import os, re, struct, subprocess, sys, time
core, rom = sys.argv[1], sys.argv[2]
want = [int(x, 16) for x in sys.argv[3].split(',')]          # 16-bit values to find together
pcs = {int(x, 16) for x in sys.argv[4].split(',')}             # PC values the loop cycles through
p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', rom, '60'], stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
for l in p.stdout:
    if l.startswith('ready'): break
time.sleep(0.3)
path = os.path.realpath(f'../cores/{core}_libretro.so')
rows = [l.split() for l in open(f'/proc/{p.pid}/maps')]
base = min(int(r[0].split('-')[0], 16) for r in rows if len(r) > 5 and r[5] == path)
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
spans = []
for r in rows:
    if not r[1].startswith('rw'): continue
    a, b = (int(x, 16) for x in r[0].split('-'))
    name = r[5] if len(r) > 5 else ''
    if name in ('[stack]', '[vvar]') or name.startswith('/usr') or name.startswith('/lib'): continue
    if b - a > 256 << 20: continue
    spans.append((a, b, name))
hits = []
for a, b, name in spans:
    try: d = os.pread(fd, b - a, a)
    except OSError: continue
    first = struct.pack('<H', want[0])
    i = d.find(first)
    while i >= 0:
        window = d[max(0, i - 64):i + 64]
        if all(struct.pack('<H', v) in window for v in want[1:]):
            hits.append((a + i, name))
        i = d.find(first, i + 1)
print('struct candidates:', [(hex(h), hex(h - base) if n == path or not n else n[-20:]) for h, n in hits[:10]])
for h, n in hits[:4]:
    lo = h - 64
    samples = []
    for _ in range(25):
        samples.append(os.pread(fd, 160, lo)); time.sleep(0.013)
    for off in range(0, 158, 1):
        vals = {struct.unpack_from('<H', s, off)[0] for s in samples}
        if vals and vals <= pcs and len(vals) >= 1:
            print(f'   PC field? {hex(lo + off)} (core+{hex(lo + off - base)}) values {sorted(map(hex, vals))}')
    print('   dump', samples[-1][32:112].hex())
os.close(fd); p.terminate(); p.wait()
