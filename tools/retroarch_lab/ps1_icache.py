import os, re, struct, subprocess, sys, time
core = sys.argv[1]
opts = ['swanstation_GPU_Renderer=Software', 'swanstation_CPU_ExecutionMode=Interpreter']
p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', os.path.abspath('roms/lab.exe'), '200'] + opts, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys', HARNESS_NOGL='1', HARNESS_NOPTRS='1'))
base = None
for l in p.stdout:
    m = re.match(r'core .* image (0x[0-9a-f]+)', l)
    if m: base = int(m[1], 16)
    if l.startswith('ready'): break
time.sleep(0.3)
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
needle = struct.pack('<3I', 0x8d090100, 0x25290001, 0xad090100) if len(sys.argv) < 3 else None
for l in open(f'/proc/{p.pid}/maps'):
    r = l.split()
    if not r[1].startswith('rw'): continue
    a, b = (int(x, 16) for x in r[0].split('-'))
    if b - a > 600 << 20: continue
    try: d = os.pread(fd, b - a, a)
    except OSError: continue
    if needle is None:
        pat = re.compile(re.escape(struct.pack('<I', 0x8d090100)) + b'.{4}' + re.escape(struct.pack('<I', 0x25290001)) + b'.{4}' + re.escape(struct.pack('<I', 0xad090100)), re.S)
        for m in pat.finditer(d):
            rel = a + m.start() - base
            print('interleaved at', hex(a + m.start()), ('core+%#x' % rel) if 0 <= rel < 0x8000000 else 'other', d[m.start()-4:m.start()+24].hex())
        continue
    i = d.find(needle)
    while i >= 0:
        rel = a + i - base
        print('loop words at', hex(a + i), ('core+%#x' % rel) if 0 <= rel < 0x8000000 else (r[5] if len(r) > 5 else 'anon'))
        i = d.find(needle, i + 1)
if len(sys.argv) < 3 and base:
    st = base + 0x66F50C
    tags = struct.unpack('<16I', os.pread(fd, 64, st + 0x5EC)); print('tags?', [hex(t) for t in tags])
os.close(fd); p.kill(); p.wait()
