"""Where a PS1 core keeps the R3000 registers: s0..s7 = 0x500n550n (lab.exe), then PC-like words near."""
import os, re, struct, subprocess, sys, time
core = sys.argv[1]
opts = ['swanstation_GPU_Renderer=Software', 'swanstation_CPU_ExecutionMode=' + os.environ.get('PS1CPU', 'Interpreter')]
p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', os.path.abspath('roms/lab.exe'), '200'] + opts,
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                     env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys', HARNESS_NOGL='1', HARNESS_NOPTRS='1'))
base = None
for l in p.stdout:
    m = re.match(r'core .* image (0x[0-9a-f]+)', l)
    if m: base = int(m[1], 16)
    if l.startswith('ready'): break
time.sleep(0.5)
fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
needle = struct.pack('<8I', *[(0x5000 + n) << 16 | (0x5500 + n) for n in range(8)])
for l in open(f'/proc/{p.pid}/maps'):
    r = l.split()
    if not r[1].startswith('rw'): continue
    a, b = (int(x, 16) for x in r[0].split('-'))
    if b - a > 600 << 20: continue
    try: d = os.pread(fd, b - a, a)
    except OSError: continue
    i = d.find(needle)
    while i >= 0:
        R = a + i - 16 * 4
        rel = R - base
        print('r[0] at', hex(R), ('core+%#x' % rel) if 0 <= rel < 0x8000000 else (r[5] if len(r) > 5 else 'anon'))
        blob = os.pread(fd, 0x400, R - 0x100)
        for k in range(0, len(blob) - 3, 4):
            v = struct.unpack_from('<I', blob, k)[0]
            if 0x80010000 <= v <= 0x800100A0:
                print('   pc-like at r+%#x = %#x' % (k - 0x100, v))
        i = d.find(needle, i + 1)
os.close(fd); p.kill(); p.wait()
