import os, re, subprocess, sys, time, pickle
out = {}
for mode in ('Interpreter', 'CachedInterpreter', 'Recompiler'):
    p = subprocess.Popen(['./harness', '../cores/swanstation_libretro.so', os.path.abspath('roms/lab.exe'), '100', 'swanstation_GPU_Renderer=Software', 'swanstation_CPU_ExecutionMode=' + mode], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys', HARNESS_NOGL='1', HARNESS_NOPTRS='1'))
    base = None
    for l in p.stdout:
        m = re.match(r'core .* image (0x[0-9a-f]+)-(0x[0-9a-f]+)', l)
        if m: base, end = int(m[1], 16), int(m[2], 16)
        if l.startswith('ready'): break
    fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
    path = os.path.realpath('../cores/swanstation_libretro.so')
    data = {}
    for l in open(f'/proc/{p.pid}/maps'):
        r = l.split()
        a, b = (int(x, 16) for x in r[0].split('-'))
        if r[1].startswith('rw') and base <= a < end:
            try: data[a - base] = os.pread(fd, b - a, a)
            except OSError: pass
    out[mode] = data; os.close(fd); p.kill(); p.wait()
I, C, R = out['Interpreter'], out['CachedInterpreter'], out['Recompiler']
for off in I:
    if off not in C or off not in R: continue
    a, b, c = I[off], C[off], R[off]
    for k in range(min(len(a), len(b), len(c))):
        if a[k] == 0 and b[k] == 1 and c[k] == 2:
            print(hex(off + k), a[k-4:k+5].hex(), b[k-4:k+5].hex(), c[k-4:k+5].hex())
