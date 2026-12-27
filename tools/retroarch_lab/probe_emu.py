import os, re, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from malory_x86_emu import Emulator, EmuError, dynamic_symbols

OPTS = {'swanstation': ['swanstation_GPU_Renderer=Software', 'swanstation_CPU_ExecutionMode=' + os.environ.get('PS1CPU', 'Interpreter')], 'mupen64plus_next': ['mupen64plus-rdp-plugin=angrylion', 'mupen64plus-rsp-plugin=hle', 'mupen64plus-cpucore=pure_interpreter']}
def run(core, rom):
    env = dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys')
    extra = sys.argv[-1].split() if False else []
    p = subprocess.Popen(['./harness', f'../cores/{core}_libretro.so', rom, '120'] + OPTS.get(core, []), stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, env=env)
    truth = {}
    t0 = time.time()
    while time.time() - t0 < 60:
        line = p.stdout.readline()
        if not line:
            break
        m = re.match(r'mem (\w+) (0x[0-9a-f]+) size (0x[0-9a-f]+)', line)
        if m:
            truth[m[1]] = (int(m[2], 16), int(m[3], 16))
        if line.startswith('ready'):
            break
    time.sleep(0.5)
    path = os.path.realpath(f'../cores/{core}_libretro.so')
    rows = [l.split() for l in open(f'/proc/{p.pid}/maps')]
    segs = [(int(r[0].split('-')[0], 16), int(r[0].split('-')[1], 16), int(r[2], 16)) for r in rows if len(r) > 5 and r[5] == path]
    base = min(s for s, e, o in segs if o == 0)
    end = max(e for s, e, o in segs)
    fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
    read = lambda a, n: os.pread(fd, n, a)
    syms = dynamic_symbols(path, {'retro_get_memory_data', 'retro_get_memory_size'})
    out = {}
    for name, ident in (('save', 0), ('system', 2), ('video', 3)):
        try:
            ptr = Emulator(read, base, end).call(base + syms['retro_get_memory_data'], ident)
            size = Emulator(read, base, end).call(base + syms['retro_get_memory_size'], ident)
            out[name] = (ptr, size)
        except EmuError as exc:
            out[name] = ('ERR', str(exc)[:90])
    marker = 'none'
    if isinstance(out.get('system', ('ERR',))[0], int):
        ptr, size = out['system']
        blob = os.pread(fd, size, ptr)
        m = b'MALORY-LAB-TEST!'
        swapped = b''.join(m[i+1:i+2] + m[i:i+1] for i in range(0, 16, 2))
        swapped4 = b''.join(m[i:i+4][::-1] for i in range(0, 16, 4))
        if m in blob: marker = f'+{blob.index(m):#x}'
        elif swapped4 in blob: marker = f'+{blob.index(swapped4):#x} (32-bit words swapped)'
        elif swapped in blob: marker = f'+{blob.index(swapped):#x} (byteswapped)'
    os.close(fd)
    p.terminate(); p.wait()
    ok = all(out.get(k) == v for k, v in truth.items())
    print(f'{core:18} {"MATCH" if ok else "DIFF "} marker={marker} truth={ {k: (hex(a), hex(b)) for k, (a, b) in truth.items()} }')
    if not ok:
        print('                   emu=', {k: v if v[0] == 'ERR' else (hex(v[0]), hex(v[1])) for k, v in out.items()})

for pair in sys.argv[1:]:
    core, rom = pair.split(':')
    run(core, f'roms/lab.{rom}')
