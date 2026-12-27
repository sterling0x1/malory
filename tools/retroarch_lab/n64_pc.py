import os, struct, subprocess, sys, time, array
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import malory_retroarch as ra
from malory_session import process_start
ra.retroarch_start = lambda pid: process_start(pid)
mode = sys.argv[1]
p = subprocess.Popen(['./harness', '../cores/mupen64plus_next_libretro.so', 'roms/lab.z64', '60', 'mupen64plus-rdp-plugin=angrylion', 'mupen64plus-rsp-plugin=hle', f'mupen64plus-cpucore={mode}'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
for l in p.stdout:
    if l.startswith('ready'): break
time.sleep(0.5)
b = ra.bind(p.pid, process_start(p.pid)); rows = ra._maps(p.pid); mem = ra._Memory(p.pid, rows)
spans = ra._core_rw_spans(rows, b.core)
cand = None
for k in range(6):
    found = set()
    for a, e in spans:
        d = mem.read(a, e - a)
        arr = array.array('I', d[:len(d) // 4 * 4])
        for i, v in enumerate(arr):
            if 0x80001000 <= v <= 0x8000101C: found.add((a + 4 * i, v))
    addrs = {a for a, v in found}
    cand = addrs if cand is None else cand & addrs
    if k == 0: print('first sample', len(found))
    vals = {a: v for a, v in found}
    time.sleep(0.037)
print('stable-range candidates', [(('core+%#x' % (a - b.core.start)), hex(vals.get(a, 0))) for a in sorted(cand)][:12])
print('regs at core+0x925c148; distance', [hex(a - (b.core.start + 0x925c148)) for a in sorted(cand)][:12])
p.terminate(); p.wait()
