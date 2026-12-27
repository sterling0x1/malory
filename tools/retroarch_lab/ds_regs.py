import asyncio, os, re, struct, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from malory_bridge import MaloryBridge
from malory_session import process_start
opt = sys.argv[1:]
async def main():
    p = subprocess.Popen(['./harness', '../cores/desmume_libretro.so', 'roms/lab.nds', '60'] + opt, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1', HARNESS_SYSDIR='/tmp/rasys'))
    ram = core = None
    for l in p.stdout:
        m = re.match(r'mem system (0x[0-9a-f]+)', l)
        if m: ram = int(m[1], 16)
        m = re.match(r'core .* image (0x[0-9a-f]+)', l)
        if m: core = int(m[1], 16)
        if l.startswith('ready'): break
    fd = os.open(f'/proc/{p.pid}/mem', os.O_RDONLY)
    needle = struct.pack('<5I', *[(0xA0 + n) << 24 | n << 4 for n in range(4, 9)])
    hits = []
    for l in open(f'/proc/{p.pid}/maps'):
        r = l.split()
        if not r[1].startswith('rw'): continue
        a, b = (int(x, 16) for x in r[0].split('-'))
        if b - a > 600 << 20: continue
        try: d = os.pread(fd, b - a, a)
        except OSError: continue
        i = d.find(needle)
        while i >= 0: hits.append(a + i - 16); i = d.find(needle, i + 1)
    print('R[] candidates', [('core+%#x' % (h - core)) for h in hits])
    R = hits[0]
    pre = struct.unpack('<4I', os.pread(fd, 16, R - 16))
    print('  before R[]: proc_ID, instruction, instruct_adr, next_instruction =', [hex(x) for x in pre], 'R15', hex(struct.unpack('<I', os.pread(fd, 4, R + 60))[0]))
    br = MaloryBridge(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bin', 'reglatch'), '/tmp/rl')
    await br.request('select', {'pid': p.pid, 'starttime': process_start(p.pid)}); await br.request('debug_attach', {})
    await br.request('watch_set', {'slot': 0, 'address': f'0x{ram + 0x100100:X}', 'length': 4, 'mode': 'write', 'max_hits': 4, 'seconds': 5,
        'captures': [{'address': f'0x{R - 16:X}', 'length': 16 + 68}]})
    await asyncio.sleep(1.0)
    for e in (await br.request('debug_events', {}))['result']:
        if e.get('kind') == 'watchpoint':
            v = struct.unpack('<21I', bytes.fromhex(e['captures'][0]))
            print('  hit: instruct_adr', hex(v[2]), 'next', hex(v[3]), 'R3', hex(v[4 + 3]), 'R15', hex(v[4 + 15]), 'cpsr', hex(v[20]))
    await br.request('debug_detach', {}); p.terminate(); p.wait()
asyncio.run(main())
