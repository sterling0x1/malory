import asyncio, os, struct, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
import malory_retroarch as ra
from malory_bridge import MaloryBridge
from malory_session import process_start
ra.retroarch_start = lambda pid: process_start(pid)
mode = sys.argv[1] if len(sys.argv) > 1 else 'pure_interpreter'
async def main():
    p = subprocess.Popen(['./harness', '../cores/mupen64plus_next_libretro.so', 'roms/lab.z64', '60', 'mupen64plus-rdp-plugin=angrylion', 'mupen64plus-rsp-plugin=hle', f'mupen64plus-cpucore={mode}'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
    for l in p.stdout:
        if l.startswith('ready'): break
    time.sleep(0.5)
    b = ra.bind(p.pid, process_start(p.pid)); rows = ra._maps(p.pid); mem = ra._Memory(p.pid, rows)
    needle = struct.pack('<4q', *[(0x5000 + n) << 16 | (0x5500 + n) for n in range(4)])
    hits = []
    for r in rows:
        if not r.mode.startswith('rw') or r.end - r.start > 600 << 20 or r.path.startswith(('/usr', '/lib')): continue
        try: d = os.pread(mem.fd, r.end - r.start, r.start)
        except OSError: continue
        i = d.find(needle)
        while i >= 0: hits.append(r.start + i - 16 * 8); i = d.find(needle, i + 1)
    print(mode, 'regs[] candidates', [(hex(h), 'core+%#x' % (h - b.core.start)) for h in hits])
    if not hits: return p.terminate()
    regs = hits[0]
    t0 = struct.unpack('<q', mem.read(regs + 8 * 8, 8))[0]
    print('  t0', hex(t0 & 0xFFFFFFFF), 'sp', hex(struct.unpack('<q', mem.read(regs + 29 * 8, 8))[0] & 0xFFFFFFFF))
    # PC: u32/u64 near regs holding a value in the loop (0xA40000A0..0xA40000C8)
    def scan_pc(blob, base):
        out = []
        for k in range(0, len(blob) - 3, 4):
            v = struct.unpack_from('<I', blob, k)[0]
            if 0x80001000 <= v <= 0x80001020: out.append((base + k - regs, hex(v)))
        return out
    lo = b.core.start + 0x9000000 if False else regs - 0x40000
    print('  PC-like near regs', scan_pc(mem.read(lo, 0x80000), lo)[:10])
    br = MaloryBridge(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bin', 'reglatch'), '/tmp/rl')
    await br.request('select', {'pid': p.pid, 'starttime': process_start(p.pid)}); await br.request('debug_attach', {})
    host = b.layout.regions[0].host + 0x300
    print('  watch_set', await br.request('watch_set', {'slot': 0, 'address': f'0x{host:X}', 'length': 4, 'mode': 'write', 'max_hits': 6, 'seconds': 5,
        'captures': [{'address': f'0x{b.core.start + 0x675b048:X}', 'length': 8}, {'address': f'0x{regs:X}', 'length': 272}]}))
    await asyncio.sleep(1.0)
    evs = (await br.request('debug_events', {}))['result']; print('  kinds', [e.get('kind') for e in evs][:8])
    for e in evs:
        if e.get('kind') == 'watchpoint':
            pcb = bytes.fromhex(e['captures'][0]); rb = bytes.fromhex(e['captures'][1])
            print('  hit: pc field', pcb.hex(), 't1', hex(struct.unpack_from('<q', rb, 9 * 8)[0] & 0xFFFFFFFF))
    await br.request('debug_detach', {}); p.terminate(); p.wait()
asyncio.run(main())
