import asyncio, os, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from malory_bridge import MaloryBridge
from malory_session import process_start
import malory_retroarch as ra
ra.retroarch_start = lambda pid: process_start(pid)

async def main():
    p = subprocess.Popen(['./harness', '../cores/snes9x_libretro.so', 'roms/prof.sfc', '60'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, HARNESS_STAY='1'))
    for l in p.stdout:
        if l.startswith('ready'): break
    b = ra.bind(p.pid, process_start(p.pid))
    host = b.layout.regions[0].host + 0x10
    regs = b.core.start + 0x62d750
    os.makedirs('/tmp/rl', exist_ok=True)
    br = MaloryBridge(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bin', 'reglatch'), '/tmp/rl')
    print(await br.request('select', {'pid': p.pid, 'starttime': process_start(p.pid)}))
    print(await br.request('debug_attach', {}))
    t = time.time()
    print(await br.request('watch_set', {'slot': 0, 'address': f'0x{host:X}', 'length': 1, 'mode': 'write', 'max_hits': 20, 'seconds': 10,
                                         'captures': [{'address': f'0x{host:X}', 'length': 1}, {'address': f'0x{regs:X}', 'length': 20}]}))
    await asyncio.sleep(1.0)
    ev = await br.request('debug_events', {})
    evs = ev.get('result') or []
    print('events', len(evs), f'{time.time()-t:.2f}s')
    for e in [e for e in evs if e.get('kind') == 'watchpoint'][:3]:
        c = e.get('captures')
        r = bytes.fromhex(c[1])
        print(' value', c[0], 'PC', hex(int.from_bytes(r[16:18], 'little')), 'A', r[4:6][::-1].hex(), 'X', r[10:12][::-1].hex(), 'rip', e.get('rip'))
    print([e.get('kind') for e in evs][:12])
    await br.request('debug_detach', {})
    p.terminate(); p.wait()
asyncio.run(main())
