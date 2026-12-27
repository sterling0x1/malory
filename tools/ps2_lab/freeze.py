import asyncio, sys, time
sys.path[:0] = ['/tmp/mtest3/Malory', '/tmp/mtest3/Malory/vendor']
import main, malory_pcsx2 as ps2
async def go():
    p = main.Plugin(); await p._main()
    inst = ps2.locate_instance(ps2.running_pcsx2()[0][0])
    rd = lambda a, n: ps2.read_big(inst.pid, inst.base + a, n).hex()
    ps2.write_process(inst.pid, inst.base + 0x303000, bytes.fromhex('11223344'))
    print('select', (await p.malory_pcsx2('select-process', {'pid': inst.pid})).get('ok'))
    print('first', (await p.malory_pcsx2('first', {'mode': 'exact', 'type': 2, 'value': '1'})).get('ok'))
    r = await p.malory_pcsx2('poke', {'address': '0x00303002', 'bits': 16, 'value': 0xBEEF}); print('poke', r.get('ok'), r.get('error'))
    print('after poke 0x303000:', rd(0x303000, 4))
    for sw in (getattr(p, '_values', None),):
        r = await p.malory_values('pcsx2', 'freeze', {'address': '0x00301232', 'type': 2, 'value': '500'}) if hasattr(p, 'malory_values') else None
        print('freeze', r)
    for _ in range(5):
        time.sleep(0.2); print(' held?', int.from_bytes(bytes.fromhex(rd(0x301232, 2)), 'little'))
    await p._unload()
asyncio.run(go())
