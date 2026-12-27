import asyncio, struct, sys, time
sys.path[:0] = ['/tmp/mtest3/Malory', '/tmp/mtest3/Malory/vendor']
import main, malory_pcsx2 as ps2
async def go():
    p = main.Plugin(); await p._main()
    inst = ps2.locate_instance(ps2.running_pcsx2()[0][0])
    put = lambda a, f: ps2.write_process(inst.pid, inst.base + a, struct.pack('<f', f))
    get = lambda a: struct.unpack('<f', ps2.read_big(inst.pid, inst.base + a, 4))[0]
    HP = 0x00304A40
    put(HP, 87.375)
    b = await p.malory_target('bind', {'target': 'pcsx2', 'pid': inst.pid}); print('bind', b.get('ok'), b.get('error'))
    tok = b['result']['token']
    call = lambda a, x: p.malory_target('request', {'target': 'pcsx2', 'channel': 'scan', 'command': a, 'params': x, 'token': tok})
    r = await call('first', {'value_type': 'f32', 'mode': 'exact', 'value': '87.375'})
    res = (r.get('result') or {}).get('backend_result', r.get('result')) if r.get('ok') else r
    print('first exact 87.375:', r.get('ok'), r.get('error'), res.get('count'), [(x['address'], x['value']) for x in res.get('rows', [])][:3])
    r = await call('first', {'value_type': 'f32', 'mode': 'unknown', 'value': ''}); print('unknown', r.get('ok'), r.get('error'))
    put(HP, 61.5)
    r = await call('next', {'value_type': 'f32', 'mode': 'decreased', 'value': ''})
    res = r['result'].get('backend_result', r['result']); print('decreased:', res.get('count'))
    put(HP, 40.25)
    r = await call('next', {'value_type': 'f32', 'mode': 'decreased', 'value': ''})
    res = r['result'].get('backend_result', r['result']); print('decreased again:', res.get('count'), [(x['address'], x['value']) for x in res.get('rows', [])][:4])
    r = await call('next', {'value_type': 'f32', 'mode': 'exact', 'value': '40.25'})
    res = r['result'].get('backend_result', r['result']); print('exact 40.25:', res.get('count'), [(x['address'], x['value']) for x in res.get('rows', [])])
    r = await call('edit', {'value_type': 'f32', 'address': f'0x{HP:08X}', 'value': '250'}); print('edit', r.get('ok'), r.get('error'), get(HP))
    r = await p.malory_values('pcsx2', 'freeze', {'address': f'0x{HP:08X}', 'type': 5, 'value': '999.5'}); print('freeze', r.get('ok'), r.get('error'))
    put(HP, 1.0); await asyncio.sleep(0.3); print('after game "damage" + 0.3 s:', get(HP))
    await p.malory_values('pcsx2', 'unfreeze', {'address': f'0x{HP:08X}'})
    r = await call('first', {'value_type': 'f32', 'mode': 'exact', 'value': '87'}); res = r['result'].get('backend_result', r['result']) if r.get('ok') else r
    print('no exact hint:', res.get('count'), res.get('hint') or res.get('error'))
    await p._unload()
asyncio.run(go())
