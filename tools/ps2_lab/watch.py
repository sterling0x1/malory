import asyncio, json, sys, time
sys.path[:0] = ['/tmp/mtest3/Malory', '/tmp/mtest3/Malory/vendor']
import main
async def go(address, length, secs):
    p = main.Plugin(); await p._main()
    print('probe', json.dumps((await p.malory_pcsx2('watch_probe', {}))['result'], indent=0)[:900])
    r = await p.malory_pcsx2('watch_start', {'address': address, 'length': length, 'mode': 'write'}); print('start', r.get('ok'), r.get('error'))
    t = time.time()
    while time.time() - t < secs:
        await asyncio.sleep(1); r = await p.malory_pcsx2('watch_hits', {})
    w = r['result']['watch']
    print('hits', w['hits'], 'running', w['running'], 'ended', w['ended'], 'value', w['value'])
    for s in w['sites']:
        print(' ', s['count'], s.get('pc'), s.get('instruction'), s.get('verified'), s.get('note'), s.get('host_text'), s.get('block'),
              [c['pc'] + ' ' + c['text'] for c in s.get('candidates', [])])
    print('stop', (await p.malory_pcsx2('watch_stop', {})).get('ok'))
    await p._unload()
asyncio.run(go(sys.argv[1], int(sys.argv[2]), float(sys.argv[3])))
