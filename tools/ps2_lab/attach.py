import asyncio, sys, time
sys.path[:0] = ['/tmp/mtest3/Malory', '/tmp/mtest3/Malory/vendor']
import main
async def go():
    p = main.Plugin(); await p._main()
    d = p._ps2_debug
    orig = d.bridge.request
    async def spy(action, args):
        r = await orig(action, args)
        if action not in ('debug_events',): print('  ', round(time.time() % 100, 2), action, r.get('ok'), str(r.get('error') or '')[:80])
        return r
    d.bridge.request = spy
    r = await p.malory_pcsx2('watch_start', {'address': '0x00301232', 'length': 2}); print('start', r.get('ok'), r.get('error'))
    await p.malory_pcsx2('watch_stop', {})
    await p._unload()
asyncio.run(go())
