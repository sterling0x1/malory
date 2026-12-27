import asyncio, sys
sys.path[:0] = ['/tmp/mtest3/Malory', '/tmp/mtest3/Malory/vendor']
import main
async def go():
    p = main.Plugin(); await p._main()
    r = await p.malory_pcsx2('code_patch_save', {'address': '0x00100110', 'text': 'nop', 'name': 'Boot test'}); print('save', r['ok'], r.get('error'))
    await p.malory_pcsx2('code_live_undo_all', {})       # running game back to original; boot must re-apply
    await p._unload()
asyncio.run(go())
