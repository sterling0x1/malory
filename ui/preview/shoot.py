# Dev-only: screenshot the preview harness at Deck QAM width.
import sys, asyncio, http.server, threading, functools, os
from playwright.async_api import async_playwright
ROOT=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','..'))
OUT=sys.argv[1] if len(sys.argv)>1 else '/tmp/rp-shots'
os.makedirs(OUT,exist_ok=True)
H=functools.partial(http.server.SimpleHTTPRequestHandler,directory=ROOT)
class Q(http.server.ThreadingHTTPServer): pass
srv=Q(('127.0.0.1',8765),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
H.log_message=lambda *a:None
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch()
    errors=[]
    async def shot(name, query='', steps=None, h=900):
      pg=await b.new_page(viewport={'width':330,'height':h},device_scale_factor=2)
      pg.on('pageerror',lambda e:errors.append(f'{name}: {e}'))
      pg.on('console',lambda m:errors.append(f'{name} console.{m.type}: {m.text}') if m.type=='error' else None)
      await pg.goto(f'http://127.0.0.1:8765/ui/preview/index.html{query}')
      await pg.wait_for_timeout(500)
      if steps:
        for s in steps: await s(pg); await pg.wait_for_timeout(350)
      await pg.screenshot(path=f'{OUT}/{name}.png',full_page=True)
      await pg.close()
    click=lambda text: (lambda pg: pg.get_by_role('button',name=text,exact=True).first.click())
    tab=lambda text: (lambda pg: pg.get_by_role('tab',name=text,exact=True).first.click())
    async def first_scan(pg):
      await pg.evaluate("()=>{}")
      await click('First scan')(pg)
    await shot('01-find-exact')
    await shot('02-inspect',steps=[tab('Inspect')])
    await shot('03-debug',steps=[tab('Debug')],h=1100)
    await shot('04-library',steps=[tab('Library')])
    await shot('05-library-pointers',steps=[tab('Library'),click('Pointers')],h=1000)
    await shot('06-library-patches',steps=[tab('Library'),click('Patches')])
    await shot('07-find-unknown',steps=[click('Unknown')])
    await shot('08-find-mgba',steps=[click('mGBA')])
    await shot('09-find-switch',steps=[click('Switch')],h=1000)
    await shot('10-settings',steps=[click('Settings')])
    await shot('11-nogame','?nogame=1')
    await shot('12-disclaimer','?disclaimer=1')
    await shot('13-results','?results=1',h=1300)
    await shot('14-address','?results=1',steps=[lambda pg: pg.locator('.address-item-wrap').first.dispatch_event('contextmenu')],h=1000)
    await shot('15-address-edit','?results=1',steps=[lambda pg: pg.locator('.address-item-wrap').first.dispatch_event('contextmenu'),click('Edit value')],h=900)
    await shot('16-find-3ds','?az=1',steps=[click('3DS')],h=1100)
    await shot('17-find-3ds-new','',steps=[click('3DS')],h=1000)
    await shot('18-3ds-sheet','?az=1',steps=[click('3DS'),lambda pg: pg.locator('.rp-az-row').first.click(),click('Copy Gateway cheat')],h=1100)
    await shot('19-debug-3ds','?hit=1',steps=[tab('Debug'),click('3DS')],h=1300)
    await shot('20-debug-3ds-code','?hit=1',steps=[tab('Debug'),click('3DS'),click('Open in Code'),lambda pg: pg.locator('.rp-az-insn').nth(3).click()],h=1500)
    await shot('21-inspect-3ds','',steps=[tab('Inspect'),click('3DS')],h=1000)
    await shot('22-debug-3ds-keep-playing','?cont=1',steps=[tab('Debug'),click('3DS')],h=1500)
    await b.close()
    print('\n'.join(errors) or 'no page errors')
asyncio.run(main())
