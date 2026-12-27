from playwright.sync_api import sync_playwright
import os,http.server,threading,shutil
from pathlib import Path
os.chdir(Path(__file__).resolve().parents[2])
assert Path('ui/preview/harness.js').exists(), 'Build the preview harness first'
class Handler(http.server.SimpleHTTPRequestHandler):
 def log_message(self,*a):pass
srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
threading.Thread(target=srv.serve_forever,daemon=True).start()
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.getenv('CHROMIUM') or shutil.which('chromium'))
 for mode in ['route','normal','old','zoom','throw','large']:
  p=b.new_page(viewport={'width':1280,'height':800})
  p.set_default_timeout(3000)
  errors=[]
  p.on('pageerror', lambda e:errors.append(e))
  if mode in ('old','large'):p.add_init_script('HTMLElement.prototype.showPopover=undefined')
  if mode=='throw':p.add_init_script('HTMLElement.prototype.showPopover=()=>{throw Error()}')
  p.goto(f'http://127.0.0.1:{srv.server_port}/ui/preview/index.html'+('?route=1' if mode=='route' else ''))
  p.add_style_tag(content='.qam{position:absolute;right:0;top:0;transform:translateZ(0);contain:paint;overflow:hidden;'+('zoom:0.8' if mode=='zoom' else 'zoom:1.25' if mode=='large' else '')+'}')
  expand=p.get_by_text('R3 · Fullscreen',exact=True)
  expand.wait_for()
  p.evaluate("window.panelRoot=document.querySelector('.rp8')")
  expand.click()
  p.wait_for_timeout(300)
  def boxes():
   return p.evaluate("""()=>['.malory-wide','.rp-shell','.malory-columns','.malory-side'].map(s=>{let e=document.querySelector(s),r=e.getBoundingClientRect();return [r.x,r.y,r.width,r.height,e.scrollHeight]})""")
  for width,height in [(1280,800),(1280,720),(1920,1080),(800,600)]:
   p.set_viewport_size({'width':width,'height':height})
   p.wait_for_timeout(60)
   root,shell,columns,side=boxes()
   assert all(abs(a-b)<1 for a,b in zip(root,[0,0,width,height])),(mode,root)
   assert side[0]>width/2 and side[0]+side[2]<=width,(mode,side)
   assert abs(side[1]+side[3]-shell[1]-shell[3])<1,(mode,side,shell)
   assert p.evaluate("document.elementFromPoint(2,2).closest('.malory-wide')!==null")
  if mode=='route':
   assert p.evaluate("window.routePath==='/malory/workspace' && !document.querySelector('.malory-route').closest('.qam')")
  p.get_by_text('R3 · Back' if mode=='route' else 'R3 · Compact',exact=True).click()
  expand.wait_for()
  if mode=="route":assert p.evaluate("!window.routePath && !document.querySelector('.malory-route')")
  else:assert p.evaluate("panelRoot===document.querySelector('.rp8') && panelRoot.offsetWidth<=330 && !panelRoot.open && !panelRoot.hasAttribute('popover')")
  expand.click()
  p.locator('.malory-wide').wait_for()
  p.keyboard.press('Escape')
  expand.wait_for()
  assert not errors,errors
  print(mode,'passed')
  p.close()
 b.close()
