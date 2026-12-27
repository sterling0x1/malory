from playwright.sync_api import sync_playwright
import http.server,threading,os,shutil
from pathlib import Path
os.chdir(Path(__file__).resolve().parents[2])
class Handler(http.server.SimpleHTTPRequestHandler):
 def log_message(self,*a):pass
srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
threading.Thread(target=srv.serve_forever,daemon=True).start()
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.getenv('CHROMIUM') or shutil.which('chromium'))
 p=b.new_page(viewport={'width':1280,'height':800})
 p.set_default_timeout(3000)
 errors=[]
 p.on('pageerror', lambda e:errors.append(e))
 p.goto(f'http://127.0.0.1:{srv.server_port}/ui/preview/index.html?results=1&watch=1&route=1')
 p.get_by_text("Debug",exact=True).first.click()
 p.wait_for_timeout(200)

 p.locator('.rp-hit-list .rp-unified-result-row').first.click()
 p.get_by_text('Compare',exact=True).first.click()
 p.wait_for_timeout(1600)
 print('polls',p.evaluate('window.polls'),errors)
 assert p.locator('.rp-hit-card').evaluate('e=>e.clientWidth===e.scrollWidth')
 assert p.evaluate('window.polls')==1
 assert not errors
 b.close()
