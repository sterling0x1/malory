"""Optional offline smoke: pip install playwright; playwright install chromium; npm run build first."""
import os
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    handler = lambda *a, **kw: Quiet(*a, directory=str(root), **kw)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as pw:
            args = {}
            if os.environ.get("CHROMIUM_BIN"):
                args["executable_path"] = os.environ["CHROMIUM_BIN"]
            browser = pw.chromium.launch(headless=True, **args)
            for query in ("", "?results=1"):
                page = browser.new_page()
                errors, requests = [], []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("request", lambda r: requests.append(r.url))
                page.goto(f"http://127.0.0.1:{server.server_port}/ui/preview/{query}")
                page.get_by_text("Mock Game", exact=True).wait_for()
                assert "Malory 0.9.6" in page.locator("body").inner_text()
                if query: page.get_by_text("MockGame.exe", exact=False).first.wait_for()
                for title in ("Debug", "Inspect", "Library", "Find"):
                    page.get_by_text(title, exact=True).first.click()
                    assert page.locator("#panel").inner_text().strip()
                assert not errors, errors
                assert not [u for u in requests if urlsplit(u).hostname not in (None, "127.0.0.1")], requests
                page.close()
            browser.close()
        print("PASS: both mock routes; four-tab navigation; no external requests or page errors")
    finally:
        server.shutdown()
        server.server_close()
