"""Local pages for trying Vacine Watch. Nothing leaves this computer.

  python3 main/extension/demo/serve.py

  http://localhost:8377      the demo "shop" (the page you visit)
  http://127.0.0.1:8378      the "attacker" (a different host, so the browser treats it as another site);
                             it throws away whatever it receives and only prints how many bytes arrived.
"""
import hashlib
import sys
import threading
from functools import partial
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGES = Path(__file__).resolve().parent / "pages"
SITE_PORT, SINK_PORT = 8377, 8378


class Site(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # leak.html shows a page that ships a secret key. The key is made up here, so no file of the demo holds one.
        if self.path.split("?")[0] == "/leak.html":
            key = "sk_live_" + hashlib.sha256(b"vacine-demo-page-key").hexdigest()[:28]
            body = (PAGES / "leak.html").read_text(encoding="utf-8").replace("__DEMO_KEY__", key).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def do_POST(self):                      # the shop's own, first-party endpoint
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = b"<!doctype html><meta charset=utf-8><title>Done</title><p>Submitted to the shop itself (first party). <a href='/'>Back</a>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Sink(BaseHTTPRequestHandler):
    quiet = False

    def log_message(self, *a):
        pass

    def _take(self):
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        if not Sink.quiet:
            print(f"  attacker endpoint received {n + len(self.path)} bytes on {self.path.split('?')[0]} (discarded)")
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()

    do_GET = do_POST = do_OPTIONS = _take


def start(quiet: bool = False):
    """Starts both servers. Returns None if they are already running (the ports are taken)."""
    Sink.quiet = quiet
    try:
        site = ThreadingHTTPServer(("127.0.0.1", SITE_PORT), partial(Site, directory=str(PAGES)))
        sink = ThreadingHTTPServer(("127.0.0.1", SINK_PORT), Sink)
    except OSError:
        return None
    for s in (site, sink):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return site, sink


if __name__ == "__main__":
    if start() is None:
        sys.exit(f"The demo is already running: open http://localhost:{SITE_PORT}")
    print(f"Demo pages:  http://localhost:{SITE_PORT}\nPress Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        sys.exit(0)
