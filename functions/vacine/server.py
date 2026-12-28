"""The local web interface.

It can read scan results and apply fixes, so it is locked down: loopback only, a random token that
every API call must carry, a Host-header check against DNS rebinding, JSON-only POSTs, and a strict
Content-Security-Policy (the page builds its DOM with textContent, never HTML strings).
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import fixes
from .core import CASES, HOME, ROOT, tilde
from .engine import Scan

UI = ROOT / "main" / "web"   # the same page also runs on its own, without this server (see main/web/app.js)
STATIC = {"/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
          "/app.js": ("app.js", "text/javascript"), "/scan.js": ("scan.js", "text/javascript"),
          "/catalog.js": ("catalog.js", "text/javascript"), "/rules.js": ("rules.js", "text/javascript"), "/prompt.js": ("prompt.js", "text/javascript"), "/app.css": ("app.css", "text/css")}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class State:
    def __init__(self, default_path: Path | None):
        self.token = secrets.token_urlsafe(24)
        self.default_path = default_path
        self.scan: Scan | None = None
        self.lock = threading.Lock()

    def start(self, target: Path | None) -> bool:
        with self.lock:
            if self.scan and not self.scan.done:
                return False
            self.scan = Scan(target)
            threading.Thread(target=self.scan.run, daemon=True).start()
            return True


def make_handler(state: State, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "vacine"

        def log_message(self, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj):
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _authorised(self) -> bool:
            if self.headers.get("Host") not in allowed_hosts:
                return False
            return hmac.compare_digest(self.headers.get("X-Vacine-Token", ""), state.token)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if self.headers.get("Host") not in allowed_hosts:
                return self._send(403, b"forbidden", "text/plain")
            if path in STATIC:
                name, ctype = STATIC[path]
                return self._send(200, (UI / name).read_bytes(), ctype)
            if path.startswith("/cases/") and path.endswith(".md") and "/" not in path[7:] and ".." not in path:
                doc = CASES / path[7:]
                if doc.is_file():
                    return self._send(200, doc.read_bytes(), "text/plain")
                return self._send(404, b"not found", "text/plain")
            if path == "/api/state":
                if not self._authorised():
                    return self._json(403, {"error": "forbidden"})
                return self._json(200, {"default_path": tilde(state.default_path) if state.default_path else "",
                                        "scan": state.scan.to_json() if state.scan else None})
            if path == "/api/ls":                      # sub-folders of a folder, for the page's folder chooser
                if not self._authorised():
                    return self._json(403, {"error": "forbidden"})
                raw = (parse_qs(urlsplit(self.path).query).get("path") or [""])[0].strip()
                folder = (Path(raw).expanduser() if raw else (state.default_path or HOME)).resolve()
                if not folder.is_dir():
                    folder = HOME
                try:
                    dirs = sorted((d.name for d in folder.iterdir() if d.is_dir() and not d.name.startswith(".")),
                                  key=str.lower)
                except OSError:
                    return self._json(403, {"error": f"macOS did not allow reading {tilde(folder)}."})
                return self._json(200, {"path": str(folder), "display": tilde(folder), "dirs": dirs,
                                        "parent": str(folder.parent) if folder.parent != folder else None})
            self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if not self._authorised() or "application/json" not in self.headers.get("Content-Type", ""):
                return self._json(403, {"error": "forbidden"})
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 10_000)) or b"{}")
            except ValueError:
                return self._json(400, {"error": "bad request"})

            if self.path == "/api/scan":
                raw = str(body.get("path") or "").strip()
                target = Path(raw).expanduser() if raw else None
                if target is not None and not target.is_dir():
                    return self._json(400, {"error": f"{raw} is not a folder."})
                if not state.start(target.resolve() if target else None):
                    return self._json(409, {"error": "A scan is already running."})
                return self._json(200, {"ok": True})

            if self.path == "/api/fix":
                scan = state.scan
                fix = scan.fixes.get(str(body.get("id"))) if scan and scan.done else None
                if not fix:
                    return self._json(404, {"error": "That fix is no longer available. Scan again."})
                try:
                    done, message = fixes.apply(fix, scan.target)
                except OSError as exc:
                    done, message = False, f"Could not apply: {exc}"
                return self._json(200, {"ok": done, "message": message})

            self._json(404, {"error": "not found"})

    return Handler


def serve(default_path: Path | None, port: int = 0, scan_now: bool = True):
    """Returns (server, url). Port 0 picks a free port."""
    state = State(default_path)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = make_handler(state, port)
    if scan_now:
        state.start(default_path)
    return httpd, f"http://127.0.0.1:{port}/#t={state.token}"
