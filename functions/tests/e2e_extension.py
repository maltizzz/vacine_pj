"""End-to-end test of the Vacine Watch extension in a real (headless) Chrome.

Loads the unpacked extension into a throwaway profile over the DevTools pipe, drives the demo
pages the way a person would, and checks which warnings the extension raised. Standard library only.

  python3 functions/tests/e2e_extension.py [--shots DIR]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent     # the vacine checkout
sys.path.insert(0, str(ROOT / "main" / "extension" / "demo"))
import serve  # noqa: E402

CHROME = os.environ.get("CHROME") or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
SITE = f"http://localhost:{serve.SITE_PORT}"
LOOKALIKE = "xn--80ak6aa92e.com"      # "apple" spelled in Cyrillic letters


class Chrome:
    """Minimal DevTools-protocol client over --remote-debugging-pipe (JSON messages separated by NUL)."""

    def __init__(self, profile: str, extra: tuple = ()):
        to_chrome_r, self._w = os.pipe()
        self._r, from_chrome_w = os.pipe()

        def wire():                       # child: the protocol lives on fds 3 (in) and 4 (out)
            os.dup2(to_chrome_r, 100)
            os.dup2(from_chrome_w, 101)
            os.dup2(100, 3)
            os.dup2(101, 4)

        self.proc = subprocess.Popen(
            [CHROME, "--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
             f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check", "--disable-gpu",
             "--window-size=1100,820", *extra, "about:blank"],
            preexec_fn=wire, pass_fds=(3, 4), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(to_chrome_r)
        os.close(from_chrome_w)
        self._id = 0
        self._buf = b""

    def _read(self, timeout: float):
        import select
        end = time.time() + timeout
        while b"\0" not in self._buf:
            left = end - time.time()
            if left <= 0 or not select.select([self._r], [], [], left)[0]:
                raise TimeoutError("no reply from Chrome")
            chunk = os.read(self._r, 1 << 16)
            if not chunk:
                raise RuntimeError("Chrome closed the pipe")
            self._buf += chunk
        msg, self._buf = self._buf.split(b"\0", 1)
        return json.loads(msg)

    def call(self, method: str, params: dict | None = None, session: str | None = None, timeout: float = 20):
        self._id += 1
        msg = {"id": self._id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self._w, json.dumps(msg).encode() + b"\0")
        while True:
            reply = self._read(timeout)
            if reply.get("id") == self._id:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error'].get('message')}")
                return reply.get("result", {})

    def open(self, url: str) -> str:
        target = self.call("Target.createTarget", {"url": url})["targetId"]
        session = self.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.call("Page.enable", session=session)
        self.call("Runtime.enable", session=session)
        return session

    def js(self, session: str, expr: str, gesture: bool = False):
        r = self.call("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True,
                                           "userGesture": gesture}, session)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("text", "") + " " +
                               str(r["exceptionDetails"].get("exception", {}).get("description", "")))
        return r["result"].get("value")

    def type(self, session: str, selector: str, text: str):
        self.js(session, f"document.querySelector({json.dumps(selector)}).focus()")
        self.call("Input.insertText", {"text": text}, session)

    def shot(self, session: str, path: Path, width: int = 0, height: int = 0):
        if width:
            self.call("Emulation.setDeviceMetricsOverride",
                      {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": False}, session)
        data = self.call("Page.captureScreenshot", {"format": "png"}, session)["data"]
        path.write_bytes(base64.b64decode(data))

    def close(self):
        try:
            self.call("Browser.close", timeout=5)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", help="folder for screenshots")
    a = ap.parse_args()
    shots = Path(a.shots) if a.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    if serve.start(quiet=True) is None:
        print("(using the demo server that is already running)")
    profile = tempfile.mkdtemp(prefix="vacine-e2e-")
    # A lookalike address cannot be registered for a test: point one at the demo server inside this Chrome only.
    chrome = Chrome(profile, (f"--host-resolver-rules=MAP {LOOKALIKE} 127.0.0.1",))
    failures = []
    try:
        ext_id = chrome.call("Extensions.loadUnpacked", {"path": str(ROOT / "main" / "extension")})["id"]
        time.sleep(1.5)                                       # let the service worker register
        targets = chrome.call("Target.getTargets")["targetInfos"]
        worker = next(t for t in targets if t["type"] == "service_worker" and ext_id in t["url"])
        sw = chrome.call("Target.attachToTarget", {"targetId": worker["targetId"], "flatten": True})["sessionId"]

        def signals_by_page() -> dict:
            store = chrome.js(sw, "chrome.storage.session.get(null)") or {}
            out = {}
            for key, items in store.items():
                for s in items:
                    out.setdefault(s["page"] + "|" + key, []).append(s)
            return out

        def popup_shot(url, path):
            pop = chrome.open(url)
            chrome.call("Emulation.setDeviceMetricsOverride",
                        {"width": 372, "height": 120, "deviceScaleFactor": 2, "mobile": False}, pop)
            time.sleep(0.6)
            chrome.shot(pop, path, 372, int(chrome.js(pop, "document.body.getBoundingClientRect().height")))

        def run(name, page, act, expect, site=SITE, wait=1.5):
            session = chrome.open(f"{site}/{page}")
            time.sleep(0.8)
            act(session)
            time.sleep(wait)
            mine = []
            tab_key = None
            for key, items in (chrome.js(sw, "chrome.storage.session.get(null)") or {}).items():
                if key not in seen_tabs:
                    tab_key, mine = key, items
            if tab_key:
                seen_tabs.add(tab_key)
            got = sorted({(s["type"], s["data"]) for s in mine})
            ok = got == sorted(expect)
            print(f"{'PASS' if ok else 'FAIL'}  {name}: expected {sorted(expect)}, got {got}"
                  + ("" if not mine else "   via " + ", ".join(sorted({s['via'] for s in mine}))))
            if not ok:
                failures.append(name)
            if shots:
                chrome.shot(session, shots / f"ext-{name}.png")
                if tab_key:
                    popup_shot(f"chrome-extension://{ext_id}/popup.html?tab={tab_key[3:]}", shots / f"ext-{name}-popup.png")
            return session

        guide = [t for t in targets if t["url"].endswith("/guide.html")]
        print(f"{'PASS' if guide else 'FAIL'}  guide: the How to use page opens on first install")
        if not guide:
            failures.append("guide")
        if shots:
            g = chrome.open(f"chrome-extension://{ext_id}/guide.html")
            time.sleep(0.5)
            chrome.call("Emulation.setDeviceMetricsOverride", {"width": 820, "height": 600, "deviceScaleFactor": 1, "mobile": False}, g)
            chrome.shot(g, shots / "ext-guide.png", 820, int(chrome.js(g, "document.documentElement.scrollHeight")))

        seen_tabs: set = set()
        run("login", "login.html",
            lambda s: chrome.type(s, "#pw", "correct-horse-42"),
            [("exfil", "password")])
        run("checkout", "checkout.html",
            lambda s: (chrome.type(s, "#card", "4242 4242 4242 4242"), chrome.js(s, "document.querySelector('#cvc').focus()")),
            [("exfil", "card")])
        run("verify", "verify.html",
            lambda s: chrome.js(s, "document.querySelector('#robot').click()", gesture=True),
            [("clipboard", "obfuscated")])
        run("safe", "safe.html",
            lambda s: (chrome.type(s, "#pw", "correct-horse-42"),
                       chrome.js(s, "document.querySelector('#copy').click()", gesture=True),
                       chrome.js(s, "document.querySelector('form').requestSubmit()")),
            [])

        # The page checks added in 0.3: nothing is typed, the page itself is what is wrong.
        nothing = lambda s: None
        boxes = "document.querySelectorAll('body > div[style*=\"2147483647\"]').length"
        chat = run("ai-chat", "chat.html",
                   lambda s: chrome.js(s, "document.querySelector('#ask').click()", gesture=True),
                   [("ai-exfil", "image")])
        tokens = run("unsigned-token", "tokens.html", nothing, [("weak-token", "alg-none")])
        token = run("token-in-address", "token.html#access_token=demo-0123456789abcdef0123456789abcdef&token_type=bearer",
                    nothing, [("token-url", "token")])
        run("sign-in-without-state", "signin.html?response_type=code&client_id=risky-shop&redirect_uri=https%3A%2F%2Fshop.example.com%2Fcallback",
            nothing, [("oauth", "no-state")])
        run("sign-in-with-state", "signin.html?response_type=code&client_id=risky-shop&state=k3&redirect_uri=https%3A%2F%2Fshop.example.com%2Fcallback",
            nothing, [])
        run("hidden-ai-text", "hidden.html", nothing, [("ai-hidden", "instructions")], wait=2.2)
        run("key-in-page", "leak.html", nothing, [("page-secret", "key")])
        run("lookalike-address", "index.html", nothing, [("lookalike", "confusable")], site=f"http://{LOOKALIKE}:{serve.SITE_PORT}")

        def check(name, ok, detail=""):
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f": {detail}" if detail else ""))
            if not ok:
                failures.append(name)

        check("warning-shows-a-box", chrome.js(chat, boxes) == 1 and chrome.js(tokens, boxes) == 1, "a warning draws the box on the page")
        check("notice-shows-no-box", chrome.js(token, boxes) == 0, "a notice stays in the popup")
        levels = {s["type"]: s["level"] for items in (chrome.js(sw, "chrome.storage.session.get(null)") or {}).values() for s in items}
        check("levels", all(levels.get(t) == "yellow" for t in ("token-url", "oauth", "ai-hidden", "page-secret"))
              and all(levels.get(t) == "red" for t in ("ai-exfil", "weak-token", "lookalike", "exfil", "clipboard")), str(levels))
        secret = "sk_live_"
        stored = json.dumps(chrome.js(sw, "chrome.storage.session.get(null)"))
        check("no-values-kept", secret not in stored and "demo-0123456789" not in stored and "Demo Street" not in stored,
              "signals hold the kind of thing seen, never the token, key or text")

        if shots:                                             # the popup in its quiet state
            popup_shot(f"chrome-extension://{ext_id}/popup.html?tab=999999", shots / "ext-popup-quiet.png")

        # The on/off switch in the popup: off silences everything, on brings the warnings back.
        pop = chrome.open(f"chrome-extension://{ext_id}/popup.html?tab=999999")
        time.sleep(0.6)
        check("switch-starts-on", chrome.js(pop, "document.querySelector('#power').getAttribute('aria-checked')") == "true")
        chrome.js(pop, "document.querySelector('#power').click()")
        time.sleep(0.8)
        check("switch-off-popup", chrome.js(pop, "document.querySelector('#headline').textContent") == "Vacine Watch is off"
              and chrome.js(pop, "document.querySelector('#power').getAttribute('aria-checked')") == "false")
        check("switch-off-badge", chrome.js(sw, "chrome.action.getBadgeText({})") == "off")
        check("switch-off-clears", not [k for k in (chrome.js(sw, "chrome.storage.session.get(null)") or {}) if k.startswith("tab")],
              "warnings collected before are cleared")
        if shots:
            chrome.shot(pop, shots / "ext-popup-off.png", 372, int(chrome.js(pop, "document.body.getBoundingClientRect().height")))
        seen_tabs.clear()
        off_page = run("off-login", "login.html",
                       lambda s: chrome.type(s, "#pw", "correct-horse-42"),
                       [])
        check("switch-off-no-box", chrome.js(off_page, "document.querySelectorAll('body > div[style*=\"2147483647\"]').length") == 0,
              "no warning box on the page")
        chrome.js(pop, "document.querySelector('#power').click()")
        time.sleep(0.8)
        check("switch-on-badge", chrome.js(sw, "chrome.action.getBadgeText({})") == "")
        on_page = run("on-again-login", "login.html",
                      lambda s: chrome.type(s, "#pw", "correct-horse-42"),
                      [("exfil", "password")])
        check("switch-on-box", chrome.js(on_page, "document.querySelectorAll('body > div[style*=\"2147483647\"]').length") == 1,
              "the warning box is back")
    finally:
        chrome.close()
        shutil.rmtree(profile, ignore_errors=True)

    print("\n" + ("All extension scenarios behaved as expected." if not failures else f"FAILED: {', '.join(failures)}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
