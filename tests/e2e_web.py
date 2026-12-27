"""End-to-end test of the web page (web/) in headless Chrome, in both of its modes.

  browser mode  the page on its own. The generated demo project is copied into the browser's private
                file system and scanned through the same directory-handle code a picked folder uses.
                The lights must match what the Python scanner says about the same project.
  desktop mode  the page served by the scanner, using its folder chooser.

  python3 tests/e2e_web.py [--shots DIR]
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import sys
import tempfile
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from e2e_extension import Chrome  # noqa: E402
from vacine import core, demo, repo, tree  # noqa: E402
from vacine.server import serve  # noqa: E402

NEW_CASES = ("access-control", "auth-tokens", "ai-apps", "cloud-containers", "debug-surfaces")   # shared rules only
FOLDER_CASES = {"secrets": repo.secrets, "supply-chain": repo.supply_chain, "insecure-code": repo.insecure_code,
                "ai-agents": repo.ai_agents, "web-skimming": repo.web_skimming,
                **{c: repo.rule_case(c) for c in NEW_CASES}}
EXACT = ("secrets", "insecure-code", "web-skimming") + NEW_CASES      # no machine-level part: titles must match one for one

LOAD_INTO_BROWSER = """
(async (files) => {
  const root = await navigator.storage.getDirectory();
  try { await root.removeEntry("risky-shop", { recursive: true }); } catch (_) {}
  const top = await root.getDirectoryHandle("risky-shop", { create: true });
  for (const [path, b64] of Object.entries(files)) {
    const parts = path.split("/"), name = parts.pop();
    let dir = top;
    for (const p of parts) dir = await dir.getDirectoryHandle(p, { create: true });
    const w = await (await dir.getFileHandle(name, { create: true })).createWritable();
    await w.write(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    await w.close();
  }
  picked = top;                 // what the folder chooser would have returned
  scanPicked();
  return Object.keys(files).length;
})(%s)
"""
READ_REPORT = """
[...document.querySelectorAll('#categories > li')].map((li) => ({
  name: li.querySelector('.cat-name').textContent,
  level: li.querySelector('summary .dot').className.replace('dot ', ''),
  flagged: [...li.querySelectorAll('.finding.red .title, .finding.yellow .title')].map((t) => t.textContent),
}))
"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def wait_done(chrome, s, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        if chrome.js(s, "document.getElementById('scan-btn').textContent") == "Scan again":
            return
        time.sleep(0.4)
    raise TimeoutError("the scan did not finish")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", help="folder for screenshots")
    a = ap.parse_args()
    shots = Path(a.shots) if a.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)

    failures = []

    def check(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   {detail}" if detail else ""))
        if not ok:
            failures.append(name)

    project = demo.make()
    files = {}
    for p in project.rglob("*"):
        rel = p.relative_to(project).as_posix()
        if p.is_file() and (not rel.startswith(".git/") or rel in (".git/index", ".git/config")):
            files[rel] = base64.b64encode(p.read_bytes()).decode()

    static = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(ROOT)))
    threading.Thread(target=static.serve_forever, daemon=True).start()
    profile = tempfile.mkdtemp(prefix="vacine-web-")
    chrome = Chrome(profile)
    try:
        # ---------------------------------------------------------- browser mode
        s = chrome.open(f"http://localhost:{static.server_address[1]}/web/index.html")
        time.sleep(0.8)
        check("browser mode: welcome screen and folder chooser are offered",
              chrome.js(s, "!document.getElementById('welcome').hidden && typeof showDirectoryPicker === 'function'"))
        if shots:
            chrome.shot(s, shots / "web-welcome.png", 900, 560)

        steps = chrome.js(s, "document.querySelectorAll('#welcome .steps li').length")
        chrome.js(s, "document.getElementById('help-btn').click()")
        time.sleep(0.3)
        helped = chrome.js(s, "document.getElementById('help').open && document.querySelectorAll('#help .legend li').length")
        check("instructions: steps on the first screen and a How to use dialog", steps == 3 and helped == 4)
        if shots:
            chrome.shot(s, shots / "web-help.png", 900, 760)
        chrome.js(s, "document.getElementById('help-close').click()")

        chrome.js(s, LOAD_INTO_BROWSER % json.dumps(files))
        wait_done(chrome, s)
        report = {c["name"]: c for c in chrome.js(s, READ_REPORT)}
        t = tree.scan(project)
        catalog = {c["id"]: c["name"] for c in json.loads(core.CATALOG_PATH.read_text())["cases"]}
        for cid, check_fn in FOLDER_CASES.items():
            findings = check_fn(t)
            py_level = core.worst(f.level for f in findings)
            py_titles = sorted(f.title for f in findings if f.level in (core.RED, core.YELLOW))
            js = report[catalog[cid]]
            same = js["level"] == py_level and (sorted(js["flagged"]) == py_titles if cid in EXACT
                                                else set(js["flagged"]) <= set(py_titles))
            check(f"browser mode matches the Python scanner: {cid}", same,
                  f"{js['level']}, {len(js['flagged'])} findings" if same else
                  f"python {py_level} {py_titles}  !=  browser {js['level']} {sorted(js['flagged'])}")
        machine = report[catalog["physical"]]
        check("browser mode: machine-only cases are shown as not checked", machine["level"] == "skip")
        check("browser mode: no secret value appears in the page",
              not chrome.js(s, "document.body.innerText.includes('Q3VACINEDEMO7XYZ')"))

        chrome.js(s, "[...document.querySelectorAll('button')].find((b) => b.textContent === 'Add to .gitignore').click()")
        time.sleep(0.3)
        chrome.js(s, "document.getElementById('confirm-yes').click()")
        time.sleep(0.8)
        written = chrome.js(s, """(async () => {
            const d = await (await navigator.storage.getDirectory()).getDirectoryHandle('risky-shop');
            return (await (await d.getFileHandle('.gitignore')).getFile()).text(); })()""")
        check("browser mode: the fix button wrote .gitignore in the chosen folder", written == ".env\n", repr(written))
        if shots:
            chrome.js(s, "document.querySelectorAll('details').forEach((d) => (d.open = false))")
            chrome.shot(s, shots / "web-browser-mode.png", 900, 800)

        # ------------------------------------- a real folder, by the other two routes
        def lights(session):
            return {c["name"]: c["level"] for c in chrome.js(session, READ_REPORT)}
        expected = {name: c["level"] for name, c in report.items()}
        page = f"http://localhost:{static.server_address[1]}/web/index.html"

        drop = chrome.open(page)
        time.sleep(0.8)
        for kind in ("dragEnter", "dragOver", "drop"):       # a real directory handle, no dialog involved
            chrome.call("Input.dispatchDragEvent", {"type": kind, "x": 300, "y": 300,
                        "data": {"items": [], "files": [str(project)], "dragOperationsMask": 1}}, drop)
        wait_done(chrome, drop)
        got = lights(drop)
        check("browser mode: a real folder dropped on the page is scanned", got == expected,
              "" if got == expected else str({k: (v, expected[k]) for k, v in got.items() if v != expected[k]}))

        basic = chrome.open(page)
        time.sleep(0.8)
        node = chrome.call("DOM.querySelector", {"nodeId": chrome.call("DOM.getDocument", session=basic)["root"]["nodeId"],
                                                 "selector": "#fallback"}, basic)["nodeId"]
        chrome.call("DOM.setFileInputFiles", {"files": [str(project)], "nodeId": node}, basic)
        wait_done(chrome, basic)
        got = lights(basic)
        check("browser mode: the basic folder picker scans a real folder", got == expected,
              "" if got == expected else str({k: (v, expected[k]) for k, v in got.items() if v != expected[k]}))

        blocked = chrome.open(page)
        time.sleep(0.8)
        chrome.js(blocked, "window.showDirectoryPicker = () => Promise.reject(new DOMException('not allowed in this frame', 'SecurityError'))")
        chrome.js(blocked, "document.getElementById('choose-big').click()", gesture=True)
        time.sleep(0.4)
        said = chrome.js(blocked, "document.getElementById('problem').hidden ? '' : document.getElementById('problem').textContent")
        check("browser mode: when the chooser is unavailable the page says why and what to do",
              "SecurityError" in said and "basic folder picker" in said, said[:70])
        if shots:
            chrome.shot(blocked, shots / "web-chooser-unavailable.png", 900, 600)

        # -------------------------------------------------------- opened as a file
        f = chrome.open((ROOT / "web" / "index.html").as_uri())
        time.sleep(0.8)
        check("opened as a plain file: page runs under its own content-security-policy",
              chrome.js(f, "typeof VacineScan === 'object' && VACINE_CATALOG.length === 19 && VACINE_RULES.rules.length > 40 && !document.getElementById('welcome').hidden"))

        # ---------------------------------------------------------- desktop mode
        httpd, url = serve(project.parent, scan_now=False)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        d = chrome.open(url)
        time.sleep(0.8)
        chrome.js(d, "document.getElementById('choose').click()")
        time.sleep(0.6)
        listed = chrome.js(d, "[...document.querySelectorAll('#browser-list li')].map((li) => li.textContent)")
        check("desktop mode: the folder chooser lists sub-folders", "risky-shop" in listed, str(listed))
        if shots:
            chrome.shot(d, shots / "web-desktop-chooser.png", 900, 560)
        chrome.js(d, "[...document.querySelectorAll('#browser-list li')].find((li) => li.textContent === 'risky-shop').click()")
        time.sleep(0.5)
        chrome.js(d, "document.getElementById('browser-use').click()")
        wait_done(chrome, d, 180)
        status = chrome.js(d, "document.getElementById('status').textContent")
        check("desktop mode: choosing a folder scans it", "risky-shop" in status and "red" in status, status[:60])
        httpd.shutdown()
    finally:
        chrome.close()
        static.shutdown()
        shutil.rmtree(profile, ignore_errors=True)
        shutil.rmtree(project.parent, ignore_errors=True)

    print("\n" + ("The web page behaved as expected in both modes." if not failures else f"FAILED: {', '.join(failures)}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
