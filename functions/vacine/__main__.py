"""python3 functions/vacine [FOLDER]      (from inside functions/, `python3 -m vacine [FOLDER]` does the same)"""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

if not __package__:      # started as `python3 functions/vacine`: run the same file again as part of its package
    import runpy
    sys.path[0] = str(Path(__file__).resolve().parent.parent)
    runpy.run_module("vacine", run_name="__main__", alter_sys=True)
    sys.exit(0)

from . import __version__
from .engine import Scan, render_text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="vacine",
        description="Check this machine and a folder against 19 common attack cases. Local and read-only.")
    ap.add_argument("folder", nargs="?", help="folder to inspect (default: the current directory)")
    ap.add_argument("--machine-only", action="store_true", help="skip the folder; check only the machine")
    ap.add_argument("--demo", action="store_true", help="create a deliberately unsafe sample project and scan that")
    ap.add_argument("--cli", action="store_true", help="print the report in the terminal; no web page")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    ap.add_argument("--all", action="store_true", help="with --cli: also list the checks that passed")
    ap.add_argument("--fail-on", choices=["red", "yellow"], help="with --cli/--json: exit 1 at this level or worse")
    ap.add_argument("--port", type=int, default=0, help="port for the web page (default: a free one)")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    if a.demo:
        from .demo import make
        target = make()
        print(f"Demo project created at {target}", file=sys.stderr)
    elif a.machine_only:
        target = None
    else:
        target = Path(a.folder or ".").expanduser().resolve()
        if not target.is_dir():
            ap.error(f"{target} is not a folder")

    if a.cli or a.json:
        report = Scan(target).run().to_json()
        print(json.dumps(report, indent=2) if a.json else render_text(report, sys.stdout.isatty(), a.all))
        c = report["counts"]
        return int(bool(a.fail_on and (c["red"] or (a.fail_on == "yellow" and c["yellow"]))))

    from .server import serve
    httpd, url = serve(target, a.port)
    print(f"vacine is running at {url}\nPress Ctrl+C to stop.")
    if not a.no_open:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
