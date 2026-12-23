"""The only code in vacine that changes anything.

A fix is created by a check, shown to the user with a plain description, and run only after they
confirm it. The browser sends a finding id, never a command: what runs is looked up from the scan
on the server side. Every action is small, reversible, needs no administrator rights, and is one of
the four kinds below.
"""

from __future__ import annotations

import os
from pathlib import Path

from .core import HOME, sh, tilde


def _inside(path: Path, roots: list) -> bool:
    path = path.resolve()
    return any(r is not None and (path == r.resolve() or r.resolve() in path.parents) for r in roots)


def apply(fix: dict, target: Path | None) -> tuple[bool, str]:
    kind = fix.get("kind")

    if kind == "chmod":
        path, mode = Path(fix["path"]), int(fix["mode"])
        if mode not in (0o600, 0o700) or not _inside(path, [HOME]) or path.is_symlink() or not path.exists():
            return False, "Refused: not a file of yours that vacine flagged."
        if path.stat().st_uid != os.getuid():
            return False, "Refused: the file belongs to another user."
        os.chmod(path, mode)
        return True, f"{tilde(path)} is now {mode:o}."

    if kind == "append_line":
        path, line = Path(fix["path"]), str(fix["line"])
        if "\n" in line or "\r" in line or len(line) > 200:
            return False, "Refused: not a single short line."
        if not _inside(path, [HOME, target]) or path.is_symlink() or path.name not in (".gitignore", ".npmrc"):
            return False, "Refused: only .gitignore and .npmrc can be edited."
        existing = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if line in existing.splitlines():
            return True, f"{tilde(path)} already contains that line."
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(("" if existing.endswith("\n") or not existing else "\n") + line + "\n")
        return True, f"Added “{line}” to {tilde(path)}."

    if kind == "open_url":
        url = str(fix["url"])
        if not url.startswith("x-apple.systempreferences:"):
            return False, "Refused: only System Settings links can be opened."
        rc, out = sh(["open", url], timeout=10)
        return rc == 0, "System Settings opened." if rc == 0 else f"Could not open System Settings. {out.strip()}"

    if kind == "reveal":
        path = Path(fix["path"])
        if not path.exists():
            return False, "The file no longer exists."
        rc, out = sh(["open", "-R", str(path)], timeout=10)
        return rc == 0, "Shown in Finder." if rc == 0 else f"Could not open Finder. {out.strip()}"

    return False, "Unknown fix."
