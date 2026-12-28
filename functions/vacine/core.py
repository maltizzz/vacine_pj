"""Shared types and helpers. Standard library only."""

from __future__ import annotations

import json
import math
import os
import platform
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

GREEN, YELLOW, RED, SKIP = "green", "yellow", "red", "skip"
_RANK = {SKIP: 0, GREEN: 1, YELLOW: 2, RED: 3}

ROOT = Path(__file__).resolve().parent.parent.parent  # the vacine checkout (this file is functions/vacine/core.py)
CASES = ROOT / "data" / "cases"
CATALOG_PATH = CASES / "catalog.json"
HOME = Path.home()
IS_MAC = platform.system() == "Darwin"


def worst(levels) -> str:
    """Category light: the worst finding wins; nothing checked means 'skip'."""
    best = SKIP
    for lv in levels:
        if _RANK[lv] > _RANK[best]:
            best = lv
    return best


@dataclass
class Finding:
    level: str                    # green | yellow | red | skip
    title: str
    reason: str = ""              # why, with the specifics of this machine / repo
    evidence: list = field(default_factory=list)   # paths, lines, names
    solution: str = ""
    fix: dict | None = None       # one-click action, executed by fixes.py after confirmation
    command: str = ""             # a command the user can copy and run themselves
    id: str = ""

    def to_json(self) -> dict:
        d = {
            "id": self.id, "level": self.level, "title": self.title,
            "reason": self.reason, "evidence": self.evidence[:12],
            "more": max(0, len(self.evidence) - 12),
            "solution": self.solution, "command": self.command,
        }
        if self.fix:
            d["fix"] = {"label": self.fix["label"], "describe": self.fix["describe"]}
        return d


def ok(title: str, reason: str = "") -> Finding:
    return Finding(GREEN, title, reason)


def skipped(title: str, reason: str) -> Finding:
    return Finding(SKIP, title, reason)


def sh(args: list, timeout: float = 8) -> tuple[int, str]:
    """Run a command without a shell. Returns (returncode, stdout+stderr); (-1, '') if it cannot run."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return -1, ""


# git is run against folders we do not necessarily trust; switch off the config
# keys that can make a read-only git command execute a program from the repo.
_GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
             "-c", "core.pager=cat", "-c", "protocol.ext.allow=never"]


def git(repo: Path, *args: str, timeout: float = 8) -> tuple[int, str]:
    return sh(["git", *_GIT_SAFE, "-C", str(repo), *args], timeout)


def mask(value: str) -> str:
    """Never show a secret: first 4 characters and the length only."""
    value = value.strip()
    return f"{value[:4]}… ({len(value)} chars)"


def tilde(path) -> str:
    s = str(path)
    h = str(HOME)
    return "~" + s[len(h):] if s == h or s.startswith(h + os.sep) else s


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def read_text(path: Path, limit: int = 1_000_000) -> str | None:
    """Text of a file, or None when it is missing, unreadable, too large or binary."""
    try:
        if path.stat().st_size > limit:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:2048]:
        return None
    return data.decode("utf-8", errors="replace")


def read_json(path: Path):
    text = read_text(path, 20_000_000)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def mode_of(path: Path) -> int | None:
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


# ---- secret patterns (shared by the home-folder and repository checks) -------

SECRET_RULES = [(name, re.compile(rx)) for name, rx in [
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{40,}\b"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
]]
# Matched by shape only (documentation is full of examples), so reported as "check this", not as a confirmed secret.
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@'\"<>]{1,64}:([^/\s:@'\"<>{}$]{6,64})@[A-Za-z0-9.\-]+")
# One cheap pass decides whether a file is worth running the individual rules on.
_TOKEN_HINT = re.compile(r"AKIA|ASIA|gh[pousr]_|github_pat_|xox[abprs]-|k_live_|AIza|sk-|npm_|pypi-|hf_|SG\.|:AA|PRIVATE KEY")
_NAME_HINT = re.compile(r"(?i)passw|secret|api[_\-]?key|access[_\-]?key|token|private[_\-]?key")

SENSITIVE_NAME = r"[A-Za-z0-9_.\-]*(?:passw(?:or)?d|passwd|secret|api[_\-]?key|access[_\-]?key|auth[_\-]?token|private[_\-]?key|client[_\-]?secret|_token)[A-Za-z0-9_\-]*"
GENERIC_QUOTED = re.compile(r"(?i)\b(" + SENSITIVE_NAME + r")\b['\"]?\s*[:=]\s*['\"]([^'\"\s]{8,200})['\"]")
ENV_LINE = re.compile(r"(?im)^\s*(?:export\s+)?(" + SENSITIVE_NAME + r")\s*=\s*['\"]?([^'\"\s#]{8,200})")
_PLACEHOLDER = re.compile(
    r"(?i)x{4,}|\*{3,}|\.{3,}|your|example|sample|changeme|change_me|placeholder|dummy|redacted|"
    r"<[^>]*>|\$\{|\{\{|\$\(|process\.env|os\.environ|getenv|^\$[A-Z_]+$|^(true|false|null|none)$")


def looks_real(value: str) -> bool:
    """Filters placeholders and low-entropy strings out of the generic rules."""
    if _PLACEHOLDER.search(value):
        return False
    if len(set(value)) < 6 or re.fullmatch(r"[A-Za-z]+(?:[-_ .:/][A-Za-z]+)*", value):
        return False                      # too regular, or plain words: an identifier, not a credential
    if not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value)):
        return False
    return entropy(value) >= 3.0


def find_secrets(text: str, env_style: bool = False) -> list:
    """[(rule name, masked value, line number, strong)] for one file's text.

    'strong' means a recognised token format; the generic name=value rules are weaker.
    """
    hits, seen = [], set()
    for name, rx in (SECRET_RULES if _TOKEN_HINT.search(text) else []):
        for m in rx.finditer(text):
            val = m.group(0)
            if val in seen or (name != "Private key" and _PLACEHOLDER.search(val)):
                continue
            seen.add(val)
            line = text.count("\n", 0, m.start()) + 1
            hits.append((name, mask(val) if name != "Private key" else "block", line, True))
            if len(hits) >= 20:
                return hits
    if "://" in text:
        for m in URL_PASSWORD.finditer(text):
            val = m.group(1)
            if val not in seen and looks_real(val):
                seen.add(val)
                hits.append(("Password in URL", mask(val), text.count("\n", 0, m.start()) + 1, False))
    if not _NAME_HINT.search(text):
        return hits
    for rx in ([ENV_LINE, GENERIC_QUOTED] if env_style else [GENERIC_QUOTED]):
        for m in rx.finditer(text):
            key, val = m.group(1), m.group(2)
            if val in seen or not looks_real(val):
                continue
            if any(val in s or s in val for s in seen):
                continue
            seen.add(val)
            line = text.count("\n", 0, m.start()) + 1
            hits.append((f"{key} =", mask(val), line, False))
            if len(hits) >= 20:
                return hits
    return hits


def settings_fix(pane: str, label: str = "Open Settings") -> dict | None:
    """A fix that only opens the right System Settings pane. vacine never asks for your password."""
    if not IS_MAC:
        return None
    return {"kind": "open_url", "url": "x-apple.systempreferences:" + pane, "label": label,
            "describe": "Opens System Settings at the relevant pane. Nothing is changed for you."}


PANE_PRIVACY = "com.apple.settings.PrivacySecurity.extension"
PANE_FIREWALL = "com.apple.Network-Settings.extension?Firewall"
PANE_UPDATE = "com.apple.Software-Update-Settings.extension"
PANE_TIMEMACHINE = "com.apple.Time-Machine-Settings.extension"
PANE_SHARING = "com.apple.Sharing-Settings.extension"
PANE_LOCK = "com.apple.Lock-Screen-Settings.extension"
PANE_LOGINITEMS = "com.apple.LoginItems-Settings.extension"
PANE_USERS = "com.apple.Users-Groups-Settings.extension"
PANE_WIFI = "com.apple.wifi-settings-extension"
PANE_NETWORK = "com.apple.Network-Settings.extension"
