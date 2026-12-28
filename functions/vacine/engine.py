"""Runs every category and turns the findings into one report."""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import __version__, host, repo, tree as treemod
from .core import CATALOG_PATH, GREEN, RED, SKIP, YELLOW, Finding, skipped, tilde, worst

# catalog id -> check. Each returns a list of Finding.
CHECKS = {
    "phishing": lambda t: host.phishing(),
    "malware": lambda t: host.malware(),
    "ransomware": lambda t: host.ransomware(t),
    "unpatched": lambda t: host.unpatched(),
    "credentials": lambda t: host.credentials(),
    "secrets": repo.secrets,
    "supply-chain": repo.supply_chain,
    "insecure-code": repo.insecure_code,
    "exposed-services": lambda t: host.exposed_services(),
    "network": host.network,
    "browser-extensions": lambda t: host.browser_extensions(),
    "ai-agents": repo.ai_agents,
    "web-skimming": repo.web_skimming,
    "physical": lambda t: host.physical(),
    "access-control": repo.rule_case("access-control"),
    "auth-tokens": repo.rule_case("auth-tokens"),
    "ai-apps": repo.rule_case("ai-apps"),
    "cloud-containers": repo.rule_case("cloud-containers"),
    "debug-surfaces": repo.rule_case("debug-surfaces"),
}
_ORDER = {RED: 0, YELLOW: 1, GREEN: 2, SKIP: 3}


def catalog() -> list:
    cases = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))["cases"]
    for i, c in enumerate(cases, 1):
        c["doc"] = f"{i:02d}-{c['id']}.md"
    return cases


class Scan:
    """One scan: progress while it runs, the report when done, and the fixes it offered."""

    def __init__(self, target: Path | None):
        self.target = target
        self.cases = catalog()
        self.categories = [self._pending(c) for c in self.cases]
        self.fixes: dict = {}
        self.started = time.time()
        self.seconds = 0.0
        self.done = False
        self.stage = "Reading the folder" if target else "Checking the machine"

    @staticmethod
    def _pending(case: dict) -> dict:
        return {"id": case["id"], "name": case["name"], "summary": case["summary"], "level": "pending",
                "risk_types": case["risk_types"], "root_causes": case["root_causes"], "solutions": case["solutions"],
                "extension_checks": case["extension_checks"], "doc": case["doc"], "findings": []}

    def run(self) -> "Scan":
        t = treemod.scan(self.target)
        for cat in self.categories:
            self.stage = cat["name"]
            check = CHECKS.get(cat["id"])
            try:
                findings = check(t) if check else [skipped("Not evaluated", "No check is implemented for this case.")]
            except Exception as exc:  # one broken check must not hide the others
                findings = [skipped("This check failed to run", f"{type(exc).__name__}: {exc}")]
            findings.sort(key=lambda f: _ORDER[f.level])
            for i, f in enumerate(findings):
                f.id = f"{cat['id']}-{i}"
                if f.fix:
                    self.fixes[f.id] = f.fix
            cat["findings"] = [f.to_json() for f in findings]
            cat["level"] = worst(f.level for f in findings)
        self.seconds = round(time.time() - self.started, 1)
        self.stage = ""
        self.done = True
        return self

    def to_json(self) -> dict:
        levels = [c["level"] for c in self.categories]
        return {
            "version": __version__, "target": tilde(self.target) if self.target else None,
            "done": self.done, "stage": self.stage, "seconds": self.seconds,
            "started": time.strftime("%Y-%m-%d %H:%M", time.localtime(self.started)),
            "counts": {lv: levels.count(lv) for lv in (RED, YELLOW, GREEN, SKIP)},
            "categories": self.categories,
        }


# ------------------------------------------------------------ terminal output

_ANSI = {RED: "\033[31m", YELLOW: "\033[33m", GREEN: "\033[32m", SKIP: "\033[90m"}
_WORD = {RED: "RED", YELLOW: "YELLOW", GREEN: "GREEN", SKIP: "NOT CHECKED"}


def render_text(report: dict, color: bool = True, verbose: bool = False) -> str:
    def dot(level):
        return f"{_ANSI[level]}●\033[0m" if color else {"red": "[R]", "yellow": "[Y]", "green": "[G]", "skip": "[-]"}[level]

    c = report["counts"]
    lines = [f"vacine {report['version']}   {report['started']}   folder: {report['target'] or '(none)'}",
             f"{c['red']} red · {c['yellow']} yellow · {c['green']} green · {c['skip']} not checked   ({report['seconds']} s)", ""]
    for cat in report["categories"]:
        lines.append(f"{dot(cat['level'])} {cat['name']}  —  {_WORD[cat['level']]}")
        for f in cat["findings"]:
            if f["level"] in (GREEN, SKIP) and not verbose:
                continue
            lines.append(f"    {dot(f['level'])} {f['title']}")
            if f["reason"]:
                lines.append(f"        {f['reason']}")
            for e in f["evidence"]:
                lines.append(f"          · {e}")
            if f["more"]:
                lines.append(f"          · … and {f['more']} more")
            if f["solution"]:
                lines.append(f"        → {f['solution']}")
            if f["command"]:
                lines.append(f"          $ {f['command']}")
        lines.append("")
    return "\n".join(lines)
