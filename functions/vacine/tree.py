"""One read-only walk over the scanned folder. Every repository-level check reads from the result."""
# vacine:ignore-file  (this file holds the patterns the code heuristics look for)

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .core import ROOT, find_secrets, git, read_json, read_text

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", "dist", "build", ".next", ".nuxt", ".cache", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", "vendor", "Pods", ".gradle",
    ".idea", "target", ".terraform", "coverage", "bower_components", ".Rproj.user", "renv",
    ".ipynb_checkpoints", ".svn", ".hg", "DerivedData",
}
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".bmp", ".tif", ".tiff", ".heic", ".svg",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".dmg", ".pkg", ".iso", ".jar", ".war",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac", ".ogg", ".webm", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".so", ".dylib", ".dll", ".exe", ".o", ".a", ".class", ".pyc", ".pyo", ".wasm",
    ".db", ".sqlite", ".sqlite3", ".parquet", ".feather", ".h5", ".hdf5", ".npy", ".npz", ".pkl",
    ".pickle", ".rds", ".rdata", ".xlsx", ".xls", ".docx", ".doc", ".pptx", ".ppt", ".hwp", ".csv",
    ".tsv", ".map", ".lock", ".nc", ".bin", ".dat", ".gdx", ".shp", ".dbf", ".tfstate",
}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
              "Cargo.lock", "composer.lock", "Gemfile.lock", ".DS_Store"}
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")

PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
HTML = (".html", ".htm")

# (id, title, extensions, pattern, solution)
CODE_RULES = [(i, t, e, re.compile(p, re.M), s) for i, t, e, p, s in [
    ("py-eval", "eval() / exec() on non-literal input", PY,
     r"(?<![\w.])(?:eval|exec)\s*\((?!\s*['\"])",
     "Parse the data instead (json.loads, ast.literal_eval) or dispatch through a dictionary of allowed functions."),
    ("py-shell", "Shell command built from strings", PY,
     r"subprocess\.\w+\([^)\n]*shell\s*=\s*True|os\.system\s*\(\s*(?:f['\"]|[^'\")\n]*[%+]|[^)\n]*\.format\()|os\.popen\s*\(",
     "Pass an argument list to subprocess.run([...]) without shell=True so input can never become a command."),
    ("py-sql", "SQL assembled with string formatting", PY,
     r"\.execute(?:many)?\(\s*(?:f['\"]|['\"][^'\"\n]*['\"]\s*(?:%|\+|\.format))",
     "Use placeholders and pass values separately: cursor.execute('... WHERE id = %s', (value,))."),
    ("py-deser", "Unsafe deserialisation", PY,
     r"\bpickle\.loads?\(|\byaml\.load\((?![^)\n]*Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader|BaseLoader))|\bmarshal\.loads\(",
     "Use yaml.safe_load / json; only unpickle files this program wrote itself."),
    ("py-tls", "TLS certificate verification disabled", PY,
     r"verify\s*=\s*False|_create_unverified_context|ssl\.CERT_NONE",
     "Remove verify=False; if a private CA is involved, pass its certificate with verify='ca.pem'."),
    ("py-debug", "Web server started with debug=True", PY,
     r"\.run\([^)\n]*debug\s*=\s*True",
     "Read the debug flag from the environment and keep it off outside local development."),
    ("js-eval", "eval() / new Function() on non-literal input", JS + HTML,
     r"(?<![\w.$])eval\s*\((?!\s*['\"`])|\bnew\s+Function\s*\(",
     "Replace with JSON.parse or a lookup table of allowed operations."),
    ("js-html", "HTML built from dynamic data (XSS risk)", JS + HTML,
     r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*(?:['\"][^'\"\n]*['\"]|`[^`$\n]*`)\s*;?\s*$)|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\.insertAdjacentHTML\s*\(",
     "Use textContent / createElement for data, or escape values before they enter the markup; add a Content-Security-Policy."),
    ("js-shell", "Shell command built from a template string", JS,
     r"\bexec(?:Sync)?\s*\(\s*`[^`\n]*\$\{",
     "Use execFile / spawn with an argument array."),
    ("js-sql", "SQL built from a template string", JS,
     r"\b(?:query|execute|raw)\s*\(\s*`[^`\n]*\$\{",
     "Use parameterised queries (placeholders plus a values array)."),
    ("js-tls", "TLS certificate verification disabled", JS,
     r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['\"\]]?\s*[=:]\s*['\"]?0",
     "Remove the override; trust a private CA explicitly instead."),
]]

# The rules added after the first eleven live in data/cases/rules.json, which the web page reads too (main/web/rules.js),
# so the two scanners share one list. A rule belongs to a case; the case decides where its findings are shown.
RULES_PATH = ROOT / "data" / "cases" / "rules.json"


@dataclass(frozen=True)
class Rule:
    id: str
    case: str
    level: str
    title: str
    exts: tuple
    names: object          # compiled pattern on the file name, or None
    requires: object       # the file must match this for the rule to run, or None
    unless: object         # the file must not match this, or None
    once: bool
    rx: object
    reason: str
    solution: str


def _load_rules() -> tuple[list, dict]:
    data = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    whole = lambda x: re.compile(x, re.I | re.M) if x else None
    rules = [Rule(r["id"], r["case"], r["level"], r["title"], tuple("." + e for e in r["exts"]), whole(r.get("names")),
                  whole(r.get("requires")), whole(r.get("unless")), bool(r.get("once")),
                  re.compile(r["pattern"], re.M | (re.I if "i" in r["flags"] else 0)), r["reason"], r["solution"])
             for r in data["rules"]]
    return rules, data["cases"]


RULES, RULE_CASES = _load_rules()

SENSITIVE_FILE = re.compile(
    r"(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.git-credentials|\.netrc|credentials(?:\.json)?|"
    r"service[-_]?account[\w.\-]*\.json|.*recovery[-_ ]?codes?.*|.*\.(?:p12|pfx|keystore|jks|kdbx|ovpn))$")
ENV_FILE = re.compile(r"^\.env(?:\.(?!example|sample|template|dist|defaults)[\w.\-]+)?$")

AGENT_FILE_NAMES = {"CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                    "copilot-instructions.md", "SKILL.md", ".clinerules"}
AGENT_DIR_PARTS = (".cursor/rules/", ".claude/commands/", ".claude/agents/", ".claude/skills/")

BIDI_OR_TAG = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069]")
EMOJI_FLAG_TAGS = re.compile("\U0001F3F4[\U000E0020-\U000E007F]+")
ZERO_WIDTH = re.compile("[\u200B\u2060-\u2064]")
INJECTION_PHRASE = re.compile(
    r"(?i)ignore (?:all |any )?(?:previous|prior|above) instructions|"
    r"do not (?:tell|inform|mention (?:this )?to|alert) the user|without (?:asking|telling|informing) the user|"
    r"curl [^\n|]{0,200}\|\s*(?:ba|z)?sh\b|base64 (?:-d|--decode)[^\n]{0,80}\|\s*(?:ba|z)?sh\b")

SCRIPT_TAG = re.compile(r"(?is)<script\b([^>]*)>")
SRC_ATTR = re.compile(r"(?i)\bsrc\s*=\s*['\"]([^'\"]+)['\"]")
FORM_HTTP = re.compile(r"(?i)<form\b[^>]*\baction\s*=\s*['\"]http://(?!localhost|127\.0\.0\.1)[^'\"]+['\"]")


@dataclass
class Repo:
    root: Path
    tracked: set | None = None      # paths relative to root; None when git could not tell us
    remotes: list = field(default_factory=list)

    def status(self, path: Path) -> str:
        """tracked | ignored | untracked | unknown"""
        if self.tracked is None:
            return "unknown"
        rel = path.relative_to(self.root).as_posix()
        if rel in self.tracked:
            return "tracked"
        rc, _ = git(self.root, "check-ignore", "-q", "--", rel, timeout=4)
        return "ignored" if rc == 0 else "untracked"


@dataclass
class Tree:
    root: Path | None = None
    files: int = 0
    truncated: bool = False
    repos: list = field(default_factory=list)
    secrets: list = field(default_factory=list)          # (level-hint status, strong, "rel:line  rule value")
    ignored_secret_files: int = 0
    env_unignored: list = field(default_factory=list)    # (Path env file, Repo, status)
    sensitive_files: list = field(default_factory=list)  # (rel, status)
    code: dict = field(default_factory=dict)             # rule id -> ["rel:line", ...]
    code_opted_out: list = field(default_factory=list)
    scope: dict = field(default_factory=dict)            # case id -> number of files its shared rules looked at
    unicode: list = field(default_factory=list)          # (red|yellow, "rel:line  what")
    phrases: list = field(default_factory=list)          # "rel:line  phrase"
    agent_files: int = 0
    html_red: list = field(default_factory=list)
    html_yellow: list = field(default_factory=list)
    html_files: int = 0
    packages: list = field(default_factory=list)         # (Path package.json, data, has_lock)
    node_modules: list = field(default_factory=list)     # Path
    requirements: list = field(default_factory=list)     # (Path, text)
    workflows: list = field(default_factory=list)        # (Path, text)
    mcp_files: list = field(default_factory=list)        # Path
    agent_settings: list = field(default_factory=list)   # Path (.claude/settings*.json)
    venvs: list = field(default_factory=list)            # Path

    def rel(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return str(path)

    def repo_of(self, path: Path) -> Repo | None:
        best = None
        for r in self.repos:
            if r.root == path or r.root in path.parents:
                if best is None or len(r.root.parts) > len(best.root.parts):
                    best = r
        return best


def _load_repo(root: Path) -> Repo:
    repo = Repo(root)
    rc, out = git(root, "ls-files", "-z", timeout=15)
    if rc == 0:
        repo.tracked = set(filter(None, out.split("\0")))
    rc, out = git(root, "remote", "-v", timeout=5)
    if rc == 0:
        repo.remotes = sorted({ln.split()[1] for ln in out.splitlines() if len(ln.split()) >= 2})
    return repo


def scan(target: Path | None, budget: float = 90.0, max_files: int = 60_000) -> Tree:
    t = Tree(root=target)
    if target is None or not target.is_dir():
        return t
    deadline = time.monotonic() + budget

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        d = Path(dirpath)
        if ".git" in dirnames or ".git" in filenames:
            t.repos.append(_load_repo(d))
        if "pyvenv.cfg" in filenames:           # a virtualenv: remember it, do not read it
            t.venvs.append(d)
            dirnames[:] = []
            continue
        if "node_modules" in dirnames:
            t.node_modules.append(d / "node_modules")
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS)

        for name in filenames:
            if time.monotonic() > deadline or t.files >= max_files:
                t.truncated = True
                return t
            p = d / name
            if p.is_symlink():
                continue
            ext = p.suffix.lower()
            rel = t.rel(p)

            if SENSITIVE_FILE.match(name) and not name.endswith(".pub"):
                repo = t.repo_of(p)
                t.sensitive_files.append((rel, repo.status(p) if repo else "nogit"))
            if ENV_FILE.match(name):
                repo = t.repo_of(p)
                if repo:
                    st = repo.status(p)
                    if st in ("tracked", "untracked"):
                        t.env_unignored.append((p, repo, st))

            if name in SKIP_NAMES or ext in SKIP_EXT or name.endswith((".min.js", ".min.css")):
                continue
            text = read_text(p)
            if text is None:
                continue
            t.files += 1
            _inspect(t, p, rel, name, ext, text)
    return t


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _inspect(t: Tree, p: Path, rel: str, name: str, ext: str, text: str) -> None:
    # --- secrets ---------------------------------------------------------
    is_env = name.startswith(".env") or ext in (".env", ".ini", ".cfg", ".conf", ".properties", ".toml")
    hits = find_secrets(text, env_style=is_env)
    if hits:
        repo = t.repo_of(p)
        status = repo.status(p) if repo else "nogit"
        if status == "ignored":
            t.ignored_secret_files += 1
        else:
            # In a .env file every sensitive NAME=value line is a credential by definition.
            env_file = name.startswith(".env")
            for rule, masked, line, strong in hits[:6]:
                t.secrets.append((status, strong or env_file, f"{rel}:{line}  {rule} {masked}"))

    # --- hidden text aimed at people or agents ------------------------------
    is_agent = name in AGENT_FILE_NAMES or any(part in rel for part in AGENT_DIR_PARTS)
    if is_agent:
        t.agent_files += 1
    cleaned = EMOJI_FLAG_TAGS.sub("", text)
    m = BIDI_OR_TAG.search(cleaned)
    if m:
        kind = "invisible tag characters" if ord(m.group(0)) >= 0xE0000 else "bidirectional override"
        n = len(BIDI_OR_TAG.findall(cleaned))
        t.unicode.append(("red" if is_agent or ext in PY + JS + (".sh", ".yml", ".yaml") else "yellow",
                          f"{rel}:{_line(cleaned, m.start())}  {n} {kind}"))
    if is_agent:
        z = ZERO_WIDTH.findall(text)
        if len(z) >= 3:
            t.unicode.append(("yellow", f"{rel}  {len(z)} zero-width characters"))
        for m in INJECTION_PHRASE.finditer(text):
            t.phrases.append(f"{rel}:{_line(text, m.start())}  “{m.group(0)[:60]}”")

    # --- insecure-code heuristics ----------------------------------------------
    if ext in PY + JS + HTML:
        if "vacine:ignore-file" in text[:400]:
            t.code_opted_out.append(rel)
        else:
            lines = None
            for rid, _title, exts, rx, _sol in CODE_RULES:
                if ext not in exts:
                    continue
                for m in rx.finditer(text):
                    ln = _line(text, m.start())
                    if lines is None:
                        lines = text.split("\n")
                    src = lines[ln - 1] if ln - 1 < len(lines) else ""
                    if "vacine:ignore" in src or src.lstrip().startswith(("#", "//", "*")):
                        continue
                    t.code.setdefault(rid, []).append(f"{rel}:{ln}")

    # --- the shared rules of data/cases/rules.json --------------------------------------
    scoped = [r for r in RULES if ext in r.exts or (r.names and r.names.search(name))]
    if scoped:
        for case in {r.case for r in scoped}:
            t.scope[case] = t.scope.get(case, 0) + 1
        if "vacine:ignore-file" in text[:400]:
            if rel not in t.code_opted_out:
                t.code_opted_out.append(rel)
        else:
            lines = text.split("\n")
            for r in scoped:
                if (r.requires and not r.requires.search(text)) or (r.unless and r.unless.search(text)):
                    continue
                for m in r.rx.finditer(text):
                    found = m.group(0)
                    ln = _line(text, m.start() + len(found) - len(found.lstrip()))      # a pattern may begin with blank lines
                    src = lines[ln - 1] if ln - 1 < len(lines) else ""
                    if "vacine:ignore" in src or src.lstrip().startswith(("#", "//", "*")):
                        continue
                    hits = t.code.setdefault(r.id, [])
                    if not hits or hits[-1] != f"{rel}:{ln}":        # two matches on one line are one place
                        hits.append(f"{rel}:{ln}")
                    if r.once:
                        break

    # --- pages -----------------------------------------------------------------
    if ext in HTML:
        t.html_files += 1
        for m in SCRIPT_TAG.finditer(text):
            attrs = m.group(1)
            s = SRC_ATTR.search(attrs)
            if not s:
                continue
            src = s.group(1)
            if src.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", src):
                t.html_red.append(f"{rel}:{_line(text, m.start())}  script over http:// from {_host(src)}")
            elif src.startswith(("https://", "//")) and "integrity" not in attrs.lower():
                t.html_yellow.append(f"{rel}:{_line(text, m.start())}  {_host(src)} without integrity=")
        if re.search(r"(?i)type\s*=\s*['\"]password['\"]", text):
            for m in FORM_HTTP.finditer(text):
                t.html_red.append(f"{rel}:{_line(text, m.start())}  password form posts over http://")

    # --- manifests and configuration, kept for the supply-chain and agent checks ----
    if name == "package.json":
        data = read_json(p)
        if isinstance(data, dict):
            has_lock = any((p.parent / lf).exists() for lf in LOCKFILES)
            t.packages.append((p, data, has_lock))
    elif re.match(r"(?i)^requirements[\w.\-]*\.txt$", name):
        t.requirements.append((p, text))
    elif ext in (".yml", ".yaml") and "/.github/workflows/" in "/" + rel:
        t.workflows.append((p, text))
    if name == ".mcp.json" or (name in ("mcp.json", "mcp_config.json") and p.parent.name in (".cursor", ".vscode", ".windsurf")):
        t.mcp_files.append(p)
    if p.parent.name == ".claude" and name in ("settings.json", "settings.local.json"):
        t.agent_settings.append(p)


def _host(url: str) -> str:
    m = re.match(r"(?:https?:)?//([^/]+)", url)
    return m.group(1) if m else url[:40]
