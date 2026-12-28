"""Checks about the scanned folder (and the developer tooling configured around it)."""
# vacine:ignore-file  (holds patterns the code heuristics look for)

from __future__ import annotations

import re
import site
import sys
from pathlib import Path

from . import core
from .core import (GREEN, HOME, RED, SECRET_RULES, SENSITIVE_NAME, YELLOW, Finding, looks_real, mask, ok, read_json,
                   read_text, skipped, tilde)
from .tree import CODE_RULES, RULE_CASES, RULES, Tree

NO_FOLDER = "No folder was selected, so there was nothing to read."


# ------------------------------------------- the shared rules (data/cases/rules.json)

def rule_findings(case: str, tree: Tree) -> list:
    """One finding per rule of the case that matched somewhere."""
    return [Finding(r.level, f"{r.title}: {len(tree.code[r.id])} place(s)", r.reason, tree.code[r.id], r.solution)
            for r in RULES if r.case == case and tree.code.get(r.id)]


def rule_case(case: str):
    """The check of a case that consists of shared rules only."""
    words = RULE_CASES[case]

    def check(tree: Tree) -> list:
        if tree.root is None:
            return [skipped(words["scope"], NO_FOLDER)]
        out = rule_findings(case, tree)
        if not out:
            looked = tree.scope.get(case, 0)
            if not looked:
                return [skipped(words["scope"], words["absent"])]
            out.append(ok(words["clean"], f"{looked} file(s) were checked."))
        return out
    return check


# ------------------------------------------------------------------ secrets

def secrets(tree: Tree) -> list:
    if tree.root is None:
        return [skipped("Secrets in files", NO_FOLDER)]
    out = []
    committed = [e for st, strong, e in tree.secrets if st == "tracked" and strong]
    loose = [e for st, strong, e in tree.secrets if st == "untracked" and strong]
    plain = [e for st, strong, e in tree.secrets if st in ("nogit", "unknown") and strong]
    maybe = [e for st, strong, e in tree.secrets if st == "tracked" and not strong]

    if committed:
        out.append(Finding(RED, f"{len(committed)} secret(s) are committed to git",
                           "These match real token formats and sit in tracked files, so they travel with every clone and push.",
                           committed,
                           "Revoke and reissue each key first (deleting the line leaves it in history). "
                           "Then load it from the environment or a secrets manager.",
                           command="git log --all --oneline -S'<first characters of the key>'"))
    if loose:
        out.append(Finding(YELLOW, f"{len(loose)} secret(s) in files that are not protected by .gitignore",
                           "Not committed yet, but nothing stops the next `git add .` from including them.", loose,
                           "Move them to a .env file that is git-ignored, or to the Keychain."))
    if plain:
        out.append(Finding(YELLOW, f"{len(plain)} secret(s) in plain files outside any readable git repository",
                           "Nothing will commit them, but they are plaintext on disk: any program running as you can read them.",
                           plain, "Move them to the Keychain or a secrets manager; delete copies you no longer need."))
    if maybe:
        out.append(Finding(YELLOW, f"{len(maybe)} hard-coded password or key assignment(s) in tracked files",
                           "Matched by name and randomness rather than a known token format, so check each one.", maybe,
                           "If it is a real credential, rotate it and read it from the environment."))

    for env, repo, status in tree.env_unignored[:8]:
        rel = tree.rel(env)
        if status == "tracked":
            out.append(Finding(RED, f"{rel} is committed to git",
                               "Environment files hold credentials by design; this one is tracked.",
                               solution="Stop tracking it, add it to .gitignore, and rotate what was inside.",
                               command=f"git -C {tilde(repo.root)} rm --cached {env.relative_to(repo.root).as_posix()}"))
        else:
            pattern = env.name
            out.append(Finding(YELLOW, f"{rel} is not git-ignored",
                               "It is one `git add .` away from being committed.",
                               solution=f"Add {pattern} to the repository's .gitignore.",
                               fix={"kind": "append_line", "path": str(repo.root / ".gitignore"), "line": pattern,
                                    "label": "Add to .gitignore",
                                    "describe": f"Appends the line “{pattern}” to {tilde(repo.root / '.gitignore')}."}))

    tracked_files = [r for r, st in tree.sensitive_files if st == "tracked"]
    lying = [r for r, st in tree.sensitive_files if st in ("untracked", "nogit", "unknown")]
    if tracked_files:
        out.append(Finding(RED, "Key or credential files are committed to git", "", tracked_files,
                           "Remove them from the repository and replace the keys; they remain in history."))
    if lying:
        out.append(Finding(YELLOW, "Sensitive files are stored in plain sight in this folder",
                           "Private keys, key stores or recovery codes as ordinary files: anything that can read the "
                           "folder (a stealer, a careless `git add`, a synced backup) gets them.", lying,
                           "Move them into a password manager or the Keychain and delete the plaintext copies."))

    if not out:
        note = f" {tree.ignored_secret_files} git-ignored file(s) contain secrets, which is where they belong." \
            if tree.ignored_secret_files else ""
        out.append(ok("No secrets found in the scanned files", f"Read {tree.files} text files.{note}"))
    if tree.truncated:
        out.append(skipped("Scan stopped early", f"The folder is large; {tree.files} files were read before the time limit."))
    return out


# ------------------------------------------------------------- supply chain

_PTH_DANGER = re.compile(r"base64|b64decode|urllib|urlopen|requests\.|socket|subprocess|os\.system|"
                         r"(?<![\w.])exec\s*\(|(?<![\w.])eval\s*\(|compile\s*\(|marshal|zlib\.decompress")
_UNPINNED_ACTION = re.compile(r"(?m)^\s*-?\s*uses:\s*['\"]?([\w.\-]+/[\w.\-/]+)@([^\s'\"#]+)")
_PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref")
_RUN_INJECTION = re.compile(r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit)"
                            r"[\w.]*\.(?:title|body|message|name|label|ref)|head_ref)\s*\}\}")
_SCRIPT_LOADER = re.compile(r"curl |wget |base64|node -e|python -c|\| *sh\b|\| *bash\b")


def _pth_hits(folder: Path) -> list:
    hits = []
    try:
        files = list(folder.glob("*.pth"))
    except OSError:
        return hits
    for p in files:
        text = read_text(p, 300_000) or ""
        for ln in text.splitlines():
            if ln.startswith(("import ", "import\t")) and _PTH_DANGER.search(ln):
                hits.append(f"{tilde(p)}  runs at every Python start: {ln[:90]}…")
                break
    return hits


def supply_chain(tree: Tree) -> list:
    out = []
    # --- JavaScript packages ------------------------------------------------
    no_lock, loose, loaders = [], [], []
    for p, data, has_lock in tree.packages:
        rel = tree.rel(p)
        deps = {}
        for k in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(data.get(k), dict):
                deps.update(data[k])
        if deps and not has_lock:
            no_lock.append(rel)
        for name, ver in deps.items():
            ver = str(ver)
            if ver in ("*", "latest", "") or ver.startswith(("git", "http", "github:")):
                loose.append(f"{rel}  {name}: {ver or '(any)'}")
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = str((data.get("scripts") or {}).get(hook, ""))
            if cmd and _SCRIPT_LOADER.search(cmd):
                loaders.append(f"{rel}  {hook}: {cmd[:100]}")
    if loaders:
        out.append(Finding(RED, "An install script downloads or decodes code",
                           "This runs automatically on `npm install`, with your credentials in reach.", loaders,
                           "Read the script before installing; remove it if you cannot explain it."))
    if no_lock:
        out.append(Finding(YELLOW, "JavaScript projects without a lockfile",
                           "Each install resolves versions afresh, so a compromised release published today is picked up today.",
                           no_lock, "Commit package-lock.json and install with `npm ci`."))
    if loose:
        out.append(Finding(YELLOW, "Dependencies with no fixed version",
                           "Wildcards, 'latest' and git/URL sources cannot be pinned by a registry lockfile check.", loose,
                           "Use an exact or caret version from the registry."))

    scripted = []
    for nm in tree.node_modules[:20]:
        try:
            pkgs = [d for d in nm.iterdir() if d.is_dir() and not d.name.startswith(".")]
        except OSError:
            continue
        expanded = []
        for d in pkgs[:3000]:
            if d.name.startswith("@"):
                try:
                    expanded += [x for x in d.iterdir() if x.is_dir()]
                except OSError:
                    pass
            else:
                expanded.append(d)
        for d in expanded[:3000]:
            data = read_json(d / "package.json")
            if isinstance(data, dict) and any(h in (data.get("scripts") or {}) for h in ("preinstall", "install", "postinstall")):
                scripted.append(f"{tree.rel(nm)}/{d.name}")
    npmrc = (read_text(HOME / ".npmrc") or "")
    ignore_scripts = bool(re.search(r"(?m)^\s*ignore-scripts\s*=\s*true", npmrc))
    if scripted and not ignore_scripts:
        out.append(Finding(YELLOW, f"{len(scripted)} installed package(s) run code at install time",
                           "npm executes their install scripts automatically. This is the mechanism the 2026 registry worms used.",
                           scripted, "Disable install scripts by default and allow them per project when a build needs them.",
                           fix={"kind": "append_line", "path": str(HOME / ".npmrc"), "line": "ignore-scripts=true",
                                "label": "Disable install scripts",
                                "describe": "Appends “ignore-scripts=true” to ~/.npmrc. Packages with native builds then "
                                            "need `npm rebuild <name>` or `--ignore-scripts=false`."}))
    if tree.packages and not (loaders or no_lock or loose or (scripted and not ignore_scripts)):
        out.append(ok(f"{len(tree.packages)} JavaScript project(s): lockfiles present, versions pinned"))

    # --- Python requirements ------------------------------------------------
    unpinned, indexes = [], []
    for p, text in tree.requirements:
        rel = tree.rel(p)
        n = 0
        for ln in text.splitlines():
            ln = ln.split(" #", 1)[0].strip()
            if not ln or ln.startswith("#"):
                continue
            if re.match(r"--?(?:extra-index-url|trusted-host)|(?:-i|--index-url)\s+http://", ln):
                indexes.append(f"{rel}  {ln[:80]}")
            elif not ln.startswith("-") and "==" not in ln and " @ " not in ln and "://" not in ln:
                n += 1
        if n:
            unpinned.append(f"{rel}  {n} package(s) without ==")
    if indexes:
        out.append(Finding(YELLOW, "Python requirements pull from an extra or unencrypted index",
                           "A second index lets a public package shadow a private name (dependency confusion).", indexes,
                           "Use a single index, or pin hashes with --require-hashes."))
    if unpinned:
        out.append(Finding(YELLOW, "Python requirements without pinned versions",
                           "Installs take whatever was published most recently.", unpinned,
                           "Pin with == (pip freeze, pip-compile or uv lock) and add hashes for anything deployed."))
    if tree.requirements and not unpinned and not indexes:
        out.append(ok(f"{len(tree.requirements)} requirements file(s) fully pinned"))

    # --- Python start-up hooks ------------------------------------------------
    folders = []
    try:
        folders = [Path(x) for x in site.getsitepackages()] + [Path(site.getusersitepackages())]
    except Exception:
        pass
    for venv in tree.venvs[:20]:
        folders += list(venv.glob("lib/python*/site-packages"))
    pth = [h for f in folders for h in _pth_hits(f)]
    if pth:
        out.append(Finding(RED, "A Python .pth file runs network or decode code at start-up",
                           "Lines beginning with `import` in a .pth file execute every time Python starts. "
                           "Recent PyPI worms persist this way.", pth,
                           "Find the package that owns the file (pip show -f), uninstall it, and rotate credentials "
                           "that Python processes could read."))
    elif folders:
        out.append(ok("No executable start-up hooks in Python site-packages",
                      f"Checked {len(folders)} site-packages folder(s) for this Python ({sys.version.split()[0]}) and project virtualenvs."))

    # --- CI workflows -----------------------------------------------------------
    pwn, inject, floating = [], [], []
    for p, text in tree.workflows:
        rel = tree.rel(p)
        if "pull_request_target" in text and "actions/checkout" in text and _PR_HEAD.search(text):
            pwn.append(rel)
        for m in _RUN_INJECTION.finditer(text):
            inject.append(f"{rel}:{text.count(chr(10), 0, m.start()) + 1}  {m.group(0)}")
        for m in _UNPINNED_ACTION.finditer(text):
            action, ref = m.group(1), m.group(2)
            if not action.startswith(("actions/", "github/", "./")) and not re.fullmatch(r"[0-9a-f]{40}", ref):
                floating.append(f"{rel}  {action}@{ref}")
    if pwn:
        out.append(Finding(RED, "A workflow runs pull-request code with repository secrets",
                           "pull_request_target plus a checkout of the PR head lets any fork run code with your tokens.", pwn,
                           "Use the pull_request trigger, or never check out and execute the PR head in this workflow."))
    if inject:
        out.append(Finding(RED, "Workflow uses attacker-controlled text inside a script",
                           "Titles, bodies and branch names are interpolated before the shell runs, so they can inject commands.",
                           inject, "Pass the value through an env: variable and quote it in the script."))
    if floating:
        out.append(Finding(YELLOW, "Third-party GitHub Actions are not pinned to a commit",
                           "A tag can be moved to malicious code after you reviewed it.", sorted(set(floating)),
                           "Pin each to a full commit SHA and let Dependabot update it."))
    if tree.workflows and not (pwn or inject or floating):
        out.append(ok(f"{len(tree.workflows)} CI workflow(s): no risky triggers or unpinned actions"))

    # --- installer configuration ------------------------------------------------
    for conf in (HOME / ".pip/pip.conf", HOME / ".config/pip/pip.conf", HOME / "Library/Application Support/pip/pip.conf"):
        text = read_text(conf) or ""
        bad = re.findall(r"(?mi)^\s*(extra-index-url|trusted-host)\s*=\s*(\S+)", text)
        if bad:
            out.append(Finding(YELLOW, f"pip is configured with {bad[0][0]}",
                               "Every install on this machine consults an additional or unverified index.",
                               [f"{tilde(conf)}  {k} = {v}" for k, v in bad],
                               "Remove the setting unless you operate that index."))
    out += rule_findings("supply-chain", tree)
    if not out:
        out.append(skipped("Dependencies", "No package manifests, requirements files or workflows were found in the scanned folder."))
    return out


# ------------------------------------------------------------ insecure code

def insecure_code(tree: Tree) -> list:
    if tree.root is None:
        return [skipped("Source code", NO_FOLDER)]
    out = []
    for rid, title, _exts, _rx, solution in CODE_RULES:
        hits = tree.code.get(rid)
        if hits:
            out.append(Finding(YELLOW, f"{title}: {len(hits)} place(s)",
                               "Pattern match only; whether it is exploitable depends on where the value comes from.",
                               hits, solution))
    out += rule_findings("insecure-code", tree)
    if not out:
        if tree.files == 0:
            return [skipped("Source code", "No source files were found.")]
        out.append(ok("No risky code patterns matched", f"Python and JavaScript/TypeScript in {tree.files} files were checked."))
    if tree.code_opted_out:
        out.append(skipped(f"{len(tree.code_opted_out)} file(s) opted out with vacine:ignore-file",
                           ", ".join(tree.code_opted_out[:6])))
    return out


# ---------------------------------------------------------------- AI agents

_LAUNCHERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "pnpm", "yarn", "bun", "uv", "docker", "podman"}
_SUBCOMMANDS = {"dlx", "run", "exec", "x", "tool", "--rm", "-i", "-y", "--yes", "-q", "--quiet", "--from"}


def _unpinned(command: str, args: list) -> str | None:
    """Name of the package an MCP launcher fetches without a version, if any."""
    base = Path(command).name
    if base not in _LAUNCHERS:
        return None
    for a in args:
        a = str(a)
        if a in _SUBCOMMANDS or a.startswith("-") or "=" in a and base in ("docker", "podman"):
            continue
        if a.startswith(("/", ".", "~")) or a.endswith((".js", ".py", ".ts", ".mjs")):
            return None                         # a local path, not a registry package
        if base in ("docker", "podman"):
            tag = a.rsplit(":", 1)[1] if ":" in a.split("/")[-1] else ""
            return a if (not tag or tag == "latest") and "@sha256:" not in a else None
        spec = a[1:] if a.startswith("@") else a
        version = re.split(r"@|==", spec, 1)[1] if re.search(r"@|==", spec) else ""
        return a if version in ("", "latest") else None
    return None


def _literal_secrets(cfg: dict) -> list:
    found = []
    pools = [(k, v) for field in ("env", "headers") for k, v in (cfg.get(field) or {}).items()]
    pools += [("args", a) for a in cfg.get("args") or []] + [("url", cfg.get("url") or "")]
    for key, val in pools:
        if not isinstance(val, str) or "${" in val or val.startswith("$"):
            continue
        strong = next((n for n, rx in SECRET_RULES if rx.search(val)), None)
        named = re.fullmatch("(?i)" + SENSITIVE_NAME, str(key)) and looks_real(val.replace("Bearer ", ""))
        if strong or named:
            found.append(f"{key} = {mask(val.replace('Bearer ', ''))}")
    return found


def _mcp_servers(path: Path) -> list:
    """[(label, config dict)] from any of the known MCP config shapes."""
    servers = []
    if path.suffix == ".toml":
        try:
            import tomllib
            data = tomllib.loads(read_text(path) or "")
        except Exception:
            return servers
        return [(n, c) for n, c in (data.get("mcp_servers") or {}).items() if isinstance(c, dict)]
    data = read_json(path)
    if not isinstance(data, dict):
        return servers
    for key in ("mcpServers", "servers"):
        for n, c in (data.get(key) or {}).items() if isinstance(data.get(key), dict) else []:
            if isinstance(c, dict):
                servers.append((n, c))
    for proj, pdata in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
        for n, c in ((pdata or {}).get("mcpServers") or {}).items() if isinstance(pdata, dict) else []:
            if isinstance(c, dict):
                servers.append((f"{n} (project {tilde(proj)})", c))
    return servers


def ai_agents(tree: Tree) -> list:
    out = []
    configs = [HOME / ".claude.json", HOME / "Library/Application Support/Claude/claude_desktop_config.json",
               HOME / ".config/Claude/claude_desktop_config.json", HOME / ".cursor/mcp.json",
               HOME / ".codeium/windsurf/mcp_config.json", HOME / "Library/Application Support/Code/User/mcp.json",
               HOME / ".gemini/settings.json", HOME / ".codex/config.toml", *tree.mcp_files]
    floating, cleartext, literal, total, files = [], [], [], 0, 0

    def show(path: Path) -> str:
        inside = tree.root is not None and (tree.root in path.parents)
        return tree.rel(path) if inside else tilde(path)

    for path in configs:
        servers = _mcp_servers(path)
        if servers:
            files += 1
        for name, cfg in servers:
            total += 1
            where = f"{name}  in {show(path)}"
            pkg = _unpinned(str(cfg.get("command", "")), cfg.get("args") or [])
            if pkg:
                floating.append(f"{where}  runs {Path(str(cfg['command'])).name} {pkg}")
            url = str(cfg.get("url") or "")
            if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
                cleartext.append(f"{where}  {url.split('?')[0]}")
            for s in _literal_secrets(cfg):
                repo = tree.repo_of(path) if tree.root else None
                tracked = bool(repo and repo.status(path) == "tracked")
                literal.append((tracked, f"{where}  {s}"))
    if cleartext:
        out.append(Finding(RED, "An MCP server is reached over unencrypted http",
                           "Tool descriptions and results can be altered in transit, which is a direct prompt-injection path.",
                           cleartext, "Use https, or run the server locally."))
    if any(t for t, _ in literal):
        out.append(Finding(RED, "An MCP config with a literal secret is committed to git", "",
                           [s for t, s in literal if t], "Rotate the secret and reference an environment variable instead: \"${NAME}\"."))
    if any(not t for t, _ in literal):
        out.append(Finding(YELLOW, "Secrets are written directly into MCP configuration",
                           "Agent config files are plaintext and frequently shared or committed by accident.",
                           [s for t, s in literal if not t],
                           "Reference an environment variable (\"${NAME}\") and keep the value in the Keychain."))
    if floating:
        out.append(Finding(YELLOW, f"{len(floating)} MCP server(s) run whatever version is newest",
                           "The launcher downloads the latest release on each start, so the code can change after you "
                           "approved it (a 'rug pull'), and a hijacked release runs with your permissions.", floating,
                           "Pin a version, e.g. npx -y package@1.2.3 or uvx package==1.2.3."))
    if total and not (cleartext or literal or floating):
        out.append(ok(f"{total} MCP server(s) in {files} config file(s): pinned, encrypted, no literal secrets"))

    # Agent permission settings
    broad, bypass = [], []
    for path in (HOME / ".claude/settings.json", HOME / ".claude/settings.local.json", *tree.agent_settings):
        data = read_json(path)
        if not isinstance(data, dict):
            continue
        perms = data.get("permissions") or {}
        if perms.get("defaultMode") == "bypassPermissions":
            bypass.append(f"{show(path)}  defaultMode: bypassPermissions")
        if data.get("skipDangerousModePermissionPrompt"):
            broad.append(f"{show(path)}  skipDangerousModePermissionPrompt")
        if data.get("enableAllProjectMcpServers"):
            broad.append(f"{show(path)}  enableAllProjectMcpServers (any cloned repository can add tools)")
        for rule in perms.get("allow") or []:
            if re.fullmatch(r"\*|Bash|Bash\((?:\*|:\*|(?:curl|wget|sudo|rm|bash|sh|zsh|eval|python3?|node)(?::\*| \*|\*))\)", str(rule)):
                broad.append(f"{show(path)}  allow: {rule}")
    if bypass:
        out.append(Finding(RED, "An agent is set to act without asking",
                           "With permission prompts bypassed, a single injected instruction can run commands and read files unchecked.",
                           bypass, "Return to the default permission mode and allow specific commands instead."))
    if broad:
        out.append(Finding(YELLOW, "Agent permissions are broader than they need to be",
                           "These rules let the agent run open-ended commands or trust tools without review.", broad,
                           "Replace with narrow rules (for example Bash(git status), Bash(npm test)) and approve MCP servers one by one."))
    if not bypass and not broad and (HOME / ".claude/settings.json").exists():
        out.append(ok("Agent permission settings keep the approval step"))

    # Hidden or adversarial text
    red_u = [e for lv, e in tree.unicode if lv == "red"]
    yel_u = [e for lv, e in tree.unicode if lv == "yellow"]
    if red_u:
        out.append(Finding(RED, "Invisible or direction-reversing characters in code or agent instructions",
                           "Text that people cannot see but a model or compiler reads. Used to smuggle instructions "
                           "(prompt injection) or to make code do something other than it shows (Trojan Source).", red_u,
                           "Open the file in an editor that renders control characters and delete them; find out who added them."))
    if yel_u:
        out.append(Finding(YELLOW, "Unusual invisible characters in text files", "", yel_u,
                           "Usually copy-paste residue; remove them if the file is read by an agent."))
    if tree.phrases:
        out.append(Finding(YELLOW, "Agent instruction files contain override or download-and-run phrasing",
                           "These files are followed automatically by coding agents working in the repository.", tree.phrases,
                           "Read the surrounding text. Remove it unless you wrote it and it is intended."))
    if tree.root is not None and not (red_u or yel_u or tree.phrases):
        out.append(ok("No hidden characters or injection phrasing",
                      f"{tree.agent_files} agent instruction file(s) and {tree.files} text files checked."))
    if not out:
        out.append(skipped("AI agents", "No agent or MCP configuration was found."))
    return out


# -------------------------------------------------------------- web skimming

def web_skimming(tree: Tree) -> list:
    if tree.root is None:
        return [skipped("Pages in this folder", NO_FOLDER)]
    if tree.html_files == 0:
        return [skipped("Pages in this folder", "No HTML files here. Live pages are watched by the browser extension.")]
    out = []
    if tree.html_red:
        out.append(Finding(RED, "Pages load script or post passwords over http://",
                           "Anyone on the network path can replace the script or read the form.", tree.html_red,
                           "Use https:// URLs only."))
    if tree.html_yellow:
        hosts = sorted({e.rsplit("  ", 1)[1].split(" ")[0] for e in tree.html_yellow})
        out.append(Finding(YELLOW, f"External scripts load without an integrity check ({len(hosts)} host(s))",
                           "If that host or CDN is compromised, its script runs in your page with full access: "
                           "this is how web skimmers reach checkout and login forms.", tree.html_yellow,
                           'Add integrity="sha384-…" crossorigin="anonymous" to each tag (srihash.org), self-host the file, '
                           "and set a Content-Security-Policy."))
    if not out:
        out.append(ok("No unverified external scripts", f"{tree.html_files} HTML file(s) checked."))
    return out
