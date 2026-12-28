"""Checks about the machine itself. All read-only; macOS first, degrading to 'not checked' elsewhere."""

from __future__ import annotations

import base64
import json
import plistlib
import re
import time
from pathlib import Path

from . import core
from .core import (GREEN, HOME, IS_MAC, RED, SECRET_RULES, YELLOW, Finding, find_secrets, mask, mode_of,
                   ok, read_json, read_text, settings_fix, sh, skipped, tilde)

MAC_ONLY = "This check is implemented for macOS only."


# ----------------------------------------------------------------- phishing

_TRUSTED_INSTALL_HOSTS = (
    "raw.githubusercontent.com", "github.com", "brew.sh", "sh.rustup.rs", "get.docker.com", "astral.sh",
    "bun.sh", "deno.land", "install.python-poetry.org", "get.pnpm.io", "claude.ai", "ollama.com",
    "nodejs.org", "sdk.cloud.google.com", "get.volta.sh", "fnm.vercel.app", "mise.run", "starship.rs",
    "nixos.org", "tailscale.com", "cli.github.com", "get.sdkman.io", "pyenv.run", "install.determinate.systems",
)
_PIPE_SHELL = re.compile(
    r"(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|da)?sh\b|"
    r"(?:ba|z)?sh\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b|(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b")
_B64_SHELL = re.compile(r"base64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z)?sh\b|"
                        r"osascript\b[^\n]*do shell script[^\n]*(?:curl|base64)")
_QUARANTINE = re.compile(r"xattr\s+[^\n]*com\.apple\.quarantine|xattr\s+-c[r]?\s|spctl\s+--(?:master|global)-disable")
_URL_HOST = re.compile(r"https?://([^/\s'\"\\)]+)")


def _scrub(line: str) -> str:
    """History lines can hold secrets: mask anything token-shaped before showing an excerpt."""
    for _name, rx in SECRET_RULES:
        line = rx.sub(lambda m: mask(m.group(0)), line)
    line = line.strip()
    return line if len(line) <= 150 else line[:150] + "…"


def phishing() -> list:
    out = []
    lines = []
    for hist in (HOME / ".zsh_history", HOME / ".bash_history", HOME / ".local/share/fish/fish_history"):
        text = read_text(hist, 30_000_000)
        if text:
            lines += [re.sub(r"^: \d+:\d+;", "", ln) for ln in text.splitlines()]
    if not lines:
        return [skipped("Shell history", "No readable shell history, so past pasted commands could not be reviewed.")]

    decoded, unknown, trusted, bypass = [], [], 0, []
    for ln in lines:
        if _B64_SHELL.search(ln):
            decoded.append(_scrub(ln))
        elif _PIPE_SHELL.search(ln):
            host = (_URL_HOST.search(ln) or [None, ""])[1].lower()
            if any(host == h or host.endswith("." + h) for h in _TRUSTED_INSTALL_HOSTS):
                trusted += 1
            else:
                unknown.append(_scrub(ln))
        if _QUARANTINE.search(ln):
            bypass.append(_scrub(ln))

    dedupe = lambda xs: list(dict.fromkeys(xs))
    if decoded:
        out.append(Finding(RED, "A decoded payload was piped into a shell",
                           f"{len(dedupe(decoded))} command(s) in your shell history decode hidden text and run it. "
                           "This is the shape of a ClickFix lure.",
                           dedupe(decoded),
                           "If you did not write these yourself, treat the machine as compromised: change passwords and "
                           "revoke tokens from another device, then review launch items (Malware section)."))
    if unknown:
        out.append(Finding(YELLOW, "Scripts were downloaded and run straight from the internet",
                           f"{len(dedupe(unknown))} command(s) in your shell history pipe a download into a shell from a "
                           "host that is not a well-known installer.",
                           dedupe(unknown),
                           "Confirm you recognise each one. In future download the script, read it, then run it."))
    if bypass:
        out.append(Finding(YELLOW, "Download protection was bypassed by hand",
                           f"{len(dedupe(bypass))} command(s) removed the quarantine flag or disabled Gatekeeper, which "
                           "is the step fake installers ask for.",
                           dedupe(bypass),
                           "Only do this for software whose origin you have verified."))
    if not out:
        note = f" ({trusted} installer command(s) from well-known hosts were ignored.)" if trusted else ""
        out.append(ok("No paste-and-run lures in shell history",
                      f"Reviewed {len(lines)} history lines for download-to-shell and decode-to-shell commands.{note}"))
    return out


# ------------------------------------------------------------------ malware

_TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")
_PKG_PREFIXES = ("/usr/local/", "/opt/homebrew/", "/opt/local/", "/nix/")
_LOADER_ARGS = re.compile(r"\b(?:curl|wget|nc|ncat)\s|base64\s+-|osascript\s+-e|\b(?:ba|z)?sh\s+-c\b.*https?://|python[\d.]*\s+-c\b")
_INTERPRETERS = ("sh", "bash", "zsh", "python", "python3", "perl", "ruby", "osascript", "node")


def _launch_items() -> list:
    items = []
    for folder, scope in ((HOME / "Library/LaunchAgents", "user"), (Path("/Library/LaunchAgents"), "system"),
                          (Path("/Library/LaunchDaemons"), "system, runs as root")):
        try:
            plists = sorted(folder.glob("*.plist"))
        except OSError:
            continue
        for p in plists:
            try:
                with open(p, "rb") as fh:
                    data = plistlib.load(fh)
            except Exception:
                items.append((p, scope, None, ""))
                continue
            args = [str(a) for a in (data.get("ProgramArguments") or [])]
            prog = str(data.get("Program") or (args[0] if args else ""))
            items.append((p, scope, prog, " ".join(args)))
    return items


def malware() -> list:
    if not IS_MAC:
        return [skipped("System protections", MAC_ONLY)]
    out = []

    rc, s = sh(["csrutil", "status"])
    if "enabled" in s:
        out.append(ok("System Integrity Protection is on"))
    elif "disabled" in s:
        out.append(Finding(RED, "System Integrity Protection is off",
                           "With SIP off, malware running as root can modify system files and protected processes.",
                           solution="Restart into Recovery (hold the power button), open Terminal and run the command below.",
                           command="csrutil enable"))
    else:
        out.append(skipped("System Integrity Protection", "csrutil gave no answer."))

    rc, s = sh(["spctl", "--status"])
    if "assessments enabled" in s:
        out.append(ok("Gatekeeper is on"))
    elif "disabled" in s:
        out.append(Finding(RED, "Gatekeeper is off",
                           "Unsigned and un-notarised apps open without any warning.",
                           solution="Turn app checking back on in Privacy & Security, or run the command below.",
                           command="sudo spctl --global-enable", fix=settings_fix(core.PANE_PRIVACY)))

    newest = 0.0
    for p in ("/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
              "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"):
        try:
            newest = max(newest, Path(p).stat().st_mtime)
        except OSError:
            pass
    if newest:
        days = int((time.time() - newest) / 86400)
        if days > 60:
            out.append(Finding(YELLOW, f"Malware definitions are {days} days old",
                               "XProtect normally updates every couple of weeks; old definitions miss recent stealers.",
                               solution="Enable 'Install Security Responses and system files' and check for updates.",
                               fix=settings_fix(core.PANE_UPDATE)))
        else:
            out.append(ok(f"XProtect definitions updated {days} day(s) ago"))

    # Launch items: what runs by itself at login or boot.
    red, yellow, total, stale = [], [], 0, 0
    for plist, scope, prog, args in _launch_items():
        total += 1
        label = f"{plist.name} ({scope})"
        if prog is None:
            yellow.append((plist, f"{label}: unreadable property list"))
            continue
        if prog.startswith(_TEMP_PREFIXES):
            red.append((plist, f"{label}: runs {prog} from a temporary or shared folder"))
            continue
        if _LOADER_ARGS.search(args):
            red.append((plist, f"{label}: downloads or decodes code when it starts: {_scrub(args)}"))
            continue
        target = Path(prog)
        if not prog or not target.exists():
            stale += 1
            continue
        if prog.startswith(_PKG_PREFIXES) or prog.startswith(("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/")):
            if target.name.rstrip("0123456789.") in _INTERPRETERS and prog.startswith(("/usr/bin/", "/bin/")):
                script = next((a for a in args.split()[1:] if a.startswith("/")), "")
                if script and Path(script).exists() and not script.startswith(_PKG_PREFIXES + ("/Library/", "/Applications/")):
                    yellow.append((plist, f"{label}: runs the script {tilde(script)}"))
            continue
        rc, _ = sh(["codesign", "--verify", prog], timeout=10)
        if rc != 0:
            yellow.append((plist, f"{label}: {tilde(prog)} is not code-signed"))
        elif "/." in prog[len(str(HOME)):] and prog.startswith(str(HOME)):
            yellow.append((plist, f"{label}: runs from a hidden folder, {tilde(prog)}"))

    if red:
        out.append(Finding(RED, "A launch item looks like malware persistence",
                           "These start automatically and match how stealers and backdoors keep themselves running.",
                           [m for _, m in red],
                           "Reveal the file, check when it appeared, and delete it if you did not install it. Then rotate passwords.",
                           fix={"kind": "reveal", "path": str(red[0][0]), "label": "Reveal in Finder",
                                "describe": f"Shows {tilde(red[0][0])} in Finder. Nothing is deleted."}))
    if yellow:
        out.append(Finding(YELLOW, "Launch items worth a look",
                           "These start automatically and are unsigned, script-based or in an unusual place. "
                           "That is common for developer tools, and also for malware.",
                           [m for _, m in yellow],
                           "Confirm you installed each one; remove the property list for anything you do not recognise.",
                           fix=settings_fix(core.PANE_LOGINITEMS, "Open Login Items")))
    if not red and not yellow:
        extra = f" {stale} point at programs that no longer exist (leftovers)." if stale else ""
        out.append(ok("No suspicious launch items", f"{total} LaunchAgents and LaunchDaemons reviewed.{extra}"))

    rc, s = sh(["crontab", "-l"], timeout=5)
    jobs = [ln.strip() for ln in s.splitlines() if ln.strip() and not ln.lstrip().startswith("#")] if rc == 0 else []
    jobs = [j for j in jobs if not re.match(r"^[A-Z_]+=", j)]
    bad, odd = [], []
    for j in jobs:
        if _LOADER_ARGS.search(j) or any(t in j for t in _TEMP_PREFIXES):
            bad.append(_scrub(j))
            continue
        paths = [tok for tok in j.split() if tok.startswith(("/", "~"))]
        missing = [p for p in paths if not Path(p).expanduser().exists()]
        if missing:
            odd.append(f"{_scrub(j)}   (missing: {tilde(missing[0])})")
    if bad:
        out.append(Finding(RED, "A cron job downloads or runs code from a temporary location",
                           "Scheduled jobs are a classic persistence mechanism.", bad,
                           "Remove the entry unless you wrote it.", command="crontab -e"))
    if odd:
        out.append(Finding(YELLOW, "A cron job points at a file that no longer exists",
                           "Whoever can create that path decides what runs on your schedule.", odd,
                           "Delete the stale entry.", command="crontab -e"))
    if jobs and not bad and not odd:
        out.append(ok(f"{len(jobs)} cron job(s), nothing unusual"))

    rc, s = sh(["ps", "-axo", "pid=,comm="], timeout=6)
    temp_procs = []
    for ln in s.splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2 and parts[1].startswith(_TEMP_PREFIXES):
            temp_procs.append(f"pid {parts[0]}  {parts[1]}")
    if temp_procs:
        out.append(Finding(YELLOW, "Programs are running from a temporary or shared folder",
                           "Droppers usually unpack to these folders before running.", temp_procs,
                           "If you do not recognise a process, quit it in Activity Monitor and find what started it."))
    return out


# --------------------------------------------------------------- ransomware

_BACKUP_APPS = ("Backblaze.app", "Arq.app", "Carbon Copy Cloner.app", "SuperDuper!.app", "ChronoSync.app",
                "CrashPlan.app", "Acronis True Image.app", "IDrive.app", "Duplicati.app", "Vorta.app")
_SYNC_APPS = ("Google Drive.app", "Dropbox.app", "OneDrive.app", "Box.app", "Synology Drive Client.app")


def ransomware(tree) -> list:
    out = []
    if IS_MAC:
        rc, s = sh(["tmutil", "destinationinfo"], timeout=8)
        has_tm = rc == 0 and "No destinations configured" not in s and "Name" in s
        apps = Path("/Applications")
        backup_apps = [a[:-4] for a in _BACKUP_APPS if (apps / a).exists()]
        sync = [a[:-4] for a in _SYNC_APPS if (apps / a).exists()]
        if (HOME / "Library/Mobile Documents/com~apple~CloudDocs").exists():
            sync.append("iCloud Drive")
        if has_tm:
            rc, s = sh(["tmutil", "latestbackup"], timeout=8)
            m = re.search(r"(\d{4})-(\d{2})-(\d{2})-\d{6}", s)
            if m:
                age = int((time.time() - time.mktime((int(m[1]), int(m[2]), int(m[3]), 0, 0, 0, 0, 0, -1))) / 86400)
                if age > 14:
                    out.append(Finding(YELLOW, f"Last Time Machine backup is {age} days old",
                                       "Anything created since then would be lost.",
                                       solution="Connect the backup disk and let a backup finish.",
                                       fix=settings_fix(core.PANE_TIMEMACHINE)))
                else:
                    out.append(ok(f"Time Machine backed up {age} day(s) ago"))
            else:
                out.append(ok("Time Machine has a destination",
                              "The date of the last backup needs Full Disk Access to read, so it was not verified."))
        elif backup_apps:
            out.append(ok("A backup app is installed", ", ".join(backup_apps) + ". Its schedule was not verified."))
        elif sync:
            out.append(Finding(YELLOW, "File sync, but no versioned backup",
                               f"Time Machine has no destination and no backup app was found. {', '.join(sync)} "
                               "only covers the folders it syncs, and a sync copies encrypted or deleted files too.",
                               solution="Add a Time Machine disk or a backup service that keeps old versions.",
                               fix=settings_fix(core.PANE_TIMEMACHINE)))
        else:
            out.append(Finding(RED, "No backup found",
                               "Time Machine has no destination and no backup or sync app is installed. "
                               "If this disk is encrypted, stolen or fails there is nothing to restore from.",
                               solution="Set up Time Machine with an external disk, or an online backup service.",
                               fix=settings_fix(core.PANE_TIMEMACHINE)))
    else:
        out.append(skipped("Backups", MAC_ONLY))

    if tree.repos:
        local_only = [tree.rel(r.root) or "." for r in tree.repos if r.tracked is not None and not r.remotes]
        if local_only:
            out.append(Finding(YELLOW, "Repositories that exist only on this disk",
                               f"{len(local_only)} of {len(tree.repos)} git repositories in the scanned folder have no remote.",
                               local_only, "Push them to a private remote, or make sure the folder is in a backup."))
        else:
            out.append(ok(f"All {len(tree.repos)} repositories have a remote"))
    return out


# ---------------------------------------------------------------- unpatched

def unpatched() -> list:
    if not IS_MAC:
        return [skipped("Updates", MAC_ONLY)]
    out = []
    try:
        with open("/Library/Preferences/com.apple.SoftwareUpdate.plist", "rb") as fh:
            su = plistlib.load(fh)
    except Exception:
        su = None
    if su is None:
        out.append(skipped("macOS update settings", "The software-update preferences could not be read."))
    else:
        off = []
        if su.get("AutomaticCheckEnabled") is False:
            off.append("checking for updates")
        if su.get("AutomaticDownload") is False:
            off.append("downloading updates")
        if su.get("CriticalUpdateInstall") is False or su.get("ConfigDataInstall") is False:
            off.append("security responses and system files")
        if off and "security responses and system files" in off or "checking for updates" in off:
            out.append(Finding(RED, "Automatic security updates are off",
                               "Turned off: " + ", ".join(off) + ". XProtect and rapid security fixes will not arrive.",
                               solution="Turn every switch on under Software Update → Automatic Updates.",
                               fix=settings_fix(core.PANE_UPDATE)))
        elif off or not su.get("AutomaticallyInstallMacOSUpdates"):
            what = ", ".join(off) or "installing macOS updates"
            out.append(Finding(YELLOW, "macOS updates are not fully automatic",
                               f"Turned off: {what}. Known vulnerabilities stay open until you install updates by hand.",
                               solution="Turn on 'Install macOS updates' under Software Update → Automatic Updates.",
                               fix=settings_fix(core.PANE_UPDATE)))
        else:
            out.append(ok("macOS checks for, downloads and installs updates automatically"))
        pending = []
        for u in su.get("RecommendedUpdates") or []:
            if isinstance(u, dict):
                name, ver = str(u.get("Display Name", "update")), str(u.get("Display Version", "")).strip()
                pending.append(name if not ver or ver in name else f"{name} {ver}")
        if pending:
            out.append(Finding(YELLOW, f"{len(pending)} update(s) offered but not installed", "", pending,
                               "Install them from Software Update.", fix=settings_fix(core.PANE_UPDATE)))
        else:
            out.append(ok("No pending macOS updates recorded"))

    for app in ("Google Chrome", "Microsoft Edge", "Brave Browser", "Firefox"):
        info = Path(f"/Applications/{app}.app/Contents/Info.plist")
        try:
            with open(info, "rb") as fh:
                ver = plistlib.load(fh).get("CFBundleShortVersionString", "?")
            days = int((time.time() - info.stat().st_mtime) / 86400)
        except Exception:
            continue
        if days > 45:
            out.append(Finding(YELLOW, f"{app} {ver} is {days} days old",
                               "Browsers ship security fixes every week or two; a build this old is missing several.",
                               solution=f"Open {app} → About, let it update, and relaunch."))
        else:
            out.append(ok(f"{app} {ver} is current ({days} days old)"))
    return out


# -------------------------------------------------------------- credentials

def _key_has_passphrase(text: str) -> bool | None:
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        body = "".join(ln for ln in text.splitlines() if ln and not ln.startswith("-----"))
        try:
            raw = base64.b64decode(body)
            if raw[:15] != b"openssh-key-v1\0":
                return None
            n = int.from_bytes(raw[15:19], "big")
            return raw[19:19 + n] != b"none"
        except Exception:
            return None
    if "BEGIN ENCRYPTED PRIVATE KEY" in text or "Proc-Type: 4,ENCRYPTED" in text:
        return True
    if "PRIVATE KEY-----" in text:
        return False
    return None


def _chmod_fix(path: Path, mode: int) -> dict:
    return {"kind": "chmod", "path": str(path), "mode": mode, "label": f"Set to {mode:o}",
            "describe": f"Runs: chmod {mode:o} {tilde(path)}  (only you will be able to read it)."}


_CRED_FILES = [
    # path, text that proves a secret is inside, level, what it is, what to do instead
    (".git-credentials", r"://[^\s:]+:[^\s@]+@", RED, "Git passwords and tokens in plaintext",
     "Switch to the Keychain helper and delete the file."),
    (".aws/credentials", r"aws_secret_access_key\s*=\s*\S+", YELLOW, "Long-lived AWS keys",
     "Use `aws sso login` or aws-vault so no static key sits on disk."),
    (".netrc", r"password\s+\S+", YELLOW, "Passwords in .netrc", "Move them to the Keychain or a credential helper."),
    (".npmrc", r"_authToken\s*=\s*(?!\$\{)\S+", YELLOW, "npm publish/install token",
     "Use a short-lived granular token and keep it in the environment: //registry.npmjs.org/:_authToken=${NPM_TOKEN}"),
    (".pypirc", r"password\s*[=:]\s*\S+", YELLOW, "PyPI upload token", "Use trusted publishing (OIDC) or keyring."),
    (".config/gh/hosts.yml", r"oauth_token:\s*\S+", YELLOW, "GitHub CLI token in plaintext",
     "Re-run `gh auth login` and choose to store the credential in the system keychain."),
    (".kube/config", r"(?:token|client-key-data):\s*\S+", YELLOW, "Kubernetes credentials",
     "Prefer exec-based or OIDC authentication with short-lived tokens."),
    (".config/gcloud/application_default_credentials.json", r"refresh_token|private_key", YELLOW,
     "Google Cloud application-default credentials", "Revoke when not in use: gcloud auth application-default revoke"),
]


def credentials() -> list:
    out = []
    ssh = HOME / ".ssh"
    if ssh.is_dir():
        m = mode_of(ssh)
        if m is not None and m & 0o077:
            out.append(Finding(RED, "~/.ssh is readable by other users", f"Mode is {m:o}; it should be 700.",
                               solution="Restrict the folder to your account.", fix=_chmod_fix(ssh, 0o700)))
        keys, open_keys, plain = 0, [], []
        try:
            entries = sorted(ssh.iterdir())
        except OSError:
            entries = []
        for p in entries:
            if not p.is_file() or p.suffix == ".pub" or p.name.startswith(("known_hosts", "config", "authorized_keys")):
                continue
            text = read_text(p, 100_000)
            if not text or "PRIVATE KEY-----" not in text:
                continue
            keys += 1
            pm = mode_of(p)
            if pm is not None and pm & 0o077:
                open_keys.append(p)
            if _key_has_passphrase(text) is False:
                plain.append(p)
        for p in open_keys:
            out.append(Finding(RED, f"Private key {tilde(p)} is readable by other users",
                               f"Mode is {mode_of(p):o}; it should be 600.", solution="Restrict the file to your account.",
                               fix=_chmod_fix(p, 0o600)))
        if plain:
            out.append(Finding(YELLOW, f"{len(plain)} SSH private key(s) have no passphrase",
                               "Infostealers and supply-chain worms copy ~/.ssh first. A key without a passphrase works "
                               "for whoever holds the file.",
                               [tilde(p) for p in plain],
                               "Add a passphrase and let the Keychain remember it, so nothing changes day to day.",
                               command=f"ssh-keygen -p -f {tilde(plain[0])} && ssh-add --apple-use-keychain {tilde(plain[0])}"))
        if keys and not plain and not open_keys:
            out.append(ok(f"{keys} SSH private key(s): passphrase-protected, correct permissions"))
        elif keys and not open_keys:
            out.append(ok("SSH key file permissions are correct"))

    found = 0
    for rel, proof, level, what, instead in _CRED_FILES:
        p = HOME / rel
        text = read_text(p, 2_000_000)
        if not text or not re.search(proof, text):
            continue
        found += 1
        m = mode_of(p)
        if m is not None and m & 0o077:
            out.append(Finding(RED, f"{tilde(p)} is readable by other users",
                               f"{what}. Mode is {m:o}; it should be 600.", solution="Restrict the file to your account.",
                               fix=_chmod_fix(p, 0o600)))
        out.append(Finding(level, f"{what} in {tilde(p)}",
                           "Stored in plaintext; any program you run can read it, and stealers look for this exact path.",
                           solution=instead))
    docker = read_json(HOME / ".docker/config.json")
    if isinstance(docker, dict) and not docker.get("credsStore"):
        hosts = [h for h, v in (docker.get("auths") or {}).items() if isinstance(v, dict) and v.get("auth")]
        if hosts:
            found += 1
            out.append(Finding(YELLOW, "Docker registry passwords in ~/.docker/config.json",
                               "Base64 is not encryption; these are readable by anything running as you.", hosts,
                               'Add "credsStore": "osxkeychain" to the file and log in again.'))
    if not found:
        out.append(ok("No plaintext credential files in the usual home-folder locations",
                      "Looked for .git-credentials, .aws/credentials, .netrc, .npmrc, .pypirc, gh, kube, gcloud and Docker."))

    rc, s = sh(["git", "config", "--global", "--get-all", "credential.helper"], timeout=5)
    helpers = s.split()
    if "store" in helpers:
        out.append(Finding(RED, "Git saves passwords in a plaintext file",
                           "credential.helper is set to 'store', which writes tokens to ~/.git-credentials unencrypted.",
                           solution="Use the macOS Keychain helper instead.",
                           command="git config --global credential.helper osxkeychain"))
    elif rc == 0 and helpers:
        out.append(ok(f"Git credential helper: {helpers[0]}"))

    leaks = []
    for name in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish"):
        text = read_text(HOME / name, 500_000)
        if text:
            leaks += [f"~/{name}:{line}  {rule} {masked}" for rule, masked, line, _s in find_secrets(text, env_style=True)]
    if leaks:
        out.append(Finding(YELLOW, "Secrets exported from shell start-up files",
                           "Every process you start inherits these, and the files are plain text.", leaks,
                           "Load them on demand from the Keychain, e.g. export KEY=$(security find-generic-password -s name -w)."))
    else:
        out.append(ok("No secrets in shell start-up files"))
    return out


# --------------------------------------------------------- exposed services

_OPEN_NO_AUTH = {6379: "Redis", 2375: "Docker API", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached",
                 8888: "Jupyter", 11434: "Ollama", 5984: "CouchDB", 8265: "Ray dashboard", 4040: "Spark UI",
                 5601: "Kibana", 9090: "Prometheus", 3100: "Loki", 9093: "Alertmanager", 8500: "Consul"}
_OPEN_DB = {5432: "PostgreSQL", 3306: "MySQL", 1433: "SQL Server", 1521: "Oracle"}
_SHARING = {22: "Remote Login (SSH)", 5900: "Screen Sharing", 445: "File Sharing (SMB)", 548: "File Sharing (AFP)",
            3283: "Remote Management", 3389: "Remote Desktop"}
_APPLE = {"ControlCenter": "AirPlay Receiver", "ControlCe": "AirPlay Receiver", "rapportd": "Handoff / Continuity",
          "sharingd": "AirDrop", "AirPlayXPCHelper": "AirPlay", "remoted": "Apple device pairing"}
_DEV_PROCS = ("python", "node", "ruby", "php", "java", "uvicorn", "gunicorn", "nginx", "httpd", "docker", "redis",
              "postgres", "mysqld", "mongod", "jupyter", "ollama", "vite", "bun", "deno", "rails", "flask", "caddy",
              "com.docke", "vpnkit", "dotnet", "rsession")


def _listeners() -> dict:
    """{port: process name or ''} for TCP sockets listening on every interface."""
    rc, s = sh(["netstat", "-an", "-p", "tcp"], timeout=8)
    ports = {}
    for ln in s.splitlines():
        f = ln.split()
        if len(f) >= 6 and f[-1] == "LISTEN" and f[0].startswith("tcp"):
            host, _, port = f[3].rpartition(".")
            if host in ("*", "0.0.0.0", "::") and port.isdigit():
                ports[int(port)] = ""
    rc, s = sh(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], timeout=8)
    name = ""
    for ln in s.splitlines():
        if ln.startswith("c"):
            name = ln[1:]
        elif ln.startswith("n"):
            host, _, port = ln[1:].rpartition(":")
            if port.isdigit() and int(port) in ports:
                ports[int(port)] = name
    return ports


def exposed_services() -> list:
    if not IS_MAC:
        return [skipped("Listening services", MAC_ONLY)]
    out = []
    ports = _listeners()
    rc, s = sh(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=6)
    fw_on = "enabled" in s.lower() or "State = 1" in s or "State = 2" in s
    fw_known = rc == 0 and "Firewall" in s

    danger, dbs, sharing, dev, other = [], [], [], [], []
    for port, proc in sorted(ports.items()):
        who = proc or "system process"
        if port in _OPEN_NO_AUTH:
            danger.append(f"{_OPEN_NO_AUTH[port]} on port {port} ({who})")
        elif port in _OPEN_DB:
            dbs.append(f"{_OPEN_DB[port]} on port {port} ({who})")
        elif port in _SHARING:
            sharing.append(f"{_SHARING[port]} on port {port}")
        elif proc in _APPLE:
            other.append(f"{_APPLE[proc]} on port {port}")
        elif proc.lower().startswith(_DEV_PROCS):
            dev.append(f"{proc} on port {port}")
        else:
            other.append(f"{who} on port {port}")

    if danger:
        out.append(Finding(RED, "A service that usually has no password is open to the network",
                           "These listen on every interface. Automated scanners look for exactly these ports to "
                           "run code, mine or enrol the machine in a botnet.", danger,
                           "Bind it to 127.0.0.1 (for Redis: `bind 127.0.0.1` and `requirepass`), or stop it when not in use."))
    if dbs:
        out.append(Finding(YELLOW, "A database accepts connections from the network", "", dbs,
                           "Set listen_addresses / bind-address to localhost unless other machines need it."))
    if sharing:
        out.append(Finding(YELLOW, "Remote access is switched on", "Anyone on the same network can attempt to log in.",
                           sharing, "Turn off the sharing services you do not use.",
                           fix=settings_fix(core.PANE_SHARING, "Open Sharing")))
    if dev:
        out.append(Finding(YELLOW, "Development servers are reachable from the network",
                           "They listen on all interfaces, not only localhost, so other devices on this Wi-Fi can reach them.",
                           dev, "Start them with --host 127.0.0.1 (or the framework's equivalent)."))
    if fw_known and not fw_on:
        ev = sorted(set(other + dev + dbs + sharing + danger))
        out.append(Finding(YELLOW, "The firewall is off",
                           f"{len(ports)} port(s) accept connections from any device on the same network."
                           if ports else "Nothing is listening right now, but anything you start will be reachable.",
                           ev, "Turn on the firewall in Network settings. Apps you allow keep working.",
                           fix=settings_fix(core.PANE_FIREWALL, "Open Firewall")))
    elif fw_on:
        out.append(ok("The firewall is on"))
    if not (danger or dbs or sharing or dev):
        extra = f" Also listening: {', '.join(other)}." if other and fw_on else ""
        out.append(ok("No developer services, databases or remote access exposed to the network", extra.strip()))
    return out


# ------------------------------------------------------------------ network

def network(tree) -> list:
    out = []
    if IS_MAC:
        rc, s = sh(["system_profiler", "SPAirPortDataType", "-json"], timeout=25)
        mode = None
        try:
            for itf in json.loads(s[s.index("{"):])["SPAirPortDataType"][0].get("spairport_airport_interfaces", []):
                cur = itf.get("spairport_current_network_information") or {}
                if cur.get("spairport_security_mode"):
                    mode = cur["spairport_security_mode"].replace("spairport_security_mode_", "")
        except Exception:
            mode = None
        if mode is None:
            out.append(skipped("Wi-Fi", "Not connected to Wi-Fi, or the security mode could not be read."))
        elif mode in ("none", "wep"):
            out.append(Finding(RED, "This Wi-Fi network is " + ("open (no encryption)" if mode == "none" else "using WEP"),
                               "Anyone nearby can read or alter traffic that is not separately encrypted.",
                               solution="Avoid logging in to anything here, or use a VPN you trust.",
                               fix=settings_fix(core.PANE_WIFI, "Open Wi-Fi")))
        elif mode in ("wpa_personal", "wpa_personal_mixed", "wpa_enterprise"):
            out.append(Finding(YELLOW, "This Wi-Fi network uses first-generation WPA",
                               f"Security mode: {mode}. TKIP has known weaknesses.",
                               solution="If it is your router, switch it to WPA2/WPA3."))
        else:
            out.append(ok(f"Wi-Fi is encrypted ({mode.replace('_', ' ')})"))

        rc, s = sh(["scutil", "--proxy"], timeout=6)
        kv = dict(re.findall(r"^\s*(\w+)\s*:\s*(\S+)\s*$", s, re.M))
        via = []
        for kind in ("HTTP", "HTTPS", "SOCKS"):
            if kv.get(kind + "Enable") == "1":
                via.append(f"{kind} → {kv.get(kind + 'Proxy', '?')}:{kv.get(kind + 'Port', '?')}")
        if kv.get("ProxyAutoConfigEnable") == "1":
            via.append(f"auto-config script → {kv.get('ProxyAutoConfigURLString', '?')}")
        if via:
            out.append(Finding(YELLOW, "Traffic is routed through a proxy",
                               "Whoever runs the proxy sees the sites you visit and, with a trusted certificate, the content.",
                               via, "Expected on some corporate or school networks. Otherwise remove it in Network → Details → Proxies.",
                               fix=settings_fix(core.PANE_NETWORK, "Open Network")))
        else:
            out.append(ok("No system proxy configured"))

        certs = []
        for args, scope in ((["security", "dump-trust-settings", "-d"], "system"), (["security", "dump-trust-settings"], "user")):
            rc, s = sh(args, timeout=8)
            for block in re.split(r"(?m)^(?=Cert \d+:)", s)[1:]:
                name = block.split("\n", 1)[0].split(":", 1)[1].strip()
                if "Deny" not in block:
                    certs.append(f"{name} ({scope})")
        if certs:
            out.append(Finding(YELLOW, f"{len(certs)} certificate(s) were given extra trust",
                               "A locally trusted root certificate lets its owner sign any website, which is how "
                               "interception tools (and some banking or security software) decrypt HTTPS.",
                               certs, "Open Keychain Access → System → Certificates and remove the ones you cannot attribute.",
                               command="security dump-trust-settings -d"))
        else:
            out.append(ok("No extra trusted root certificates"))

        rc, s = sh(["profiles", "list"], timeout=8)
        profs = re.findall(r"profileIdentifier:\s*(\S+)", s)
        if profs:
            out.append(Finding(YELLOW, f"{len(profs)} configuration profile(s) installed",
                               "Profiles can set proxies, DNS and trusted certificates.", profs,
                               "Remove profiles you did not install on purpose (Settings → General → Device Management).",
                               fix=settings_fix(core.PANE_PRIVACY)))
        elif rc == 0:
            out.append(ok("No user configuration profiles"))
    else:
        out.append(skipped("Wi-Fi, proxy and certificates", MAC_ONLY))

    hosts = read_text(Path("/etc/hosts")) or ""
    extra = []
    for ln in hosts.splitlines():
        ln = ln.split("#", 1)[0].strip()
        f = ln.split()
        if len(f) >= 2 and not all(n in ("localhost", "broadcasthost", "ip6-localhost", "ip6-loopback", "local")
                                   or n.endswith((".localhost", ".local", ".test", ".internal")) for n in f[1:]):
            extra.append(ln)
    if extra:
        out.append(Finding(YELLOW, f"/etc/hosts overrides {len(extra)} name(s)",
                           "Entries here silently redirect a site to another address.", extra,
                           "Keep only the entries you added yourself.", command="sudo nano /etc/hosts"))
    else:
        out.append(ok("/etc/hosts has no custom redirects"))

    clear = [f"{tree.rel(r.root) or '.'}  {u}" for r in tree.repos for u in r.remotes if u.startswith(("http://", "git://"))]
    if clear:
        out.append(Finding(YELLOW, "Git remotes without encryption",
                           "Code is fetched over http:// or git://, so it can be read or replaced in transit.", clear,
                           "Switch the remote to https:// or ssh.", command="git remote set-url origin https://…"))
    elif any(r.remotes for r in tree.repos):
        out.append(ok("All git remotes use https or ssh"))
    return out


# ------------------------------------------------------- browser extensions

_BROWSERS = {
    "Chrome": "Library/Application Support/Google/Chrome", "Edge": "Library/Application Support/Microsoft Edge",
    "Brave": "Library/Application Support/BraveSoftware/Brave-Browser", "Arc": "Library/Application Support/Arc/User Data",
    "Chromium": "Library/Application Support/Chromium", "Vivaldi": "Library/Application Support/Vivaldi",
    "Chrome (Linux)": ".config/google-chrome", "Chromium (Linux)": ".config/chromium",
}
_ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
_POWER = {"cookies": "read cookies (sessions)", "webRequest": "watch network requests", "debugger": "attach the debugger",
          "proxy": "reroute traffic", "nativeMessaging": "talk to a program on this computer",
          "clipboardRead": "read the clipboard", "history": "read history", "management": "manage other extensions",
          "desktopCapture": "capture the screen", "tabCapture": "capture tabs", "privacy": "change privacy settings"}


def _ext_name(manifest: dict, folder: Path | None) -> str:
    name = str(manifest.get("name", ""))
    if name.startswith("__MSG_") and folder:
        key = name[6:-2].lower()
        for loc in (manifest.get("default_locale", "en"), "en", "en_US"):
            msgs = read_json(folder / "_locales" / loc / "messages.json")
            if isinstance(msgs, dict):
                for k, v in msgs.items():
                    if k.lower() == key and isinstance(v, dict):
                        return str(v.get("message", name))
    return name


def browser_extensions() -> list:
    seen, profiles_read = {}, 0
    for browser, rel in _BROWSERS.items():
        base = HOME / rel
        if not base.is_dir():
            continue
        for prof in [base / "Default", *sorted(base.glob("Profile *"))]:
            settings = {}
            for fn in ("Secure Preferences", "Preferences"):
                data = read_json(prof / fn)
                if isinstance(data, dict):
                    settings.update((data.get("extensions") or {}).get("settings") or {})
            if not settings:
                continue
            profiles_read += 1
            for ext_id, v in settings.items():
                if not isinstance(v, dict) or v.get("location") in (5, 10) or "manifest" not in v and "path" not in v:
                    continue
                reasons = v.get("disable_reasons")
                if v.get("state") == 0 or (reasons not in (None, 0, [])):
                    continue
                path = str(v.get("path", ""))
                folder = Path(path) if path.startswith("/") else prof / "Extensions" / path
                manifest = v.get("manifest") or read_json(folder / "manifest.json") or {}
                perms = v.get("active_permissions") or v.get("granted_permissions") or {}
                api = set(map(str, perms.get("api") or manifest.get("permissions") or []))
                hosts = set(map(str, (perms.get("explicit_host") or []) + (perms.get("scriptable_host") or [])))
                if not perms:
                    hosts |= set(map(str, manifest.get("host_permissions") or []))
                    for cs in manifest.get("content_scripts") or []:
                        hosts |= set(map(str, cs.get("matches") or []))
                    hosts |= {p for p in api if "://" in p or p == "<all_urls>"}
                e = seen.setdefault(ext_id, {"name": _ext_name(manifest, folder) or ext_id, "where": [], "api": set(),
                                             "all": False, "location": v.get("location"), "store": v.get("from_webstore"),
                                             "folder": folder})
                e["where"].append(f"{browser}/{prof.name}")
                e["api"] |= api
                e["all"] = e["all"] or bool(hosts & _ALL_SITES)

    if not profiles_read:
        return [skipped("Browser extensions", "No Chromium-based browser profile was found.")]
    red, yellow, plain = [], [], 0
    for ext_id, e in seen.items():
        powers = [_POWER[p] for p in sorted(e["api"]) if p in _POWER]
        access = ("every site" if e["all"] else "some sites") + (": " + ", ".join(powers) if powers else "")
        line = f"{e['name']}  [{', '.join(sorted(set(e['where'])))}]  {access}  id {ext_id}"
        ours = core.ROOT in e["folder"].parents or e["folder"] == core.ROOT / "main" / "extension"
        if ours:
            plain += 1
        elif e["location"] == 4:
            yellow.append(line + "  (loaded unpacked from " + tilde(e["folder"]) + ")")
        elif e["store"] is False:
            (red if e["all"] else yellow).append(line + "  (not from the Web Store)")
        elif e["all"] and powers:
            yellow.append(line)
        else:
            plain += 1
    out = []
    if red:
        out.append(Finding(RED, "Extensions from outside the Web Store can read every page",
                           "They were never reviewed by the store and have access to everything you see and type.", red,
                           "Remove them unless your organisation installed them. Then sign out of important sites and back in.",
                           command="chrome://extensions"))
    if yellow:
        out.append(Finding(YELLOW, f"{len(yellow)} extension(s) hold the access a stealer would need",
                           "Each can read every site and also do what is listed. That is legitimate for password managers "
                           "and blockers, and it is exactly what the 2026 cookie-stealing extensions requested.", yellow,
                           "Remove the ones you do not use; for the rest set Site access to 'On click' or to specific sites.",
                           command="chrome://extensions"))
    if not red and not yellow:
        out.append(ok("No extension combines all-site access with sensitive permissions",
                      f"{len(seen)} enabled extension(s) across {profiles_read} profile(s)."))
    elif plain:
        out.append(ok(f"{plain} other extension(s) have limited access"))
    return out


# ----------------------------------------------------------------- physical

def physical() -> list:
    if not IS_MAC:
        return [skipped("Disk encryption and screen lock", MAC_ONLY)]
    out = []
    rc, s = sh(["fdesetup", "status"], timeout=8)
    if "FileVault is On" in s:
        out.append(ok("FileVault disk encryption is on"))
    elif "FileVault is Off" in s:
        out.append(Finding(RED, "The disk is not encrypted",
                           "FileVault is off: anyone with the laptop can read every file without your password.",
                           solution="Turn on FileVault and store the recovery key somewhere other than this Mac.",
                           fix=settings_fix(core.PANE_PRIVACY + "?FileVault", "Open FileVault")))
    else:
        out.append(skipped("FileVault", "fdesetup gave no answer."))

    rc, s = sh(["sysadminctl", "-screenLock", "status"], timeout=8)
    m = re.search(r"screenLock delay is (immediate|[\d.]+ seconds)|screenLock is (off)", s)
    if m and m.group(2):
        out.append(Finding(RED, "No password is required after sleep or screen saver",
                           "An unattended Mac can be used by anyone who opens the lid.",
                           solution="Require the password immediately.", fix=settings_fix(core.PANE_LOCK, "Open Lock Screen")))
    elif m and m.group(1) != "immediate" and float(m.group(1).split()[0]) > 300:
        out.append(Finding(YELLOW, f"The screen stays unlocked for {int(float(m.group(1).split()[0]) / 60)} minutes after sleep",
                           "", solution="Shorten the delay to 'immediately' or a few seconds.",
                           fix=settings_fix(core.PANE_LOCK, "Open Lock Screen")))
    elif m:
        out.append(ok(f"Password required after sleep ({m.group(1)})"))
    else:
        out.append(skipped("Screen lock", "The screen-lock setting could not be read."))

    rc, s = sh(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], timeout=5)
    if rc == 0 and s.strip() and "does not exist" not in s:
        out.append(Finding(RED, "Automatic login is on", f"The Mac signs in as '{s.strip()}' without a password at start-up.",
                           solution="Turn off automatic login.", fix=settings_fix(core.PANE_USERS, "Open Users & Groups")))
    else:
        out.append(ok("Automatic login is off"))
    rc, s = sh(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"], timeout=5)
    if s.strip() == "1":
        out.append(Finding(YELLOW, "The guest account is enabled", "Anyone can start a session on this Mac.",
                           solution="Turn off the guest user.", fix=settings_fix(core.PANE_USERS, "Open Users & Groups")))
    else:
        out.append(ok("Guest account is off"))
    return out
