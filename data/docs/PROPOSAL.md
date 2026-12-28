# vacine: proposal and demo

> A record of the original plan, written on 2026-12-23. The folders have been reorganised since, so the paths
> below are the old ones (`web/` is now `main/web/`, `vacine/` is `functions/vacine/`, `cases/` is `data/cases/`),
> and the tool has grown from 14 cases to 19. For the current state see [REFERENCE.md](REFERENCE.md).

Status: built and demonstrated locally on 2026-12-23, then published the same day at the owner's request as the
private GitHub repository `vacine`. Sections 8 and 9 list what is still open.

## 1. Goal

One tool that answers "how exposed is the environment I am working in?" by evaluating it against the attack cases
that actually occur, and a companion that watches the browser, where the scanner cannot see.

## 2. What was built

| Deliverable | Where | State |
|---|---|---|
| Case research: 14 cases, each with risk types, root causes, solutions, sources | `cases/` | Done |
| README summarising case types, root causes, solutions | `README.md` | Done |
| Scanner with traffic lights, reasons, solutions, fix buttons | `vacine/` | Done, tested |
| Web page version: choose a folder, scan in the browser, no install | `web/` | Done, tested in Chrome 159 |
| Chrome extension that notifies only on a concerning signal | `extension/` | Done, tested in Chrome 159 |
| Demo: sample unsafe project, demo web pages, screenshots | `--demo`, `extension/demo/`, `docs/screenshots/` | Done |

## 3. Case model

Fourteen cases, chosen from current reporting (Verizon DBIR 2026, OWASP Top 10:2025, GitGuardian, Sophos, Microsoft,
Unit 42 and others; full list per case in `cases/`):

phishing and social engineering · malware and infostealers · ransomware and data loss · unpatched software ·
credential theft · secrets in code · software supply chain · injection and insecure code · exposed services ·
network interception · malicious browser extensions · AI agents and MCP tool poisoning · web skimming ·
device theft.

DDoS is covered from the side a personal machine can influence: exposed services that get enrolled in botnets.

`cases/catalog.json` is the single source. The per-case notes, the README table and the scanner's interface text are
all generated from it, so the documentation and the tool cannot drift apart.

## 4. Scanner design

- **Python standard library only.** This Mac has no Node toolchain, and a security tool should not start by
  installing dependencies.
- **One walk of the chosen folder** feeds every repository-level check (secrets, dependencies, workflows, code
  patterns, agent files, HTML). Machine checks read macOS settings through the system's own commands.
- **Output per case:** a light, the types of risk, findings with specifics (file:line, setting, port, process), and
  the solution. Red means confirmed, yellow means weakness or needs judgement, green means all passed, hollow means
  not checked.
- **Interface:** a single local web page, 14 rows, nothing else. A terminal mode and JSON output exist for scripting.
- **Fixes:** four whitelisted, reversible, unprivileged actions, each confirmed in a dialog. The tool never requests a
  password; privileged changes are a Settings link or a command to copy.
- **The tool's own attack surface:** the web page listens on loopback only, requires a random per-run token on every
  API call, rejects foreign Host headers, sets a strict Content-Security-Policy and renders all scanned text as text.
  The browser sends a finding id, never a command. git is invoked with the config keys that could execute repository
  code switched off. Secret values are masked before they leave the check that found them.

## 4a. Web page design

- The scanner's interface and the stand-alone page are the same files in `web/`. With an access token in the URL the
  page talks to the Python scanner; without one it uses the browser's folder chooser and scans in the page.
- In the browser the page reads `.git/index` to tell committed files from uncommitted ones and applies `.gitignore`
  rules itself, so "committed secret" (red) and "one `git add` away" (yellow) mean the same as in the desktop scanner.
- Machine-level cases are reported as not checked. A case that is mostly about the machine (backups, network) is never
  shown green on the strength of its small folder-level part.

## 5. Extension design

- A detector runs in each page before the page's own scripts. It remembers what is typed into password and card
  fields and compares that with everything leaving the page by any script-reachable channel.
- Concerning signals: sensitive value sent to another site; sent in cleartext; requested on a non-HTTPS page; hidden
  or obfuscated command written to the clipboard.
- Silence by default: no badge, no notice, no log unless a signal fires. Known payment and identity providers and
  user-approved pairs are exempt.
- Minimal permissions (`storage`, `notifications`), no network access, no typed values in any message or storage.

## 6. Verification

| What | Result |
|---|---|
| Scanner unit tests (`tests/test_vacine.py`) | 13 of 13 pass |
| Demo project (`--demo`) | Every repository-level case fires as intended: 4 red, 9 yellow, 1 green |
| Web page in headless Chrome | Scan renders, fix button appended `.env` to the demo `.gitignore` after confirmation |
| API access control | No token: 403. Valid token with foreign Host header: 403. Valid: 200 |
| Web page end to end in headless Chrome 159 (`tests/e2e_web.py`) | 12 of 12: in-browser lights and finding titles match the Python scanner on the demo project; fix button wrote `.gitignore`; page runs when opened as a file; desktop-mode folder chooser works |
| Extension end to end in headless Chrome 159 (`tests/e2e_extension.py`) | Password skimmer, card skimmer (base64 body) and clipboard lure detected; ordinary page silent |

Not verified: the browser's real folder-chooser dialog (it cannot be clicked in an automated browser, so the test
feeds the same code a folder through the browser's private file system), in-browser speed on a very large folder,
Firefox and Safari, the System Settings deep links (opening them would have taken over the screen during the build),
behaviour on Linux or Windows, and the extension in a normal (non-headless) Chrome window with the OS notification.

## 7. Known limits

See "Limits" in the README. The two that matter most: secret detection covers the working tree, not git history;
and the extension's in-page hooks can be evaded by a page written to evade them.

## 8. Roadmap (not built)

1. Extension: a second, tamper-proof check in the background worker using `webRequest` request bodies.
2. Scanner: git-history secret scan; known-compromised package list (needs a network feed, so opt-in).
3. Scanner: Linux and Windows machine checks.
4. Re-check a single case after a fix instead of rescanning everything.
5. Scheduled scan with a notification when a light changes.

## 9. Decisions

1. Approve the case list and the red/yellow thresholds (for example: "no backup at all" is red; "sync but no
   versioned backup" is yellow).
2. Approve the fix policy (no privileged actions, ever).
3. Name and visibility: decided. Published as the private GitHub repository `vacine`, screenshots included (they
   show only demo data and collapsed machine rows).
