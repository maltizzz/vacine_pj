# vacine: reference

The details behind the short [README](../../README.md): every check, every signal, the limits and the tests.
Paths are written from the top of the repository.

A security check-up for the machine and folder it runs on, in three parts:

- **Scanner** (`python3 functions/vacine`): evaluates the environment against 19 common attack cases and shows one
  traffic light per case, with the reasons found on *this* machine and repository, and what to do about each.
- **Web page** (`main/web/index.html`): the same report with nothing to install. Open the page, choose a folder, and it is
  checked inside the browser.
- **Vacine Watch** (Chrome extension in `main/extension/`): watches pages at run time and speaks up only when a page sends
  a password or card number somewhere it should not, plants a command on the clipboard, fakes its address, or an AI
  chat answer leaks text. It also quietly notes weak sign-in tokens and text hidden for AI assistants.

Everything runs locally. Nothing is uploaded. The scanner is read-only unless you press a fix button and confirm it.

**New here? Read [GUIDE.md](GUIDE.md)**: plain step-by-step instructions for the web page and the extension. The same
instructions are built into both products (the *How to use* link).

![The report after a scan](../screenshots/web-browser-mode.png)

## Quick start

Requires Python 3.9+ (standard library only, nothing to install). Checks of machine settings are implemented for macOS.

```sh
python3 functions/vacine ~/code/my-project       # opens the report in your browser
python3 functions/vacine --demo                  # scan a generated, deliberately unsafe sample project
python3 functions/vacine . --cli                 # print the report in the terminal instead
python3 functions/vacine . --json --fail-on red  # for scripts and CI: exit 1 if anything is red
python3 functions/vacine --machine-only          # skip the folder, check only the machine
```

## The web page

`main/web/` is one page that runs two ways:

| | Opened on its own | Served by the scanner |
|---|---|---|
| How | Open `main/web/index.html` in Chrome or Edge, or put the `main/web/` folder on any static host | `python3 functions/vacine` |
| Choosing a folder | The browser's folder chooser, or drop a folder on the page, or the basic folder picker | A folder browser in the page, or type a path |
| Where the scan runs | In the page ([`main/web/scan.js`](../../main/web/scan.js)); files are read locally and never uploaded | In the Python scanner |
| Cases covered | The folder-level ones: secrets, supply chain, insecure code, AI agent files, web skimming, the five rule-based cases (15 to 19), plus git remotes | All 19, including machine settings |
| Fix buttons | Add to `.gitignore` (the browser asks permission to save) | All four kinds |

A web page cannot read system settings, so on its own the page shows the seven machine-only cases as not checked
instead of guessing. The page's content-security-policy allows it to load only its own files.

Chrome will not let a page open the home, Desktop, Documents or Downloads folder itself; choose a folder inside them.
The chooser dialog also does not work inside an embedded preview (for example an editor's built-in browser pane): the
page then says so, and dropping a folder or the basic folder picker still work. Firefox and Safari have no chooser of
that kind and use the basic picker, which lists every file before scanning and has no fix buttons.

![The page before a folder is chosen](../screenshots/web-welcome.png)

### A prompt for an AI assistant

When a scan has red or yellow findings, **Make a prompt for an AI assistant** writes a text to paste into the assistant
you use (each case also has a button for its own findings). The prompt asks the assistant to take the findings one at a
time, look at the real code before judging, say whether each is a real problem or a false alarm and how sure it is,
propose the smallest fix, and show every change before making it. Two options: red and yellow or red only, and whether
the assistant can open your files (a coding agent) or not (a chat, which will ask you to paste the lines).

The text is built in the page by [`main/web/prompt.js`](../../main/web/prompt.js); vacine sends nothing anywhere. Because the findings
quote file names and lines that other people may have written:

- secret values are masked a second time (known token formats, passwords in URLs, `name = value` pairs in quoted lines);
- the findings sit inside a fence that quoted text cannot close, invisible and direction-changing characters are
  removed, and the prompt tells the assistant to treat that block as information and to report any instruction it
  finds there instead of following it;
- at most 60 findings go into one prompt, the most serious first.

The prompt still names your files and quotes the lines the report lists, so read it before pasting it into an online
service. An assistant can be wrong: it is a second opinion on the scanner's findings, not a guarantee.

## The cases

Researched on 2026-12-23. Each case has a reference note in [`data/cases/`](../cases/) with risk types, root causes, solutions,
how it is evaluated, and sources. The notes and this table are generated from [`data/cases/catalog.json`](../cases/catalog.json).

<!-- cases:start -->
| # | Case | Root causes | Solutions | Checked by |
|---|---|---|---|---|
| 1 | [Phishing & social engineering](../cases/01-phishing.md) | People act on urgency and authority before checking the origin; Shells run whatever is pasted, with the user's full rights | Never paste a command from a web page, CAPTCHA or chat into Terminal; Use passkeys or hardware keys; a password manager only fills on the real domain | scanner + extension |
| 2 | [Malware & infostealers](../cases/02-malware.md) | The user runs the malware themselves (fake app, ClickFix command); A fake password dialog hands over the key that unwraps the Keychain | Keep SIP, Gatekeeper and XProtect enabled and current; Review launch items you do not recognise; remove ones pointing at temp or hidden paths | scanner |
| 3 | [Ransomware & data loss](../cases/03-ransomware.md) | No backup, or the only backup is reachable (and encryptable) from the infected machine; Initial access through stolen identities, phishing or unpatched services | Automatic, versioned backups with one copy offline or off-site (3-2-1); Test a restore occasionally | scanner |
| 4 | [Unpatched software](../cases/04-unpatched.md) | Automatic updates turned off or postponed; Updates downloaded but never applied because the app or machine is not restarted | Turn on automatic OS updates and security responses; Restart the browser when it shows an update is pending | scanner |
| 5 | [Credential theft & weak authentication](../cases/05-credentials.md) | Long-lived secrets stored in plaintext dotfiles; Private keys with no passphrase, or readable by other users | Keep tokens in the Keychain or a secrets manager, not in dotfiles; Put a passphrase on SSH keys; keep ~/.ssh at 700 and keys at 600 | scanner + extension |
| 6 | [Secrets in code](../cases/06-secrets.md) | Configuration and code share the same files; .gitignore missing the files that hold secrets | Load secrets from the environment or a secrets manager; Ignore .env and key files before the first commit | scanner + extension |
| 7 | [Software supply chain](../cases/07-supply-chain.md) | Install scripts run arbitrary code with the developer's credentials; Version ranges and missing lockfiles pull whatever was published last | Commit a lockfile and install from it (npm ci, pip --require-hashes); Disable install scripts by default (ignore-scripts=true) and allow them per package | scanner |
| 8 | [Injection & insecure code](../cases/08-insecure-code.md) | Queries, commands or HTML assembled by string concatenation; eval-style APIs used on data | Parameterised queries and argument arrays instead of string building; textContent or a templating layer that escapes by default; add a Content-Security-Policy | scanner |
| 9 | [Exposed services & misconfiguration](../cases/09-exposed-services.md) | Services bind to 0.0.0.0 by default or by copy-pasted config; No authentication on tools meant for localhost | Bind development services to 127.0.0.1; Require authentication on databases, caches and APIs | scanner |
| 10 | [Network interception](../cases/10-network.md) | Networks with no or legacy encryption; Software (or malware) that installs its own root CA or proxy | Avoid open Wi-Fi for anything sensitive, or use a VPN you trust; Review trusted root certificates, proxies and profiles; remove what you cannot explain | scanner + extension |
| 11 | [Malicious browser extensions](../cases/11-browser-extensions.md) | Extensions request far broader permissions than they need; Updates are silent, so trust given once is trust given forever | Remove extensions you do not use; Restrict site access to 'on click' or specific sites | scanner |
| 12 | [AI agents & MCP tool poisoning](../cases/12-ai-agents.md) | Models cannot reliably separate instructions from data; MCP servers run as local processes with the user's rights and are fetched unpinned | Pin MCP servers to a version; review what each one can reach; Reference secrets through environment variables, not literals in config | scanner |
| 13 | [Web skimming & in-page data exfiltration](../cases/13-web-skimming.md) | Third-party scripts run with full access to the page; No Subresource Integrity or Content-Security-Policy to limit what loads and where data goes | Minimise third-party scripts on pages that take credentials or payments; Add integrity= (SRI) to external scripts and enforce a Content-Security-Policy | scanner + extension |
| 14 | [Device theft & physical access](../cases/14-physical.md) | Disk encryption off; No password required on wake, or a long delay | Turn on FileVault; Require the password immediately after sleep or screen saver | scanner |
| 15 | [Broken access control in APIs](../cases/15-access-control.md) | The query names the record but not who may see it; Access is checked on the page that links to a function, not on the function | Put the signed-in user into every query (owner = current user) or check ownership before returning; Check the role on the route itself, with a decorator or middleware | scanner |
| 16 | [Weak tokens & sign-in flows](../cases/16-auth-tokens.md) | Signature verification switched off, or the 'none' algorithm allowed; A short or well-known signing secret | Verify every token and list the one algorithm you sign with; Sign with a long random secret kept outside the code, or with a private key | scanner + extension |
| 17 | [AI applications & prompt injection](../cases/17-ai-apps.md) | Text written by others is placed where the model treats it as instructions; Model output is rendered as HTML or Markdown without a sanitiser | Keep the system prompt fixed and pass retrieved text as marked, untrusted data; Sanitise rendered answers and block images and links to other sites | scanner + extension |
| 18 | [Cloud & container misconfiguration](../cases/18-cloud-containers.md) | Containers run as root, privileged, or with the Docker socket; Wildcard roles and cluster-admin bindings for convenience | Run as an unprivileged user; drop capabilities; never mount the Docker socket; Follow the 'restricted' Pod Security Standard | scanner |
| 19 | [Debug modes & leaked internals](../cases/19-debug-surfaces.md) | Development settings copied to production; Example Compose files used unchanged | Read debug flags from the environment and default them to off; Generate every password; keep it in an ignored file or a secret store | scanner |
<!-- cases:end -->

Two things from the research shaped the tool. First, the 2026 Verizon DBIR reports exploitation of known
vulnerabilities (31%) overtaking stolen credentials as the top way in, with 48% of breaches involving a third party,
so patch state and the supply chain get their own lights. Second, on a developer's Mac the realistic attacker is an
infostealer or a poisoned dependency that goes straight for plaintext keys, tokens and agent configs, so those files
are checked by exact path.

Figures in the notes come from search results and press coverage of the cited reports; they were not verified against
the full primary documents.

## Reading the lights

| Light | Meaning |
|---|---|
| Red | A confirmed exposure: a real token format in a tracked file, disk encryption off, an unauthenticated service open to the network. Act on it. |
| Yellow | A weakness, or a pattern that needs a human to judge: an unpinned dependency, a key without a passphrase, `eval()` on a variable. |
| Green | Every check in the case passed. |
| Hollow | Not checked: nothing to inspect, or the check is not available on this system. |

A case takes the colour of its worst finding. Each finding shows the risk, the reason with specifics (file and line,
setting, process, port) and a solution. Secrets are never displayed: only the first four characters and the length.

Injection and insecure-code findings stop at yellow on purpose. They are pattern matches and cannot tell whether the
value is attacker-controlled.

## Fix buttons

Where a fix is safe to automate there is a button. There are exactly four kinds of action
([`functions/vacine/fixes.py`](../../functions/vacine/fixes.py)), each described in a confirmation dialog before it runs:

| Action | Used for |
|---|---|
| `chmod 600/700` on a file you own in your home folder | Key and credential files readable by other users |
| Append one line to `.gitignore` or `~/.npmrc` | Un-ignored `.env` files; `ignore-scripts=true` |
| Open a System Settings pane | Firewall, FileVault, updates, sharing, lock screen, Time Machine |
| Reveal a file in Finder | Suspicious launch items |

vacine never asks for your password and never runs with administrator rights. Anything that needs them is offered as a
Settings link or as a command to copy. Rotating a leaked key cannot be automated and is always left to you.

## Vacine Watch (Chrome extension)

Load it: `chrome://extensions` → enable Developer mode → **Load unpacked** → choose the `main/extension/` folder.

It warns, with an in-page notice, a system notification and a badge, when:

| Signal | How it is detected |
|---|---|
| A typed password or card number is sent to another site | Values typed into password and card fields are remembered in the tab's memory and compared with everything leaving through fetch, XHR, beacon, WebSocket, WebRTC data channels, image/script/frame URLs, form posts and redirects, including URL-encoded, base64 and hex forms |
| The same data is sent over plain http | As above, to the page's own site without TLS |
| A page asks for a password or card number without HTTPS | Field inspection |
| A page puts a hidden or disguised command on the clipboard (ClickFix) | Clipboard writes are checked for download-and-run commands that are obfuscated or not visibly shown on the page |

| The address is written with lookalike letters | Internationalised host names are decoded; a label that mixes Latin with Cyrillic or Greek letters, or is made only of letters that look Latin, is flagged |
| An AI chat answer loads an image that carries sentences to another site | On AI chat sites, image addresses on other sites are checked for readable text in the query (plain, URL-encoded, base64 or hex) |
| The page keeps a sign-in token that says `alg: none` | Tokens in localStorage, sessionStorage and readable cookies are decoded in the page; only the kind is reported |

It also keeps **notices**: things worth knowing about a page that are not an attack on you in progress. A notice changes
the badge to an amber number and is listed in the popup; no box and no notification appear.

| Notice | How it is detected |
|---|---|
| A sign-in token is in the address bar | `access_token`, `id_token`, `refresh_token` or a JWT in the query or fragment |
| A sign-in request has no `state` value, or returns the token in the address | The address is an OAuth authorization request (`response_type`, `client_id`, `redirect_uri`) |
| The page keeps a sign-in token that never expires | A stored JWT with a subject and no `exp` |
| The page hides text addressed to AI assistants | Text nodes and comments with instruction phrases that are not visible (display, size, position, colour) |
| A secret key is visible in the page's own scripts | Known secret-key formats in inline scripts; keys that are public by design are not listed |

All of these read the open page only. Nothing is requested, sent or changed, and no new permission is needed.

It stays silent otherwise: known payment and identity providers are expected destinations, a documentation page copying
the command it displays is normal, and you can mark any site-to-destination pair as expected.

The popup has an on/off switch. While it is off the badge reads "off", signals are dropped and no warning is shown;
the choice is kept across restarts.

Permissions are `storage` and `notifications` only. Signals contain the kind of data, the channel and the hostnames,
never the typed values. The extension makes no network requests.

Try it without risk: `python3 main/extension/demo/serve.py`, then open <http://localhost:8377>. The "attacker" in those pages
is a second port on your own machine that discards what it receives.

![Extension warning](../screenshots/extension-password-warning.png)

## Limits

- The first folder rules exist twice, in Python and in `main/web/scan.js`; a rule added to one side must be added to the
  other. The rules added since (cases 15 to 19 and the extra rules of cases 7 and 8) live once, in
  [`data/cases/rules.json`](../cases/rules.json), which both scanners read. `functions/tests/e2e_web.py` fails if the two scanners
  disagree on the demo project, and a unit test fails if a rule has no example in it.
- The code rules are pattern matches. They cannot tell whether a value is attacker-controlled or whether another layer
  checks access, so they report "review this" (yellow); red is kept for settings that are wrong whatever the context.
  They do not replace a penetration test of a running application.
- The new extension checks are heuristics too: the AI-chat check runs on a fixed list of chat sites, and the lookalike
  check covers Cyrillic and Greek letters.
- The scanner inspects configuration and files. It is not antivirus: it does not scan binaries, memory or network traffic.
- Secret detection reads the working tree, not git history. Use gitleaks or trufflehog for history.
- Machine checks are macOS-only; on other systems those cases show as not checked.
- System-level items that need administrator rights to read (system configuration profiles, the login-items database,
  Time Machine's last backup date) are reported as not verified.
- The extension's detector runs inside the page, so a page written specifically to evade it (for example by taking a
  clean `fetch` from a new iframe before the hooks apply there, or by exfiltrating through CSS) can get past it. It
  targets commodity skimmers and lures, not a determined adversary. Card detection needs a Luhn-valid number.
- The System Settings links use the pane identifiers of macOS 13 and later.

## Layout

```
main/         the two products
  web/          the page: index.html, app.js (both modes), scan.js (in-browser scanner),
                prompt.js (the prompt for an AI assistant), catalog.js and rules.js (generated)
  extension/    Vacine Watch: manifest, detector (page world), bridge, background, popup, demo pages
functions/    the code behind them
  vacine/       the scanner: core, tree (folder walk), host (machine checks), repo (folder checks),
                engine, fixes, server (serves main/web/), demo (sample project generator)
  tools/        build_docs.py, make_icons.py
  tests/        unit tests and the headless-Chrome end-to-end tests
data/         what the code reads, and the documents
  cases/        catalog.json (source of truth) and one generated reference note per case;
                rules.json (the folder rules both scanners share)
  docs/         this file, GUIDE.md, PROPOSAL.md
  screenshots/  the pictures used in the documents
```

## Tests

```sh
python3 -m unittest discover -s functions/tests -p 'test_*.py'   # scanner
python3 functions/tests/e2e_web.py                               # web page, both modes, in headless Chrome
python3 functions/tests/e2e_extension.py                         # extension, in headless Chrome
python3 functions/tools/build_docs.py                            # regenerate data/cases/*.md, the table above, catalog.js and rules.js
```
