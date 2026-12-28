# vacine_pj

## 1. What this repo does

**The problem.** Most data leaks on a personal computer are ordinary: a password or API key saved in a project
folder, a risky line of code, or a web page that quietly sends what you type to another site. Checking for these
usually means uploading your files to an online service, or learning tools built for security experts.

**What this repo does.** It gives you two small tools that check for 19 common kinds of attack and explain each
result in plain words, with a red, yellow or green light. Both run entirely on your own computer. Nothing is
uploaded, and there is nothing to install besides Chrome.

## 2. The two products

### vacine web page: checks a folder

![The web page after a scan](data/screenshots/web-browser-mode.png)

**What it does.** You choose a project folder. The page shows one light for each kind of attack and, for each one,
what it found, why it matters and how to fix it.

**How it works.**

1. The page reads the files of the folder you chose, inside your browser.
2. It compares each file with a list of rules: the formats of real secret keys, risky code patterns, dependencies
   without a fixed version, and unsafe container and AI-agent settings.
3. It reads the folder's git data to tell a secret that is already committed (red) from one that is not committed
   yet (yellow).
4. Each kind of attack takes the colour of its worst finding. Secrets are never shown in full, only the first four
   characters.
5. A web page cannot see computer settings such as updates, disk encryption or the firewall, so those lights stay
   empty. Starting the page from the Python scanner (step 5 below) fills them in. That part works on macOS.

### Vacine Watch: a Chrome extension that watches the pages you visit

![A Vacine Watch warning](data/screenshots/extension-password-warning.png)

**What it does.** It stays silent while you browse and warns you only when a page does something risky, such as
sending your password or card number to another site, or secretly copying a command for you to paste into Terminal.

**How it works.**

1. A small script starts in every page, before the page's own scripts.
2. It remembers what you type into password and card fields. This stays in the tab's memory and is never saved or
   sent.
3. It compares those values with everything the page sends out, including encoded copies (URL-encoded, base64, hex).
4. If a value goes to a different site, or travels without HTTPS, it shows a warning box, a notification and a red
   number on its icon. Known payment and sign-in providers are treated as expected.
5. It also checks what a page writes to the clipboard, whether the address uses lookalike letters, the sign-in
   tokens the page stores, and text hidden for AI assistants. Serious ones get a warning; minor ones only an amber
   number on the icon.

### The 19 security cases they cover

Click a case for its risks, causes, fixes and sources.

<!-- cases:start -->
| # | Case | Root causes | Solutions | Checked by |
|---|---|---|---|---|
| 1 | [Phishing & social engineering](data/cases/01-phishing.md) | People act on urgency and authority before checking the origin; Shells run whatever is pasted, with the user's full rights | Never paste a command from a web page, CAPTCHA or chat into Terminal; Use passkeys or hardware keys; a password manager only fills on the real domain | web page \* + Vacine Watch |
| 2 | [Malware & infostealers](data/cases/02-malware.md) | The user runs the malware themselves (fake app, ClickFix command); A fake password dialog hands over the key that unwraps the Keychain | Keep SIP, Gatekeeper and XProtect enabled and current; Review launch items you do not recognise; remove ones pointing at temp or hidden paths | web page \* |
| 3 | [Ransomware & data loss](data/cases/03-ransomware.md) | No backup, or the only backup is reachable (and encryptable) from the infected machine; Initial access through stolen identities, phishing or unpatched services | Automatic, versioned backups with one copy offline or off-site (3-2-1); Test a restore occasionally | web page |
| 4 | [Unpatched software](data/cases/04-unpatched.md) | Automatic updates turned off or postponed; Updates downloaded but never applied because the app or machine is not restarted | Turn on automatic OS updates and security responses; Restart the browser when it shows an update is pending | web page \* |
| 5 | [Credential theft & weak authentication](data/cases/05-credentials.md) | Long-lived secrets stored in plaintext dotfiles; Private keys with no passphrase, or readable by other users | Keep tokens in the Keychain or a secrets manager, not in dotfiles; Put a passphrase on SSH keys; keep ~/.ssh at 700 and keys at 600 | web page \* + Vacine Watch |
| 6 | [Secrets in code](data/cases/06-secrets.md) | Configuration and code share the same files; .gitignore missing the files that hold secrets | Load secrets from the environment or a secrets manager; Ignore .env and key files before the first commit | web page + Vacine Watch |
| 7 | [Software supply chain](data/cases/07-supply-chain.md) | Install scripts run arbitrary code with the developer's credentials; Version ranges and missing lockfiles pull whatever was published last | Commit a lockfile and install from it (npm ci, pip --require-hashes); Disable install scripts by default (ignore-scripts=true) and allow them per package | web page |
| 8 | [Injection & insecure code](data/cases/08-insecure-code.md) | Queries, commands or HTML assembled by string concatenation; eval-style APIs used on data | Parameterised queries and argument arrays instead of string building; textContent or a templating layer that escapes by default; add a Content-Security-Policy | web page |
| 9 | [Exposed services & misconfiguration](data/cases/09-exposed-services.md) | Services bind to 0.0.0.0 by default or by copy-pasted config; No authentication on tools meant for localhost | Bind development services to 127.0.0.1; Require authentication on databases, caches and APIs | web page \* |
| 10 | [Network interception](data/cases/10-network.md) | Networks with no or legacy encryption; Software (or malware) that installs its own root CA or proxy | Avoid open Wi-Fi for anything sensitive, or use a VPN you trust; Review trusted root certificates, proxies and profiles; remove what you cannot explain | web page + Vacine Watch |
| 11 | [Malicious browser extensions](data/cases/11-browser-extensions.md) | Extensions request far broader permissions than they need; Updates are silent, so trust given once is trust given forever | Remove extensions you do not use; Restrict site access to 'on click' or specific sites | web page \* |
| 12 | [AI agents & MCP tool poisoning](data/cases/12-ai-agents.md) | Models cannot reliably separate instructions from data; MCP servers run as local processes with the user's rights and are fetched unpinned | Pin MCP servers to a version; review what each one can reach; Reference secrets through environment variables, not literals in config | web page |
| 13 | [Web skimming & in-page data exfiltration](data/cases/13-web-skimming.md) | Third-party scripts run with full access to the page; No Subresource Integrity or Content-Security-Policy to limit what loads and where data goes | Minimise third-party scripts on pages that take credentials or payments; Add integrity= (SRI) to external scripts and enforce a Content-Security-Policy | web page + Vacine Watch |
| 14 | [Device theft & physical access](data/cases/14-physical.md) | Disk encryption off; No password required on wake, or a long delay | Turn on FileVault; Require the password immediately after sleep or screen saver | web page \* |
| 15 | [Broken access control in APIs](data/cases/15-access-control.md) | The query names the record but not who may see it; Access is checked on the page that links to a function, not on the function | Put the signed-in user into every query (owner = current user) or check ownership before returning; Check the role on the route itself, with a decorator or middleware | web page |
| 16 | [Weak tokens & sign-in flows](data/cases/16-auth-tokens.md) | Signature verification switched off, or the 'none' algorithm allowed; A short or well-known signing secret | Verify every token and list the one algorithm you sign with; Sign with a long random secret kept outside the code, or with a private key | web page + Vacine Watch |
| 17 | [AI applications & prompt injection](data/cases/17-ai-apps.md) | Text written by others is placed where the model treats it as instructions; Model output is rendered as HTML or Markdown without a sanitiser | Keep the system prompt fixed and pass retrieved text as marked, untrusted data; Sanitise rendered answers and block images and links to other sites | web page + Vacine Watch |
| 18 | [Cloud & container misconfiguration](data/cases/18-cloud-containers.md) | Containers run as root, privileged, or with the Docker socket; Wildcard roles and cluster-admin bindings for convenience | Run as an unprivileged user; drop capabilities; never mount the Docker socket; Follow the 'restricted' Pod Security Standard | web page |
| 19 | [Debug modes & leaked internals](data/cases/19-debug-surfaces.md) | Development settings copied to production; Example Compose files used unchanged | Read debug flags from the environment and default them to off; Generate every password; keep it in an ignored file or a secret store | web page |
<!-- cases:end -->

\* These cases are about computer settings. The web page checks them only when it is started from the Python scanner
(step 5 below). Cases 3 and 10 are checked in part without it.

## 3. How to use it

You need Chrome. Python 3.9 or newer is needed only for steps 5 and 8.

1. **Get the files.** On GitHub click **Code → Download ZIP** and unzip it, or run
   `git clone https://github.com/maltizzz/vacine_pj.git`.
2. **Open the web page.** Double-click `main/web/index.html`. It opens in Chrome.
3. **Choose a folder.** Click **Choose folder…** and pick a project folder, or drag the folder onto the page.
   Chrome cannot open Desktop, Documents or Downloads themselves, so pick a folder inside them.
4. **Read the lights and fix.** Red: a real problem, fix it now. Yellow: take a look. Green: fine. Empty circle: not
   checked. Click a row to see what was found and how to fix it, then click **Scan again**.
5. **Check the whole computer too (optional, macOS).** Open Terminal in the downloaded folder and run
   `python3 functions/vacine`. The same page opens with all 19 lights filled in.
6. **Install Vacine Watch.** In Chrome open `chrome://extensions`, turn on **Developer mode**, click
   **Load unpacked** and choose the `main/extension` folder.
7. **Browse as usual.** If a warning box appears: stop typing, do not paste anything, and read what the box says.
8. **See a warning safely (optional).** In Terminal run `python3 main/extension/demo/serve.py`, open
   <http://localhost:8377> and follow the instruction on each page. The attack is fake and nothing leaves your
   computer.

## Folders

| Folder | What is in it |
|---|---|
| `main/` | The two products: `web/` and `extension/` |
| `functions/` | The code behind them: the Python scanner, the build tools and the tests |
| `data/` | What the code reads (the 19 cases and their rules), the screenshots and the longer documents |

More detail: [step-by-step guide](data/docs/GUIDE.md) · [full reference](data/docs/REFERENCE.md) · License: [MIT](LICENSE)
