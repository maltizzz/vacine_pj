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
