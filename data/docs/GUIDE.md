# How to use vacine

Two tools. The **web page** checks a folder when you ask it to. The **Chrome extension** watches the pages you visit, all the time.

The same instructions are built into both: the web page has a **How to use** link at the top right, and the extension opens its guide when you install it (and from **How to use** when you click its icon).

---

## The web page: check a folder

### Open it

Double-click `main/web/index.html`. It opens in Chrome.

(Open it in a normal Chrome window, not in the preview pane of a code editor.)

### Use it

1. **Choose a folder.** Click **Choose folder…** and pick a project folder. Or drag the folder onto the page.
   If Chrome asks whether the page may view the files, allow it.
2. **Read the lights.** There is one light for each kind of attack.
3. **Click a row.** It opens and shows what was found, why it matters, and how to fix it.
4. **Scan again** after you fix something, to watch the light change.

### What the lights mean

| Light | Meaning | What to do |
|---|---|---|
| 🔴 Red | A real problem | Fix it now |
| 🟡 Yellow | A weak spot, or something a person should judge | Take a look |
| 🟢 Green | Everything checked is fine | Nothing |
| ⚪ Empty circle | Not checked | See "Check the whole computer" below |

### If something does not work

| Problem | Do this |
|---|---|
| Nothing happens when I click **Choose folder…** | Drag the folder onto the page instead, or click **Use the basic folder picker** |
| Chrome says it cannot open the folder | Desktop, Documents and Downloads cannot be picked directly. Pick a folder inside them |
| Many lights are empty circles | Normal for the web page. A web page cannot see your computer's settings |

### Check the whole computer too

The web page checks only the folder. To also check updates, disk encryption, firewall, saved passwords and browser extensions, open Terminal in the `vacine_pj` folder and run:

```sh
python3 functions/vacine
```

The same page opens, with all 19 lights filled in.

### Is it safe?

Yes. Nothing is uploaded. Your files are read on your own computer and stay there. Secrets are never shown in full, only the first four characters.

---

## The Chrome extension: Vacine Watch

### Install it (once)

1. In Chrome, type `chrome://extensions` in the address bar and press Enter.
2. Turn on **Developer mode** (switch at the top right).
3. Click **Load unpacked**.
4. Choose the `main/extension` folder inside `vacine_pj`.
5. Click the puzzle-piece icon in Chrome's toolbar, then the pin next to **Vacine Watch**, so its icon stays visible.

A page called "How to use Vacine Watch" opens by itself. That means it is working.

### Use it

**You do not need to do anything.** Browse as usual. It stays silent.

It warns you only when a page does one of these:

| What the page does | Why it is dangerous |
|---|---|
| Sends your password or card number to a different site | Someone is stealing it |
| Asks for a password without the padlock (no HTTPS) | Others on the network can read it |
| Secretly copies a command for you to paste into Terminal | It installs malware |

### What a warning looks like

- A dark box at the top right of the page.
- A red number on the Vacine Watch icon.
- A notification from your computer.

### What to do when you get a warning

1. **Stop.** Do not type more. Do not paste anything.
2. **Read the box.** It says what is leaving and where it is going.
3. **Act:**
   - Password warning: change that password, from another device if you can.
   - Card warning: do not pay. If you already did, call your card company.
   - Clipboard warning: close the tab. Do not paste.
4. **False alarm?** If you know and trust where the data is going, click **This is expected**. It will not warn about that pair of sites again.

### Check on it any time

Click the Vacine Watch icon. A green dot means nothing risky was seen on this tab.

### Turn it off or on

Click the Vacine Watch icon, then the switch at the top right of the small window.

- **Off:** the icon says "off". No page is watched and no warnings appear. Warnings it had already collected are cleared.
- **On:** click the same switch again. It stays the way you left it, also after you restart Chrome.

### See it work, safely

In Terminal, in the `vacine_pj` folder:

```sh
python3 main/extension/demo/serve.py
```

Then open <http://localhost:8377> and follow the one instruction on each page. The demo fakes an attack on a made-up password; nothing leaves your computer.

### Is it safe?

Yes. It never stores or sends what you type, and it makes no connections of its own.
