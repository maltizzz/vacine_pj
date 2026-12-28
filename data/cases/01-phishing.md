# 01. Phishing & social engineering

The attacker persuades a person to do the work: type a password into a fake page, approve a prompt, or paste a command into Terminal ('ClickFix'). Phishing was the entry point in about 16% of breaches in the 2026 Verizon DBIR, and ClickFix is now the main delivery route for macOS infostealers.

## Types of risk

- Credential phishing (fake login pages, look-alike domains)
- ClickFix / paste-to-Terminal lures that run a curl-to-shell loader
- Pretexting and business email compromise
- Fake installers and fake 'utility' downloads

## Root causes

- People act on urgency and authority before checking the origin
- Shells run whatever is pasted, with the user's full rights
- Passwords can be replayed by whoever captures them (no phishing-resistant factor)
- OS download protections (Gatekeeper, quarantine) are switched off or bypassed

## Solutions

- Never paste a command from a web page, CAPTCHA or chat into Terminal
- Use passkeys or hardware keys; a password manager only fills on the real domain
- Keep Gatekeeper on and do not strip the quarantine attribute from downloads
- Check the address bar before typing a password; report and delete suspicious mail

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Shell history: curl/wget piped to a shell from an unknown host, base64-decoded payloads, osascript loaders
- Shell history: Gatekeeper or quarantine bypass commands (spctl --master-disable, xattr -d com.apple.quarantine)

Browser extension (Vacine Watch):

- Page writes a shell command to the clipboard (ClickFix)
- Password field on a non-HTTPS page
- Login form that posts the password to a different site
- Domain written with lookalike characters from another alphabet

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [Verizon 2026 DBIR executive summary](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf)
- [Microsoft: ClickFix campaign uses fake macOS utilities to deliver infostealers (2026-05-06)](https://microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers)
- [Netskope: macOS ClickFix campaign, AppleScript stealers and new Terminal protections](https://netskope.com/blog/macos-clickfix-campaign-applescript-stealers-new-terminal-protections)
- [Huntress: The 36 most common cyberattacks (2026)](https://www.huntress.com/blog/most-common-cyberattacks)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
