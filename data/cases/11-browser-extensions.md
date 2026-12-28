# 11. Malicious browser extensions

An extension with access to every page can read what you see and type and can take your session cookies. 2026 campaigns include 108 Chrome extensions tied to one command server, extensions stealing Workday/NetSuite session cookies, and 'proxy' extensions intercepting traffic.

## Types of risk

- Session-cookie and token theft
- Reading and altering every page (adversary in the browser)
- Traffic interception through proxy or webRequest permissions
- A benign extension turning malicious after an update or sale

## Root causes

- Extensions request far broader permissions than they need
- Updates are silent, so trust given once is trust given forever
- Sideloaded extensions bypass Web Store review

## Solutions

- Remove extensions you do not use
- Restrict site access to 'on click' or specific sites
- Install only from the Web Store, from publishers you can identify
- After removing a bad extension, sign out everywhere and change reused passwords

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Installed Chrome, Edge and Brave extensions in every profile
- Extensions with all-site access combined with cookies, webRequest, debugger, proxy or nativeMessaging
- Extensions loaded unpacked or installed from outside the Web Store

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [Bitdefender: Malicious Chrome extensions steal Google and Telegram data](https://www.bitdefender.com/en-us/blog/hotforsecurity/malicious-chrome-extensions-steal-google-telegram-data)
- [Unit 42: High-risk GenAI browser extensions](https://unit42.paloaltonetworks.com/high-risk-gen-ai-browser-extensions/)
- [arXiv 2512.10029: undetected malicious Chrome extensions](https://arxiv.org/pdf/2512.10029)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
