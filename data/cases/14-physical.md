# 14. Device theft & physical access

Whoever holds the machine holds the data unless the disk is encrypted and the screen locks. This is the low-tech end of the list and the cheapest to close.

## Types of risk

- Lost or stolen laptop with a readable disk
- Unlocked, unattended session
- Automatic login and guest access

## Root causes

- Disk encryption off
- No password required on wake, or a long delay
- Automatic login enabled for convenience

## Solutions

- Turn on FileVault
- Require the password immediately after sleep or screen saver
- Disable automatic login and the guest account

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- FileVault status
- Screen-lock delay
- Automatic login and guest account

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [CIS Apple macOS Benchmarks](https://www.cisecurity.org/benchmark/apple_os)
- [Eclectic Light: How to keep your Apple silicon Mac secure (2026-11)](https://eclecticlight.co/2026/11/27/how-to-keep-your-apple-silicon-mac-secure/)
- [Pareto Security: CIS device compliance checklist for Mac](https://paretosecurity.com/blog/cis-device-compliance-checklist-mac/)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
