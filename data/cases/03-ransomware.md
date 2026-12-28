# 03. Ransomware & data loss

Data is encrypted or stolen and held for payment. Sophos' 2026 survey reports 56% of attacks still encrypted data and that restoring from backup is the main way out; the same backups also cover disk failure, theft and accidental deletion.

## Types of risk

- File encryption for ransom
- Double extortion (data theft plus encryption)
- Destructive wipers
- Plain data loss: failed disk, lost device, deleted repo

## Root causes

- No backup, or the only backup is reachable (and encryptable) from the infected machine
- Initial access through stolen identities, phishing or unpatched services
- Work that exists in exactly one place

## Solutions

- Automatic, versioned backups with one copy offline or off-site (3-2-1)
- Test a restore occasionally
- Push repositories to a remote so no project lives only on one disk
- Close the entry points: see phishing, credentials and unpatched software

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Time Machine destination configured, or a known third-party backup app installed
- Git repositories in the scanned folder that have no remote

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [Sophos: The State of Ransomware 2026](https://www.sophos.com/en-us/blog/sophos-state-of-ransomware-2026)
- [Verizon 2026 DBIR: key findings (Help Net Security)](https://helpnetsecurity.com/2026/05/20/verizon-2026-dbir-findings)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
