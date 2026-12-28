# 04. Unpatched software

Exploiting a known vulnerability became the top initial access vector in the 2026 Verizon DBIR (31% of breaches), ahead of stolen credentials, while the median time to fully patch rose to 43 days.

## Types of risk

- Exploitation of known OS and browser vulnerabilities
- Zero-day and n-day exploitation of internet-facing software
- Outdated security definitions (XProtect, rapid security responses)

## Root causes

- Automatic updates turned off or postponed
- Updates downloaded but never applied because the app or machine is not restarted
- Nobody owns patching for tools installed once and forgotten

## Solutions

- Turn on automatic OS updates and security responses
- Restart the browser when it shows an update is pending
- Remove software you no longer use

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- macOS automatic update settings (check, download, install, security responses)
- Updates already offered but not installed
- Days since Chrome last updated

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [SecurityWeek: Verizon DBIR 2026, vulnerability exploitation overtakes credential theft](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/)
- [SC World: Verizon DBIR 2026, vulnerability exploits top initial access as patching coverage falls](https://www.scworld.com/news/verizon-dbir-2026-vulnerability-exploits-top-initial-access-as-patching-coverage-falls)
- [CIS Apple macOS Benchmarks](https://www.cisecurity.org/benchmark/apple_os)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
