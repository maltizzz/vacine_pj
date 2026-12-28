# 07. Software supply chain

The attacker compromises something you install rather than you. 2026 saw repeated npm and PyPI worms (CanisterSprawl, Miasma, Hades) that run at install time, steal publishing tokens and republish themselves, plus CI attacks abusing GitHub Actions' pull_request_target. 'Software Supply Chain Failures' is A03 in the OWASP Top 10:2025, and 48% of DBIR 2026 breaches involved a third party.

## Types of risk

- Malicious or hijacked packages that execute on install
- Self-propagating registry worms
- Dependency confusion and typosquatting
- CI/CD pipeline compromise (poisoned workflows, unpinned actions)
- Python .pth start-up payloads

## Root causes

- Install scripts run arbitrary code with the developer's credentials
- Version ranges and missing lockfiles pull whatever was published last
- Long-lived publish tokens on developer machines and in CI
- Workflows that run untrusted pull-request code with secrets

## Solutions

- Commit a lockfile and install from it (npm ci, pip --require-hashes)
- Disable install scripts by default (ignore-scripts=true) and allow them per package
- Pin GitHub Actions to a commit SHA; avoid pull_request_target with PR checkout
- Delay brand-new releases (cooldown) and use short-lived publish tokens

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- package.json without a lockfile, wildcard versions, git/URL dependencies, install scripts
- requirements files with unpinned packages or extra index URLs
- Executable .pth files in Python site-packages
- GitHub Actions: pull_request_target with PR checkout, script injection, unpinned third-party actions
- npm and pip configuration (ignore-scripts, extra-index-url, trusted-host)
- Dockerfiles, Makefiles, shell scripts and CI files that download a script and run it in one step; encoded text that is decoded and executed

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [The Hacker News: Self-propagating supply chain worm hijacks npm packages](https://thehackernews.com/2026/04/self-propagating-supply-chain-worm.html)
- [Unit 42: Monitoring npm supply chain attacks](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)
- [GitGuardian: Shai-Hulud and the npm / PyPI supply chain attacks](https://blog.gitguardian.com/shai-hulud-npm-pypi-supply-chain-attacks)
- [Security Boulevard: Four more supply chain attacks hit npm and PyPI (2026-07)](https://securityboulevard.com/2026/07/the-streak-continues-four-more-supply-chain-attacks-hit-npm-and-pypi/)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/0x00_2025-Introduction/)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
