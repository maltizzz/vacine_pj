# 06. Secrets in code

API keys, tokens and private keys committed to repositories. GitGuardian counted about 28.65 million new hardcoded secrets in public GitHub commits in 2025 (up 34%), with AI-service keys up 81%; most leaked secrets stay valid for years.

## Types of risk

- Hardcoded API keys and tokens in source files
- Committed .env files and private keys
- Secrets that survive in git history after deletion
- Sensitive files (recovery codes, key stores) lying in a workspace

## Root causes

- Configuration and code share the same files
- .gitignore missing the files that hold secrets
- No scanning before commit or push
- Leaked keys are deleted from the file but never rotated

## Solutions

- Load secrets from the environment or a secrets manager
- Ignore .env and key files before the first commit
- Rotate any key that was ever committed; deleting the line is not enough
- Add a pre-commit secret scanner (gitleaks, GitGuardian, trufflehog)

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Known token formats and private-key blocks in files under the scanned folder (red when the file is tracked by git)
- Generic password/secret/api_key assignments with high-entropy values
- .env files that .gitignore does not cover
- Sensitive file names (private keys, key stores, recovery codes)

Browser extension (Vacine Watch):

- A secret key visible in the page's own scripts

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [GitGuardian: The State of Secrets Sprawl 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)
- [GitGuardian blog: State of Secrets Sprawl 2026 summary](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)
- [Help Net Security: AI frenzy feeds credential chaos](https://www.helpnetsecurity.com/2026/03/27/gitguardian-exposed-credentials-risk-report/)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
