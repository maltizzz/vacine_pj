# 05. Credential theft & weak authentication

Stolen or guessed credentials let an attacker log in instead of breaking in. Infostealers and supply-chain worms specifically collect the plaintext files developers leave in their home folder: SSH keys, .npmrc, cloud credentials, Docker and Kubernetes configs.

## Types of risk

- Credential stuffing, password spraying and brute force
- Theft of plaintext tokens and keys from disk
- Session hijacking with stolen cookies
- Unprotected SSH private keys

## Root causes

- Long-lived secrets stored in plaintext dotfiles
- Private keys with no passphrase, or readable by other users
- Password reuse and no second factor
- Git configured to store tokens in a plaintext file

## Solutions

- Keep tokens in the Keychain or a secrets manager, not in dotfiles
- Put a passphrase on SSH keys; keep ~/.ssh at 700 and keys at 600
- Prefer short-lived credentials (SSO, OIDC) to static keys
- Unique passwords plus passkeys or an authenticator app

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- ~/.ssh permissions and private keys without a passphrase
- Plaintext credential files (.aws/credentials, .netrc, .npmrc, .pypirc, .docker/config.json, .git-credentials, gh hosts.yml, kube config) and their permissions
- Git credential helper set to plaintext 'store'
- Secrets exported in shell startup files

Browser extension (Vacine Watch):

- A typed password leaving the page for another site

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [The Hacker News: Self-propagating supply chain worm (what it collects)](https://thehackernews.com/2026/04/self-propagating-supply-chain-worm.html)
- [The Register: macOS ClickFix attacks deliver AppleScript stealers](https://www.theregister.com/2026/04/21/macos_clickfix_attacks_deliver_applescript/)
- [Verizon 2026 DBIR executive summary](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
