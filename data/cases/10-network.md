# 10. Network interception

Someone between you and the service reads or alters traffic: an open or fake Wi-Fi network, a proxy or DNS setting you did not choose, or an extra root certificate that lets a third party decrypt HTTPS.

## Types of risk

- Man-in-the-middle on open or weakly protected Wi-Fi
- Rogue proxy or DNS settings
- Injected root certificates that break TLS trust
- Hosts-file redirection
- Cleartext protocols (http, git://)

## Root causes

- Networks with no or legacy encryption
- Software (or malware) that installs its own root CA or proxy
- Configuration profiles accepted without review
- Connections that never used TLS in the first place

## Solutions

- Avoid open Wi-Fi for anything sensitive, or use a VPN you trust
- Review trusted root certificates, proxies and profiles; remove what you cannot explain
- Use https or ssh for git remotes and package indexes

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Wi-Fi security mode of the current network
- System proxy settings
- Root certificates with custom trust settings
- Configuration profiles
- Non-default /etc/hosts entries
- Git remotes using http:// or git://

Browser extension (Vacine Watch):

- Sensitive form fields on non-HTTPS pages

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [CrowdStrike: Most common types of cyberattacks (man-in-the-middle)](https://www.crowdstrike.com/en-gb/cybersecurity-101/cyberattacks/most-common-cyberattacks/)
- [drduh: macOS Security and Privacy Guide](https://github.com/drduh/macOS-Security-and-Privacy-Guide)
- [ERNW: Hardening guide for macOS 26 Tahoe](https://static.ernw.de/whitepaper/ERNW_White_Paper_75_Hardening_Guide-macOS_26_Tahoe_1.0_signed.pdf)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
