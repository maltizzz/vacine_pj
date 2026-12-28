# 08. Injection & insecure code

Flaws in the application itself: untrusted input reaching an interpreter (SQL, shell, HTML/JS), unsafe deserialisation, disabled TLS checks. These are the classic OWASP Top 10 categories (Broken Access Control, Security Misconfiguration, Cryptographic Failures, Injection, Insecure Design).

## Types of risk

- SQL injection
- Cross-site scripting (XSS)
- Command injection
- Unsafe deserialisation (pickle, yaml.load)
- Disabled certificate verification, debug mode in production

## Root causes

- Queries, commands or HTML assembled by string concatenation
- eval-style APIs used on data
- Security checks switched off 'temporarily' to get something working

## Solutions

- Parameterised queries and argument arrays instead of string building
- textContent or a templating layer that escapes by default; add a Content-Security-Policy
- Safe loaders (json, yaml.safe_load); never unpickle untrusted data
- Leave TLS verification on; turn debug off outside development

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Heuristic patterns in Python and JavaScript/TypeScript: eval/exec, shell=True, SQL built with f-strings or templates, innerHTML with dynamic content, pickle/yaml.load, verify=False
- More sinks, from the shared rule list: request data reaching an outbound request (SSRF), a file path, a template, an XML parser, a redirect, a NoSQL query or an object merge

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/0x00_2025-Introduction/)
- [Qualys: What changed in OWASP Top 10 2025 and recommendations for each category](https://blog.qualys.com/qualys-insights/2026/06/15/what-changed-in-owasp-top-10-2025-and-recommendations-for-each-category)
- [CrowdStrike: Most common types of cyberattacks](https://www.crowdstrike.com/en-gb/cybersecurity-101/cyberattacks/most-common-cyberattacks/)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
