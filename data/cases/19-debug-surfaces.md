# 19. Debug modes & leaked internals

Things meant for the developer that reach production: debug mode, default passwords, the full API schema, source maps, management endpoints, stack traces. None of them is an attack by itself; each hands the attacker the map. Testers look for them first because they turn guessing into reading.

## Types of risk

- Source code, settings and an interactive console shown on an error page
- Services still on the vendor's default password
- The whole API described to any caller (GraphQL introspection, playground)
- Original source and internal addresses recovered from source maps
- Configuration and memory dumps from management endpoints

## Root causes

- Development settings copied to production
- Example Compose files used unchanged
- Build defaults that publish source maps
- Errors returned to the caller instead of logged

## Solutions

- Read debug flags from the environment and default them to off
- Generate every password; keep it in an ignored file or a secret store
- Switch introspection and playgrounds off outside development
- Keep source maps off the public site
- Return a short error with a reference id and log the detail

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- DEBUG = True and wildcard ALLOWED_HOSTS in settings
- Default passwords for databases, caches and dashboards in Compose, .env and properties files
- GraphQL introspection or playground enabled
- Production source maps in Vite, webpack, Next.js, Nuxt and Vue configuration
- Spring management endpoints exposed with '*'
- Stack traces or exception text returned in responses

## Sources

Added on 2026-12-28 from the test catalogue of the ARTEX penetration-testing platform, turned into checks a defender can run on their own folder and browser. The pages below are the standards and guides those tests refer to; each link was opened on that date. No figures are quoted.

- [ARTEX: autonomous penetration testing (the test catalogue these checks were derived from)](https://github.com/BaaRai/ARTEX)
- [OWASP Top 10: Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
