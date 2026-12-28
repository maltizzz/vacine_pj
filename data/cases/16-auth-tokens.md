# 16. Weak tokens & sign-in flows

After sign-in the application trusts a token. If the token can be forged (signature not checked, 'none' accepted, a dictionary word as the signing secret), never expires, or travels in the address bar, an attacker does not need the password. The same goes for an OAuth sign-in that has no state value or returns the token in the address.

## Types of risk

- Forged tokens: any user, any role
- A leaked token that works for ever
- Tokens copied from browser history, logs or the Referer header
- Sign-in forgery: the victim is signed in to the attacker's account, or the attacker's code is accepted as the victim's
- Session tokens read by an injected script

## Root causes

- Signature verification switched off, or the 'none' algorithm allowed
- A short or well-known signing secret
- Tokens without an expiry, or expiry not enforced
- OAuth implicit flow, or no state value
- Tokens stored in localStorage or in cookies without HttpOnly

## Solutions

- Verify every token and list the one algorithm you sign with
- Sign with a long random secret kept outside the code, or with a private key
- Short-lived tokens with a refresh step
- Authorization-code flow with PKCE and a state value
- Session cookies marked HttpOnly, Secure and SameSite

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- JWT libraries told to accept 'none' or to skip signature or expiry checks
- Tokens signed with a guessable secret
- decode() used where verify() is needed
- OAuth implicit flow in code or pages
- Sign-in tokens written to localStorage; session cookies without HttpOnly or Secure

Browser extension (Vacine Watch):

- A sign-in token appears in the address bar
- A sign-in request with no state value, or one that returns the token in the address
- The page stores a token that is unsigned (alg: none) or never expires

## Sources

Added on 2026-12-28 from the test catalogue of the ARTEX penetration-testing platform, turned into checks a defender can run on their own folder and browser. The pages below are the standards and guides those tests refer to; each link was opened on that date. No figures are quoted.

- [ARTEX: autonomous penetration testing (the test catalogue these checks were derived from)](https://github.com/BaaRai/ARTEX)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
