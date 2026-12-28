# 13. Web skimming & in-page data exfiltration

Script running inside a legitimate page copies what you type (card numbers, passwords) to another server. It usually arrives through a trusted third-party script: in 2026 a compromised A/B-testing tool reached 178 organisations, and Sansec reported the first skimmer exfiltrating over WebRTC to avoid looking like a web request.

## Types of risk

- Magecart / formjacking on checkout and login pages
- Compromised third-party or CDN scripts
- Keylogging listeners on sensitive fields
- Exfiltration by fetch, beacon, image pixel, WebSocket or WebRTC

## Root causes

- Third-party scripts run with full access to the page
- No Subresource Integrity or Content-Security-Policy to limit what loads and where data goes
- Server-side scanners cannot see code that only exists in the browser

## Solutions

- Minimise third-party scripts on pages that take credentials or payments
- Add integrity= (SRI) to external scripts and enforce a Content-Security-Policy
- Self-host what you can
- As a visitor: watch the page at runtime (the Vacine Watch extension)

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- HTML in the scanned folder: external scripts without integrity=, scripts loaded over http://, password forms posting over http://

Browser extension (Vacine Watch):

- A typed password or card number sent to a different site by fetch, XHR, beacon, WebSocket, WebRTC, image URL, form post or redirect
- Card-number-shaped data leaving a page that has payment fields

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [Scott Helme: Fighting an active Magecart campaign](https://scotthelme.co.uk/fighting-an-active-magecart-campaign/)
- [Malwarebytes: Online shoppers at risk as Magecart skimming hits major payment networks (2026-01)](https://www.malwarebytes.com/blog/news/2026/01/online-shoppers-at-risk-as-magecart-skimming-hits-major-payment-networks)
- [Silent Push: New Magecart network](https://www.silentpush.com/blog/magecart)
- [c/side: Magecart attacks guide and prevention steps](https://cside.com/blog/magecart-attacks-guide-and-prevention-steps)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
