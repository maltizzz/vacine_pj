# 09. Exposed services & misconfiguration

Services reachable from the network that should not be: a Redis, Docker API, database or notebook bound to every interface with no authentication. Groups such as TeamPCP scan for exactly these and turn them into miners, botnet nodes (the supply side of DDoS) or footholds. Security Misconfiguration is A02 in the OWASP Top 10:2025.

## Types of risk

- Unauthenticated developer services reachable from the LAN or internet
- Remote access left on (SSH, screen sharing, file sharing)
- Botnet enrolment and cryptomining; the machine used in DDoS
- Firewall disabled

## Root causes

- Services bind to 0.0.0.0 by default or by copy-pasted config
- No authentication on tools meant for localhost
- Sharing features switched on once and forgotten
- The machine moves between trusted and untrusted networks

## Solutions

- Bind development services to 127.0.0.1
- Require authentication on databases, caches and APIs
- Turn on the firewall and turn off sharing you do not use
- Stop services you are not using

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- TCP listeners bound to all interfaces, with the owning process
- Known high-risk ports (Redis, Docker API, databases, Jupyter, VNC, Ollama)
- Application firewall and stealth mode
- Remote Login, Screen Sharing and File Sharing ports
- Dashboards and monitoring stores that answer without a login by default (Kibana, Prometheus, Loki, Alertmanager, Consul)

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [Cloud Security Alliance: Attackers don't need zero days when misconfigurations are everywhere](https://cloudsecurityalliance.org/blog/2026/04/29/attackers-don-t-need-zero-days-when-cloud-misconfigurations-are-everywhere)
- [The Hacker News: TeamPCP worm exploits cloud infrastructure](https://thehackernews.com/2026/02/teampcp-worm-exploits-cloud.html)
- [Imperva: Your Redis server looks fine. That's the problem.](https://www.imperva.com/blog/your-redis-server-looks-fine-thats-the-problem/)
- [Akamai: New malware targeting Docker APIs](https://www.akamai.com/blog/security-research/new-malware-targeting-docker-apis-akamai-hunt)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
