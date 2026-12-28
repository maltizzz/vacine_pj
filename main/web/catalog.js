// Generated from data/cases/catalog.json by functions/tools/build_docs.py. Do not edit.
window.VACINE_CATALOG = [
 {
  "id": "phishing",
  "name": "Phishing & social engineering",
  "summary": "The attacker persuades a person to do the work: type a password into a fake page, approve a prompt, or paste a command into Terminal ('ClickFix'). Phishing was the entry point in about 16% of breaches in the 2026 Verizon DBIR, and ClickFix is now the main delivery route for macOS infostealers.",
  "risk_types": [
   "Credential phishing (fake login pages, look-alike domains)",
   "ClickFix / paste-to-Terminal lures that run a curl-to-shell loader",
   "Pretexting and business email compromise",
   "Fake installers and fake 'utility' downloads"
  ],
  "root_causes": [
   "People act on urgency and authority before checking the origin",
   "Shells run whatever is pasted, with the user's full rights",
   "Passwords can be replayed by whoever captures them (no phishing-resistant factor)",
   "OS download protections (Gatekeeper, quarantine) are switched off or bypassed"
  ],
  "solutions": [
   "Never paste a command from a web page, CAPTCHA or chat into Terminal",
   "Use passkeys or hardware keys; a password manager only fills on the real domain",
   "Keep Gatekeeper on and do not strip the quarantine attribute from downloads",
   "Check the address bar before typing a password; report and delete suspicious mail"
  ],
  "extension_checks": [
   "Page writes a shell command to the clipboard (ClickFix)",
   "Password field on a non-HTTPS page",
   "Login form that posts the password to a different site",
   "Domain written with lookalike characters from another alphabet"
  ]
 },
 {
  "id": "malware",
  "name": "Malware & infostealers",
  "summary": "Code running on the machine that steals or controls. On macOS the dominant family is the infostealer (AMOS, MacSync, DigitStealer, AmnesiaStealer): it asks for the login password to unlock the Keychain, then copies browser cookies, saved logins, SSH and cloud keys and crypto wallets, and often installs a LaunchAgent to stay.",
  "risk_types": [
   "Infostealers (Keychain, browser cookies and logins, SSH/cloud keys, wallets)",
   "Remote-access trojans and backdoors",
   "Persistence through LaunchAgents, LaunchDaemons, cron and login items",
   "Cryptominers and adware"
  ],
  "root_causes": [
   "The user runs the malware themselves (fake app, ClickFix command)",
   "A fake password dialog hands over the key that unwraps the Keychain",
   "User-level LaunchAgents need no privileges to install",
   "System protections disabled (SIP, Gatekeeper) or XProtect data out of date"
  ],
  "solutions": [
   "Keep SIP, Gatekeeper and XProtect enabled and current",
   "Review launch items you do not recognise; remove ones pointing at temp or hidden paths",
   "Type the login password only into dialogs you triggered yourself",
   "If infected: sign out of every session, rotate passwords and keys from a clean device"
  ],
  "extension_checks": []
 },
 {
  "id": "ransomware",
  "name": "Ransomware & data loss",
  "summary": "Data is encrypted or stolen and held for payment. Sophos' 2026 survey reports 56% of attacks still encrypted data and that restoring from backup is the main way out; the same backups also cover disk failure, theft and accidental deletion.",
  "risk_types": [
   "File encryption for ransom",
   "Double extortion (data theft plus encryption)",
   "Destructive wipers",
   "Plain data loss: failed disk, lost device, deleted repo"
  ],
  "root_causes": [
   "No backup, or the only backup is reachable (and encryptable) from the infected machine",
   "Initial access through stolen identities, phishing or unpatched services",
   "Work that exists in exactly one place"
  ],
  "solutions": [
   "Automatic, versioned backups with one copy offline or off-site (3-2-1)",
   "Test a restore occasionally",
   "Push repositories to a remote so no project lives only on one disk",
   "Close the entry points: see phishing, credentials and unpatched software"
  ],
  "extension_checks": []
 },
 {
  "id": "unpatched",
  "name": "Unpatched software",
  "summary": "Exploiting a known vulnerability became the top initial access vector in the 2026 Verizon DBIR (31% of breaches), ahead of stolen credentials, while the median time to fully patch rose to 43 days.",
  "risk_types": [
   "Exploitation of known OS and browser vulnerabilities",
   "Zero-day and n-day exploitation of internet-facing software",
   "Outdated security definitions (XProtect, rapid security responses)"
  ],
  "root_causes": [
   "Automatic updates turned off or postponed",
   "Updates downloaded but never applied because the app or machine is not restarted",
   "Nobody owns patching for tools installed once and forgotten"
  ],
  "solutions": [
   "Turn on automatic OS updates and security responses",
   "Restart the browser when it shows an update is pending",
   "Remove software you no longer use"
  ],
  "extension_checks": []
 },
 {
  "id": "credentials",
  "name": "Credential theft & weak authentication",
  "summary": "Stolen or guessed credentials let an attacker log in instead of breaking in. Infostealers and supply-chain worms specifically collect the plaintext files developers leave in their home folder: SSH keys, .npmrc, cloud credentials, Docker and Kubernetes configs.",
  "risk_types": [
   "Credential stuffing, password spraying and brute force",
   "Theft of plaintext tokens and keys from disk",
   "Session hijacking with stolen cookies",
   "Unprotected SSH private keys"
  ],
  "root_causes": [
   "Long-lived secrets stored in plaintext dotfiles",
   "Private keys with no passphrase, or readable by other users",
   "Password reuse and no second factor",
   "Git configured to store tokens in a plaintext file"
  ],
  "solutions": [
   "Keep tokens in the Keychain or a secrets manager, not in dotfiles",
   "Put a passphrase on SSH keys; keep ~/.ssh at 700 and keys at 600",
   "Prefer short-lived credentials (SSO, OIDC) to static keys",
   "Unique passwords plus passkeys or an authenticator app"
  ],
  "extension_checks": [
   "A typed password leaving the page for another site"
  ]
 },
 {
  "id": "secrets",
  "name": "Secrets in code",
  "summary": "API keys, tokens and private keys committed to repositories. GitGuardian counted about 28.65 million new hardcoded secrets in public GitHub commits in 2025 (up 34%), with AI-service keys up 81%; most leaked secrets stay valid for years.",
  "risk_types": [
   "Hardcoded API keys and tokens in source files",
   "Committed .env files and private keys",
   "Secrets that survive in git history after deletion",
   "Sensitive files (recovery codes, key stores) lying in a workspace"
  ],
  "root_causes": [
   "Configuration and code share the same files",
   ".gitignore missing the files that hold secrets",
   "No scanning before commit or push",
   "Leaked keys are deleted from the file but never rotated"
  ],
  "solutions": [
   "Load secrets from the environment or a secrets manager",
   "Ignore .env and key files before the first commit",
   "Rotate any key that was ever committed; deleting the line is not enough",
   "Add a pre-commit secret scanner (gitleaks, GitGuardian, trufflehog)"
  ],
  "extension_checks": [
   "A secret key visible in the page's own scripts"
  ]
 },
 {
  "id": "supply-chain",
  "name": "Software supply chain",
  "summary": "The attacker compromises something you install rather than you. 2026 saw repeated npm and PyPI worms (CanisterSprawl, Miasma, Hades) that run at install time, steal publishing tokens and republish themselves, plus CI attacks abusing GitHub Actions' pull_request_target. 'Software Supply Chain Failures' is A03 in the OWASP Top 10:2025, and 48% of DBIR 2026 breaches involved a third party.",
  "risk_types": [
   "Malicious or hijacked packages that execute on install",
   "Self-propagating registry worms",
   "Dependency confusion and typosquatting",
   "CI/CD pipeline compromise (poisoned workflows, unpinned actions)",
   "Python .pth start-up payloads"
  ],
  "root_causes": [
   "Install scripts run arbitrary code with the developer's credentials",
   "Version ranges and missing lockfiles pull whatever was published last",
   "Long-lived publish tokens on developer machines and in CI",
   "Workflows that run untrusted pull-request code with secrets"
  ],
  "solutions": [
   "Commit a lockfile and install from it (npm ci, pip --require-hashes)",
   "Disable install scripts by default (ignore-scripts=true) and allow them per package",
   "Pin GitHub Actions to a commit SHA; avoid pull_request_target with PR checkout",
   "Delay brand-new releases (cooldown) and use short-lived publish tokens"
  ],
  "extension_checks": []
 },
 {
  "id": "insecure-code",
  "name": "Injection & insecure code",
  "summary": "Flaws in the application itself: untrusted input reaching an interpreter (SQL, shell, HTML/JS), unsafe deserialisation, disabled TLS checks. These are the classic OWASP Top 10 categories (Broken Access Control, Security Misconfiguration, Cryptographic Failures, Injection, Insecure Design).",
  "risk_types": [
   "SQL injection",
   "Cross-site scripting (XSS)",
   "Command injection",
   "Unsafe deserialisation (pickle, yaml.load)",
   "Disabled certificate verification, debug mode in production"
  ],
  "root_causes": [
   "Queries, commands or HTML assembled by string concatenation",
   "eval-style APIs used on data",
   "Security checks switched off 'temporarily' to get something working"
  ],
  "solutions": [
   "Parameterised queries and argument arrays instead of string building",
   "textContent or a templating layer that escapes by default; add a Content-Security-Policy",
   "Safe loaders (json, yaml.safe_load); never unpickle untrusted data",
   "Leave TLS verification on; turn debug off outside development"
  ],
  "extension_checks": []
 },
 {
  "id": "exposed-services",
  "name": "Exposed services & misconfiguration",
  "summary": "Services reachable from the network that should not be: a Redis, Docker API, database or notebook bound to every interface with no authentication. Groups such as TeamPCP scan for exactly these and turn them into miners, botnet nodes (the supply side of DDoS) or footholds. Security Misconfiguration is A02 in the OWASP Top 10:2025.",
  "risk_types": [
   "Unauthenticated developer services reachable from the LAN or internet",
   "Remote access left on (SSH, screen sharing, file sharing)",
   "Botnet enrolment and cryptomining; the machine used in DDoS",
   "Firewall disabled"
  ],
  "root_causes": [
   "Services bind to 0.0.0.0 by default or by copy-pasted config",
   "No authentication on tools meant for localhost",
   "Sharing features switched on once and forgotten",
   "The machine moves between trusted and untrusted networks"
  ],
  "solutions": [
   "Bind development services to 127.0.0.1",
   "Require authentication on databases, caches and APIs",
   "Turn on the firewall and turn off sharing you do not use",
   "Stop services you are not using"
  ],
  "extension_checks": []
 },
 {
  "id": "network",
  "name": "Network interception",
  "summary": "Someone between you and the service reads or alters traffic: an open or fake Wi-Fi network, a proxy or DNS setting you did not choose, or an extra root certificate that lets a third party decrypt HTTPS.",
  "risk_types": [
   "Man-in-the-middle on open or weakly protected Wi-Fi",
   "Rogue proxy or DNS settings",
   "Injected root certificates that break TLS trust",
   "Hosts-file redirection",
   "Cleartext protocols (http, git://)"
  ],
  "root_causes": [
   "Networks with no or legacy encryption",
   "Software (or malware) that installs its own root CA or proxy",
   "Configuration profiles accepted without review",
   "Connections that never used TLS in the first place"
  ],
  "solutions": [
   "Avoid open Wi-Fi for anything sensitive, or use a VPN you trust",
   "Review trusted root certificates, proxies and profiles; remove what you cannot explain",
   "Use https or ssh for git remotes and package indexes"
  ],
  "extension_checks": [
   "Sensitive form fields on non-HTTPS pages"
  ]
 },
 {
  "id": "browser-extensions",
  "name": "Malicious browser extensions",
  "summary": "An extension with access to every page can read what you see and type and can take your session cookies. 2026 campaigns include 108 Chrome extensions tied to one command server, extensions stealing Workday/NetSuite session cookies, and 'proxy' extensions intercepting traffic.",
  "risk_types": [
   "Session-cookie and token theft",
   "Reading and altering every page (adversary in the browser)",
   "Traffic interception through proxy or webRequest permissions",
   "A benign extension turning malicious after an update or sale"
  ],
  "root_causes": [
   "Extensions request far broader permissions than they need",
   "Updates are silent, so trust given once is trust given forever",
   "Sideloaded extensions bypass Web Store review"
  ],
  "solutions": [
   "Remove extensions you do not use",
   "Restrict site access to 'on click' or specific sites",
   "Install only from the Web Store, from publishers you can identify",
   "After removing a bad extension, sign out everywhere and change reused passwords"
  ],
  "extension_checks": []
 },
 {
  "id": "ai-agents",
  "name": "AI agents & MCP tool poisoning",
  "summary": "Coding agents read text and then act with your permissions. A poisoned tool description, repository file or web page can steer the agent (prompt injection); an MCP server launched as 'latest' can change after you approved it (rug pull). GitGuardian found 24,008 secrets in public MCP config files in 2025.",
  "risk_types": [
   "Prompt injection through repository files, issues and web content",
   "MCP tool poisoning and rug pulls",
   "Plaintext secrets in agent and MCP configuration",
   "Over-broad agent permissions (unrestricted shell, auto-approve)",
   "Hidden instructions in invisible Unicode"
  ],
  "root_causes": [
   "Models cannot reliably separate instructions from data",
   "MCP servers run as local processes with the user's rights and are fetched unpinned",
   "Convenience settings that remove the human approval step",
   "Repository-level config is trusted automatically"
  ],
  "solutions": [
   "Pin MCP servers to a version; review what each one can reach",
   "Reference secrets through environment variables, not literals in config",
   "Keep approval prompts for shell and network; allow specific commands, not everything",
   "Do not auto-enable MCP servers from repositories you did not write"
  ],
  "extension_checks": []
 },
 {
  "id": "web-skimming",
  "name": "Web skimming & in-page data exfiltration",
  "summary": "Script running inside a legitimate page copies what you type (card numbers, passwords) to another server. It usually arrives through a trusted third-party script: in 2026 a compromised A/B-testing tool reached 178 organisations, and Sansec reported the first skimmer exfiltrating over WebRTC to avoid looking like a web request.",
  "risk_types": [
   "Magecart / formjacking on checkout and login pages",
   "Compromised third-party or CDN scripts",
   "Keylogging listeners on sensitive fields",
   "Exfiltration by fetch, beacon, image pixel, WebSocket or WebRTC"
  ],
  "root_causes": [
   "Third-party scripts run with full access to the page",
   "No Subresource Integrity or Content-Security-Policy to limit what loads and where data goes",
   "Server-side scanners cannot see code that only exists in the browser"
  ],
  "solutions": [
   "Minimise third-party scripts on pages that take credentials or payments",
   "Add integrity= (SRI) to external scripts and enforce a Content-Security-Policy",
   "Self-host what you can",
   "As a visitor: watch the page at runtime (the Vacine Watch extension)"
  ],
  "extension_checks": [
   "A typed password or card number sent to a different site by fetch, XHR, beacon, WebSocket, WebRTC, image URL, form post or redirect",
   "Card-number-shaped data leaving a page that has payment fields"
  ]
 },
 {
  "id": "physical",
  "name": "Device theft & physical access",
  "summary": "Whoever holds the machine holds the data unless the disk is encrypted and the screen locks. This is the low-tech end of the list and the cheapest to close.",
  "risk_types": [
   "Lost or stolen laptop with a readable disk",
   "Unlocked, unattended session",
   "Automatic login and guest access"
  ],
  "root_causes": [
   "Disk encryption off",
   "No password required on wake, or a long delay",
   "Automatic login enabled for convenience"
  ],
  "solutions": [
   "Turn on FileVault",
   "Require the password immediately after sleep or screen saver",
   "Disable automatic login and the guest account"
  ],
  "extension_checks": []
 },
 {
  "id": "access-control",
  "name": "Broken access control in APIs",
  "summary": "The API does what a signed-in caller asks without checking that the caller may ask it. Changing an id in the address returns another user's record (BOLA / IDOR), an ordinary account calls an admin function (BFLA), or an extra field in the request body sets something the form never offered (mass assignment). Broken object level authorization is the first entry of the OWASP API Security Top 10.",
  "risk_types": [
   "Reading or changing another user's records by changing an id",
   "Ordinary accounts reaching admin or internal functions",
   "Setting protected fields (role, owner, price) through the request body",
   "Another website acting as the signed-in visitor because CORS allows every origin with credentials"
  ],
  "root_causes": [
   "The query names the record but not who may see it",
   "Access is checked on the page that links to a function, not on the function",
   "The whole request body is copied into the record",
   "CORS configured with a wildcard or a reflected origin plus credentials"
  ],
  "solutions": [
   "Put the signed-in user into every query (owner = current user) or check ownership before returning",
   "Check the role on the route itself, with a decorator or middleware",
   "Name the fields a caller may set and ignore the rest",
   "List the origins that may call the API; never combine credentials with a wildcard",
   "Test with two accounts: what one creates, the other must not read"
  ],
  "extension_checks": []
 },
 {
  "id": "auth-tokens",
  "name": "Weak tokens & sign-in flows",
  "summary": "After sign-in the application trusts a token. If the token can be forged (signature not checked, 'none' accepted, a dictionary word as the signing secret), never expires, or travels in the address bar, an attacker does not need the password. The same goes for an OAuth sign-in that has no state value or returns the token in the address.",
  "risk_types": [
   "Forged tokens: any user, any role",
   "A leaked token that works for ever",
   "Tokens copied from browser history, logs or the Referer header",
   "Sign-in forgery: the victim is signed in to the attacker's account, or the attacker's code is accepted as the victim's",
   "Session tokens read by an injected script"
  ],
  "root_causes": [
   "Signature verification switched off, or the 'none' algorithm allowed",
   "A short or well-known signing secret",
   "Tokens without an expiry, or expiry not enforced",
   "OAuth implicit flow, or no state value",
   "Tokens stored in localStorage or in cookies without HttpOnly"
  ],
  "solutions": [
   "Verify every token and list the one algorithm you sign with",
   "Sign with a long random secret kept outside the code, or with a private key",
   "Short-lived tokens with a refresh step",
   "Authorization-code flow with PKCE and a state value",
   "Session cookies marked HttpOnly, Secure and SameSite"
  ],
  "extension_checks": [
   "A sign-in token appears in the address bar",
   "A sign-in request with no state value, or one that returns the token in the address",
   "The page stores a token that is unsigned (alg: none) or never expires"
  ]
 },
 {
  "id": "ai-apps",
  "name": "AI applications & prompt injection",
  "summary": "An application that puts a language model in front of documents, web pages or tools inherits a new input: whatever text the model reads. Hidden instructions in a page or a file can make it leak what it knows (for example through an image address that carries the data out), call a tool nobody asked for, or answer with another customer's documents. This case is about applications you build or use; the agents on your own machine are the case 'AI agents & MCP tool poisoning'.",
  "risk_types": [
   "Indirect prompt injection: instructions hidden in content the model reads",
   "Data sent out through an image or link in the model's answer",
   "Tools or shell commands run with arguments the model was talked into",
   "One tenant's documents returned to another (retrieval without access checks)",
   "MCP or tool servers reachable by anyone on the network",
   "The model's API key shipped to every visitor"
  ],
  "root_causes": [
   "Text written by others is placed where the model treats it as instructions",
   "Model output is rendered as HTML or Markdown without a sanitiser",
   "Tools accept free-form arguments and run without the user's confirmation",
   "Authorization is left to the prompt instead of the server",
   "Servers bound to every interface without authentication"
  ],
  "solutions": [
   "Keep the system prompt fixed and pass retrieved text as marked, untrusted data",
   "Sanitise rendered answers and block images and links to other sites",
   "Narrow tools with typed arguments, an allow-list, and a confirmation before anything that changes state",
   "Check access on the server for every tool call and every retrieved document",
   "Bind tool servers to 127.0.0.1 or require a token; keep model keys on the server"
  ],
  "extension_checks": [
   "The page hides text addressed to AI assistants",
   "On an AI chat site, an answer loads an image that carries text to another site"
  ]
 },
 {
  "id": "cloud-containers",
  "name": "Cloud & container misconfiguration",
  "summary": "The files that describe where code runs (Dockerfile, Compose file, Kubernetes manifest, Terraform) decide how far a single flaw reaches. A container that runs as root with the Docker socket mounted, a pod bound to cluster-admin or a security group open to the whole internet turns a small bug into control of the host or the account. 'Exposed services' looks at what is listening on this machine now; this case reads the configuration you keep in the folder.",
  "risk_types": [
   "Escape from a container to the host",
   "A stolen service-account token that can do everything",
   "Secrets readable in image history or manifests",
   "Admin ports and databases reachable from the internet",
   "Cloud credentials read through the instance metadata service"
  ],
  "root_causes": [
   "Containers run as root, privileged, or with the Docker socket",
   "Wildcard roles and cluster-admin bindings for convenience",
   "Passwords written into ENV lines and manifests",
   "Port mappings and firewall rules left at 'everyone'",
   "Unpinned base images and downloads at build time"
  ],
  "solutions": [
   "Run as an unprivileged user; drop capabilities; never mount the Docker socket",
   "Follow the 'restricted' Pod Security Standard",
   "Roles that name the verbs and resources actually used",
   "Secrets from a secret store or mounted at run time",
   "Bind databases to 127.0.0.1; restrict admin ports to your addresses; require IMDSv2",
   "Pin base images to a version or digest"
  ],
  "extension_checks": []
 },
 {
  "id": "debug-surfaces",
  "name": "Debug modes & leaked internals",
  "summary": "Things meant for the developer that reach production: debug mode, default passwords, the full API schema, source maps, management endpoints, stack traces. None of them is an attack by itself; each hands the attacker the map. Testers look for them first because they turn guessing into reading.",
  "risk_types": [
   "Source code, settings and an interactive console shown on an error page",
   "Services still on the vendor's default password",
   "The whole API described to any caller (GraphQL introspection, playground)",
   "Original source and internal addresses recovered from source maps",
   "Configuration and memory dumps from management endpoints"
  ],
  "root_causes": [
   "Development settings copied to production",
   "Example Compose files used unchanged",
   "Build defaults that publish source maps",
   "Errors returned to the caller instead of logged"
  ],
  "solutions": [
   "Read debug flags from the environment and default them to off",
   "Generate every password; keep it in an ignored file or a secret store",
   "Switch introspection and playgrounds off outside development",
   "Keep source maps off the public site",
   "Return a short error with a reference id and log the detail"
  ],
  "extension_checks": []
 }
];
