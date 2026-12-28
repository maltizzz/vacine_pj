# 18. Cloud & container misconfiguration

The files that describe where code runs (Dockerfile, Compose file, Kubernetes manifest, Terraform) decide how far a single flaw reaches. A container that runs as root with the Docker socket mounted, a pod bound to cluster-admin or a security group open to the whole internet turns a small bug into control of the host or the account. 'Exposed services' looks at what is listening on this machine now; this case reads the configuration you keep in the folder.

## Types of risk

- Escape from a container to the host
- A stolen service-account token that can do everything
- Secrets readable in image history or manifests
- Admin ports and databases reachable from the internet
- Cloud credentials read through the instance metadata service

## Root causes

- Containers run as root, privileged, or with the Docker socket
- Wildcard roles and cluster-admin bindings for convenience
- Passwords written into ENV lines and manifests
- Port mappings and firewall rules left at 'everyone'
- Unpinned base images and downloads at build time

## Solutions

- Run as an unprivileged user; drop capabilities; never mount the Docker socket
- Follow the 'restricted' Pod Security Standard
- Roles that name the verbs and resources actually used
- Secrets from a secret store or mounted at run time
- Bind databases to 127.0.0.1; restrict admin ports to your addresses; require IMDSv2
- Pin base images to a version or digest

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- Dockerfile: no USER line, unpinned base image, secrets in ENV or ARG, ADD from a URL
- Compose and Kubernetes: privileged containers, Docker socket mounts, host network or PID, database ports published on every interface
- Kubernetes: privilege escalation, hostPath, wildcard RBAC, cluster-admin bindings, secrets as plain env values
- Terraform: admin ports open to 0.0.0.0/0, IMDSv1 allowed, public buckets

## Sources

Added on 2026-12-28 from the test catalogue of the ARTEX penetration-testing platform, turned into checks a defender can run on their own folder and browser. The pages below are the standards and guides those tests refer to; each link was opened on that date. No figures are quoted.

- [ARTEX: autonomous penetration testing (the test catalogue these checks were derived from)](https://github.com/BaaRai/ARTEX)
- [Kubernetes: Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- [AWS: Use the Instance Metadata Service (IMDSv2)](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
