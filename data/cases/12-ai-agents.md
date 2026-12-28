# 12. AI agents & MCP tool poisoning

Coding agents read text and then act with your permissions. A poisoned tool description, repository file or web page can steer the agent (prompt injection); an MCP server launched as 'latest' can change after you approved it (rug pull). GitGuardian found 24,008 secrets in public MCP config files in 2025.

## Types of risk

- Prompt injection through repository files, issues and web content
- MCP tool poisoning and rug pulls
- Plaintext secrets in agent and MCP configuration
- Over-broad agent permissions (unrestricted shell, auto-approve)
- Hidden instructions in invisible Unicode

## Root causes

- Models cannot reliably separate instructions from data
- MCP servers run as local processes with the user's rights and are fetched unpinned
- Convenience settings that remove the human approval step
- Repository-level config is trusted automatically

## Solutions

- Pin MCP servers to a version; review what each one can reach
- Reference secrets through environment variables, not literals in config
- Keep approval prompts for shell and network; allow specific commands, not everything
- Do not auto-enable MCP servers from repositories you did not write

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- MCP server definitions in Claude Code, Claude Desktop, Cursor, Windsurf, VS Code and project files: unpinned launchers, cleartext http URLs, literal secrets
- Agent permission settings: bypass modes, unrestricted Bash, auto-enabled project MCP servers
- Invisible or bidirectional Unicode and injection phrases in agent instruction files and source

## Sources

Collected by web search on 2026-12-23. Figures quoted above come from these pages or from press coverage of them and were not checked against the full primary reports; confirm before citing.

- [arXiv 2603.21642: Are AI-assisted development tools immune to prompt injection?](https://arxiv.org/abs/2603.21642)
- [arXiv 2601.17548: Prompt injection attacks on agentic coding assistants (SoK)](https://arxiv.org/html/2601.17548)
- [Elastic Security Labs: MCP tools, attack vectors and defense recommendations](https://www.elastic.co/security-labs/mcp-tools-attack-defense-recommendations)
- [Cloud Security Alliance: AI coding agent attack surface, MCP and repository poisoning](https://labs.cloudsecurityalliance.org/research/ai-coding-agent-attack-surface-mcp-repository-poisoning-v1-0/)
- [GitGuardian: The State of Secrets Sprawl 2026 (MCP config secrets)](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
