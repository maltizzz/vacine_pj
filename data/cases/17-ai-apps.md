# 17. AI applications & prompt injection

An application that puts a language model in front of documents, web pages or tools inherits a new input: whatever text the model reads. Hidden instructions in a page or a file can make it leak what it knows (for example through an image address that carries the data out), call a tool nobody asked for, or answer with another customer's documents. This case is about applications you build or use; the agents on your own machine are the case 'AI agents & MCP tool poisoning'.

## Types of risk

- Indirect prompt injection: instructions hidden in content the model reads
- Data sent out through an image or link in the model's answer
- Tools or shell commands run with arguments the model was talked into
- One tenant's documents returned to another (retrieval without access checks)
- MCP or tool servers reachable by anyone on the network
- The model's API key shipped to every visitor

## Root causes

- Text written by others is placed where the model treats it as instructions
- Model output is rendered as HTML or Markdown without a sanitiser
- Tools accept free-form arguments and run without the user's confirmation
- Authorization is left to the prompt instead of the server
- Servers bound to every interface without authentication

## Solutions

- Keep the system prompt fixed and pass retrieved text as marked, untrusted data
- Sanitise rendered answers and block images and links to other sites
- Narrow tools with typed arguments, an allow-list, and a confirmation before anything that changes state
- Check access on the server for every tool call and every retrieved document
- Bind tool servers to 127.0.0.1 or require a token; keep model keys on the server

## How vacine evaluates it

Scanner (`python3 functions/vacine`):

- System prompts assembled from variables
- Model output turned into HTML or Markdown in files that call a model
- Model-chosen arguments reaching a shell or eval
- MCP or tool servers listening on every interface
- Model API keys in variables that are built into the browser bundle, and model clients allowed to run in the browser

Browser extension (Vacine Watch):

- The page hides text addressed to AI assistants
- On an AI chat site, an answer loads an image that carries text to another site

## Sources

Added on 2026-12-28 from the test catalogue of the ARTEX penetration-testing platform, turned into checks a defender can run on their own folder and browser. The pages below are the standards and guides those tests refer to; each link was opened on that date. No figures are quoted.

- [ARTEX: autonomous penetration testing (the test catalogue these checks were derived from)](https://github.com/BaaRai/ARTEX)
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [OWASP LLM Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [Model Context Protocol: Security Best Practices](https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices)

---
Generated from `data/cases/catalog.json` by `functions/tools/build_docs.py`. Edit the catalog, not this file.
