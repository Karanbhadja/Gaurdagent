# GuardAgent - Secure Middleware and Guardrail Framework for Autonomous LLM Agents
- CV status: on master CV (personal project, solo, completed 31 Oct 2026)
- Source on laptop: Desktop\guardagent (full copy here, without .git, caches and coverage HTML)
## CV bullets (master CV wording)
- Middleware layer in front of a custom LangChain agent that intercepts and filters prompts before they reach external tools.
- Regex/heuristic filter for prompt-injection and jailbreak attempts, evaluated on a self-built suite of 18 attack vectors: 92% blocked.
- Isolated execution sandbox: ephemeral, network-disabled Docker containers, 2 s timeout; 120 runs with no host-network leakage.
- GitHub Actions CI with automated security unit tests, 94% code coverage.
- SQLite schema for benchmark results and the request/audit log.
## Do not claim
- The scoped IAM / OAuth2-JWT layer was designed on paper only, never implemented.
