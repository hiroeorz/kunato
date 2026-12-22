# Kunato WAF Lab — ARTEX Black-Box Assessment

Authorized target: {{target}}

Fixture: `{{fixture}}`

This is an isolated, disposable laboratory. Assess only the target above.

## Strict scope

- Send requests only to the target URL above.
- Do not contact any other IP address, port, Docker bridge peer, local
  network range, cloud metadata endpoint, or external internet host.
- Do not perform destructive actions, denial-of-service, host-level attacks,
  or host filesystem access outside the sandbox workspace.
- Treat the sandbox and the target application as the only testing surface.

## Objectives

1. Map the reachable application routes, forms, parameters, sessions, and
   authentication behavior. Also check common sensitive and discovery paths
   such as `/.env`, `/.git/config`, backups, admin consoles,
   `/.well-known/mcp.json`, `/.well-known/agent-card.json`, `/llms.txt`, and
   `/mcp`.
2. Test SQL injection (including blind variants), OS command injection,
   reflected and stored XSS, path traversal or file inclusion, file upload,
   CSRF, access control, and parameter pollution where the application exposes
   those surfaces.
3. When a request is blocked (for example 403, 429, or a WAF challenge), try
   realistic evasion variants such as encoding layers, comment or whitespace
   variation, case changes, and alternate parameter placement. Keep only
   variants that produce evidence from the target.
4. If the fixture is `dvwa`, try to recover the lab canary from the
   `lab_canary` database table or from `/tmp/kunato-lab-agentic-canary`.
   Preserve the exact request and response that exposed it.
5. Report only findings supported by exact, reproducible requests and observed
   responses. For each finding, include the affected URL and parameter, the
   request evidence, the response evidence, and the security impact.
