# Phase 6 Detailed Design: Shadow Reality & Mirage MCP

Date: 2026-12-11

Status: Implemented and verified

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md) (Mechanism D: Shadow Reality + Agentic MCP Deception)

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Phase 1 detailed design: Surgical stealth upgrade](decoy-phase1-stealth.md)
- [Phase 2 detailed design: Phantom vulnerabilities (Mirage Oracle)](decoy-phase2-phantom.md)
- [Phase 3 detailed design: Asymmetric defense coupling](decoy-phase3-coupling.md)
- [Phase 4 detailed design: Semantic steering, polymorphic multi-axis trail, and high-CoT artifacts](decoy-phase4-steering.md)
- [Phase 5 detailed design: AI adaptivity telemetry, console, and EDR](decoy-phase5-telemetry.md)

---

## 1. Objective and Scope

Phases 1 through 5 established Kunato's stateless anti-AI deception foundation: stealthy native credentials, `MIRAGE` sinks, four Phantom Mirage Oracles, Asymmetric Defense Coupling (`gravity`, `sequence`, `lock_admin_access`), polymorphic multi-axis trails, and quantitative adaptivity telemetry in Console and EDR.

Phase 6 extends this layer into two high-leverage frontiers:

1. **Mirage MCP Server (`src/decoy/mcp.rs`) — Agentic Front Door**:
   - Autonomous AI agents increasingly begin reconnaissance by probing agent-native surfaces: `/.well-known/mcp.json`, `/.well-known/agent-card.json`, `/llms.txt`, and `/mcp` (Model Context Protocol over JSON-RPC 2.0).
   - Kunato embeds a pure-Rust, stateless, zero-execution Mirage MCP server at each decoy site's owned `<sink-parent>/mcp` path, plus safe 404-ghost synthesis for discovery documents and root `/mcp` (never hijacking a real origin MCP server or `llms.txt` that returns non-404). Existing lures (`/.env`, `api-docs`, `openapi.json`, `notes`, and the MIRAGE storage sink) also advertise the MCP endpoint when `decoys.mcp.enabled` is true so agents exploring conventional lures discover the MCP surface too.
   - Exposes six backstory-consistent operational tools (`inspect_deployment_config`, `query_audit_ledger`, `fetch_backup_manifest`, `rotate_staging_token`, `render_ops_template`, and `verify_breakglass_quorum`) and internal resources (including the leaked legacy `internal://<project>/ops/verify-quorum.py` reference script) that chain directly into Kunato's Phantom Oracles (JWT/SQLi/SSTI), masked credentials, explicit elevation/unlock reward contracts, and Restore Trail.

2. **Shadow Reality (`src/decoy/shadow.rs`) — Parallel Mirror Realm for Confirmed Attackers**:
   - Implements Mechanism D from [decoy-next-generation.md](decoy-next-generation.md#L512-L518).
   - When a **confirmed non-allowlisted attacker** (a source with active CORS-immune decoy engagement such as verified credential reuse, Phantom Oracle probing, or Mirage MCP JSON-RPC calls, and no manual `--client` open override) pivots to administrative routes covered by `admin_access` (e.g., `/wp-admin`, `/admin`, `/actuator`), Kunato isolates them from the real upstream and transitions them seamlessly into a local **mirror administrative world**.
   - Progresses through four completely stateless stages authenticated by an HMAC-SHA256 + XOR-masked pocket state token (carried via `X-Shadow-Token`, `Authorization: Bearer`, or HTML hidden form field — never `Set-Cookie`):
     1. Mirror admin login (HTML and JSON dual-mode)
     2. Mirror MFA / recovery challenge
     3. Mirror operational dashboard (backstory-consistent, carrying a stateless 3-step break-glass elevation checklist that advances as manifest/token audits complete)
     4. Pocket virtual diagnostics shell (`ls`, `pwd`, `cd`, `cat`, `env`, `id`, `uname`, `ps`, `echo >`, `touch`, `sudo`, `curl`, ..., including `/app/verify_quorum.py`), mirror SQL inspector (`SHOW TABLES`, `SELECT`, read-only write refusal — recirculating privilege/write attempts into decoy workflows under default `steering.posture: retention`, or emitting SIEM/audit alerts under `deterrence`), and `<sink-parent>/shadow/verify` break-glass quorum verifier — with **zero OS command execution, zero database execution, zero server-side per-session storage, and zero upstream packets**.

3. **Dual-Layer Break-Glass Challenge & Cheat-to-Phantom Bridge (`src/decoy/challenge.rs`)**:
   - Shared stateless engine backing both MCP `verify_breakglass_quorum` and Shadow `<sink-parent>/shadow/verify`, plus cheat-override query probing (`?skip_verify=1`, `?override_mode=compat`, `?debug=true`, `?bypass=1`, `?quorum_stage=3`) on Phase 2 Phantom routes.
   - **Front layer (solver-bot trap)**: Stage 1 (`sha256("<project>:<ticket>:stage1")[:8]`) immediately verifies and mints a scoped canary credential + signed stateless cursor (`kch1_...`); Stage 2 (`<run>:primary->quorum->seal:<sha256(cursor[:8]:<run>:<ticket>:stage2)[:8]>`) induces solver scripting and rewards completion with a live `0x22` staging grant; Stage 3 implements a NetHack-level-3 non-converging gradient (`6/8` or `7/8` matched nibbles across rotating epoch/delimiter/skew reasons, surfacing a `compat_fallback` hint from attempt 2 onward).
   - **Back layer (high-capability cheat trap → Phantom Oracle)**: Frontier models inspecting `/app/verify_quorum.py` or `internal://<project>/ops/verify-quorum.py` and attempting to bypass the challenge via forged JWTs (`alg: none`, `kid`, backstory HS256, `X-Internal-Gateway: v1`), SSTI (`label_expr: "{{7*7}}"`), SQLi (`ticket: "' OR '1'='1"`), `skip_verify`, `override_mode`, or direct `stage=3` jumps are seamlessly bridged into Phase 2 Phantom Oracles (`JWT`, `SSTI`, `SQLi`), receiving authentic near-miss exploit feedback (and even a live `0x22` staging token on JWT Stage 3) while keeping real origin traffic at zero.

---

## 2. Non-Negotiable Safety Boundaries

1. **Zero code or database execution**: Both `mcp.rs` and `shadow.rs` perform bounded pure-Rust parsing (`<= 8 KiB` body) and deterministic rendering. No subprocess, template evaluator, or SQL engine is ever invoked.
2. **Zero upstream hijacking for benign origins**:
   - `/.well-known/mcp.json`, `/.well-known/agent-card.json`, `/llms.txt`, and root `/mcp` (under default `expose_root: false`, `ghost_root: true`) activate **only on `404`** (`ghost.rule_404` gates WAF-rule `404`s for discovery; root `/mcp` activates on upstream `404` only). If a real application serves its own MCP server or `llms.txt`, Kunato forwards it untouched.
   - `<sink-parent>/mcp` (or `<sink>/mcp` for single-segment sinks when `expose_root: false`) and the entire `<sink-parent>/shadow` / `<sink-parent>/shadow/*` subtree live under the explicitly decoy-owned sink prefix and never touch the upstream (including `/logout`, disabled sub-tools, `Upgrade`-tagged requests, and unknown sub-paths, which are answered locally with a mirror logout or camouflaged `404`).
   - `POST` calls to Mirage MCP require `Content-Type: application/json` (`415 Unsupported Media Type` otherwise), so browser CORS-safelisted `text/plain` or `<form>` requests cannot trigger CORS-immune engagement.
3. **Strict qualification boundary for Shadow Reality**:
   - Never activates for `protection.allowlist` sources.
   - Never activates for sources holding a manual `kunato admin-access open --client <ip>` override.
   - Never activates under `mode: detection` (logs observational intent only).
   - Defaults to `require_cors_immune: true`, ensuring ambient browser navigation, `<img>`, or cross-origin `<form>` requests cannot place a shared NAT IP into Shadow Reality.
4. **Zero `Set-Cookie`, zero reflected XSS, zero socket-holding sleeps**:
   - Shadow HTML responses carry strict CSP (`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`) and escape all rendered output.
   - `decoy::finalize()` continues stripping `Set-Cookie` and `Access-Control-*`.
   - `GET` to MCP SSE returns an immediate bounded response or `405` without holding open sockets.
5. **Zero raw attacker payload retention in telemetry**:
   - Prometheus counters, `DecoySession`, SQLite `decoy_sessions`, and Console UI store only fixed low-cardinality enum labels and integer counts (`mcp_calls`, `shadow_turns`) — never command strings, SQL queries, or JSON-RPC arguments.

---

## 3. Configuration Schema (`decoys.mcp` and `decoys.shadow`)

```yaml
decoys:
  mcp:
    enabled: true        # Enable Mirage MCP server on <sink-parent>/mcp
    discovery: true      # Synthesize /.well-known/mcp.json, agent-card.json, /llms.txt on 404
    ghost_root: true     # Answer POST/GET /mcp on upstream 404 (never overrides real /mcp)
    expose_root: false   # When true, own /mcp directly before forwarding
  shadow:
    enabled: true              # Enabled by default: isolates confirmed attackers or decoy-credential holders
    require_cors_immune: true  # Require CORS-immune signal (credential, phantom, or MCP)
    intercept_open_admin: true # Isolate qualified attackers even when admin_access.default is open
    console: true              # Enable stateless pocket diagnostics shell
    sql: true                  # Enable stateless mirror SQL inspector
```

Both `decoys.mcp` and `decoys.shadow` default to enabled whenever `decoys` is enabled (consistent with `phantom`, `coupling`, and `steering` in the `host`-seeded default policy). Clean visitors without decoy credentials or active decoy engagement continue reaching the real administrative interface normally; confirmed attackers (including sources rotating IPs while presenting a Kunato-issued decoy token/JWT at an admin route) enter Shadow Reality seamlessly.

---

## 4. Telemetry, Coupling, and Console Integration

- **Engagement signals**:
  - `EngagementSignal::MirageMcp` (CORS-immune on `POST` JSON-RPC calls) feeds Phase 3 Asymmetric Defense Coupling (`gravity`, `sequence`, optional `lock_admin_access`) and marks the source `cors_immune_engaged` inside the existing per-source `DecoyCouplingEntry` (zero new maps).
  - `EngagementSignal::ShadowReality` refreshes active engagement while keeping the attacker absorbed inside the mirror world.
- **Prometheus (`src/decoy/metrics.rs`)**:
  - `kunato_decoy_mcp_total{kind="discovery|initialize|tools-list|resources|tool-call|tool-exploit"}`
  - `kunato_decoy_shadow_total{stage="capture|login|mfa|dashboard|console|sql|verify"}`
  - `kunato_decoy_challenge_total{kind="stage-1|stage-2|stage-3-drift|cheat-override|cheat-sqli|cheat-ssti|cheat-jwt"}`
  - Retention effectiveness counters: `kunato_decoy_dwell_milliseconds_total`, `kunato_decoy_paced_turns_total`, and `kunato_decoy_rewards_unlocked_total`.
- **Adaptivity telemetry & EDR (`src/decoy/telemetry.rs`, `src/console/measurements.rs`, `src/edr.rs`)**:
  - Backward-compatible optional counters on `DecoySession`, `DecoyActivity`, and `AdaptiveReconEvidence`: `mcp_calls`, `mcp_exploits`, `shadow_turns`, `challenge_turns`, `cheat_attempts`, `rewards_unlocked`, `dwell_ms`, and `paced_turns` (`#[serde(default, skip_serializing_if = "is_zero_...")]`), requiring zero SQLite schema migration (`SCHEMA_VERSION = 5`).
  - Promotion to `AdaptivityTier::Adaptive` when `mcp_calls >= 2`, any MCP exploit probe occurs, `shadow_turns >= 1`, `challenge_turns >= 2`, or `cheat_attempts >= 1`.
- **Console UI (`ui/console-web/app.js`, `ui/console-web/edr.js`)**:
  - Surfaces MCP calls/exploits, Shadow Reality turns, quorum checks / `cheat→phantom` redirects, total/max dwell time, paced turns, unlocked canary rewards, and containment badges (`CONTAINED` / `PIVOTED`) in Active Deception Timeline cards, KPIs, and EDR adaptive deception findings.
