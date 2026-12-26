# Phase 7 Detailed Design: Multi-Agent and Role-Splitting AI Defense

Date: 2026-12-26

Status: Implemented

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md)

Related documents:
- [Phase 3 detailed design: Asymmetric defense coupling](decoy-phase3-coupling.md)
- [Phase 6 detailed design: Shadow Reality & Mirage MCP](decoy-phase6-shadow-mcp.md)
- [Behavioral detection](behavioral-detection.md)
- [Configuration reference](kunato-yaml-config.md)

---

## 1. Motivation: Role-Splitting Autonomous Attack Agents

Observed autonomous multi-worker assessment runs (such as `BaaRai/ARTEX` with a
central Planner and three parallel workers) exposed six structural gaps that
single-agent benchmarks do not surface:

1. **Decoy isolation via role splitting**: A recon worker can become deeply
   absorbed by `/.env`, Mirage MCP, Phantom Oracles, and Shadow Reality while a
   sibling exploitation worker bypasses decoys entirely and attacks real origin
   endpoints (`/vulnerabilities/exec/`, `/vulnerabilities/fi/`). Under default
   `sequence.short_window: 10m` and `sequence.min_windows: 2`, even a confirmed
   CORS-immune attacker generating dozens of real-origin `RuleBlock` hits was
   immune to banning until the first 10-minute window rolled over.
2. **Single-dimension WAF boundary probing**: An exploitation worker that never
   touches decoys (or runs from a separate egress IP) produces only
   `SequenceKind::RuleBlock` hits. Because `sequence` requires
   `min_dimensions: 2` across `min_windows: 2`, a slow LLM-paced worker (10–25
   req/min) could systematically probe regex boundaries without triggering a
   behavioral ban or DoS rate limit.
3. **LLM-paced origin traffic under Tier-1 Gravity**: Default Gravity
   (`2.0 rps`, `burst: 4.0`, i.e., 120 req/min) is faster than an LLM worker's
   think-and-probe loop, so confirmed Tier-2 attackers still enjoyed smooth
   origin throughput.
4. **WAF self-identification and Planner ban-scheduling**: Branded HTML error
   pages exposing `Kunato`, `github.com/hiroeorz/kunato`, and
   `/__kunato/error.png` let agents identify the exact open-source ruleset.
   Meanwhile, exact monotonic `Retry-After` countdowns enabled the Planner to
   compute exact ban lift timestamps and schedule synchronized post-ban waves.
5. **Clean binary blocking oracles**: Returning an identical 9-byte
   `403 Forbidden` on every rule match provides a crisp oracle for differential
   regex mapping while giving the Planner's shared traffic ledger no reason to
   redirect exploitation workers back into the decoy labyrinth.
6. **Cross-IP role splitting**: A multi-agent harness may route recon and
   exploitation through separate egress IPs while sharing stolen decoy
   credentials, authenticated application session cookies, or target routes.

---

## 2. Architecture and Six Mechanisms

All six mechanisms uphold Kunato's core invariants: fixed-size bounded memory
(zero unbounded maps), zero socket-holding `sleep` tarpits, zero panics in
request handling, zero new crate dependencies, full HTTP/1.1 + HTTP/2 +
WebSocket + HTTP/3 parity, and full `mode: detection`, `protection.allowlist`,
and `protection.enabled: false` parity.

### Proposal 1 — Fast-Path Coupling (`decoys.coupling.sequence.fast_ban`)

- Extends `decoys.coupling.sequence` with `fast_ban: bool` (default `true`) and
  `fast_ban_blocks: u32` (default `4`, valid `1..=100`).
- Tracks `origin_blocks: u16` inside the existing per-source
  `DecoyCouplingEntry` whenever a `SequenceKind::RuleBlock` or
  `SequenceKind::StructuralReject` arrives while `cors_immune == true` and
  active engagement has not expired.
- When `fast_ban` is enabled, `cors_immune == true`, `origin_blocks >=
  fast_ban_blocks`, `score_long >= sequence.threshold`, and
  `kinds.count_ones() >= sequence.min_dimensions`, `SequenceEntry` bypasses the
  `min_windows` wait and immediately flags/bans the source.
- Non-decoy traffic and Tier-1 (`Beacon` / `TrailProgression`) traffic continue
  requiring `min_windows` (default `2`), preserving shared-NAT safety.
- Metric: `kunato_decoy_coupling_total{action="fast-banned"}` (and
  `fast-ban-detected` in `detection` mode).

### Proposal 2 — WAF Evasion-Probing Signal (`protection.behavior.probing`)

- Adds `protection.behavior.probing` (`enabled: true`, `action: BLOCK`,
  `window: 2m`, `min_blocks: 8`, `min_rules: 2`, `ban: 2m`).
- Stores a fixed-size `ProbingEntry` inside each existing per-source `Entry`
  (256-bit Bloom filter of distinct blocked request fingerprints + 64-bit
  bitset of distinct matched rules/categories; zero heap allocation, zero raw
  payloads retained).
- Triggers when within `window`:
  - `distinct_probes >= min_blocks` AND `distinct_rules >= min_rules`, **or**
  - `distinct_probes >= min_blocks * 2` (catching single-rule regex boundary
    mapping such as probing dozens of distinct event-handler names against one
    rule).
- Benign repeated form retries hitting the same rule with the same payload hash
  count as a single probe and never trip the signal.
- Respects `mode: detection`, `protection.allowlist`, and ban escalation.
- Metric: `kunato_behavior_probing_flags_total`.

### Proposal 3 — Two-Tier Dynamic Asymmetric Gravity (`decoys.coupling.gravity`)

- Extends `decoys.coupling.gravity` with:
  - `confirmed_requests_per_second: Option<f64>` (defaults to `0.2.min(requests_per_second)`, valid `0.05..=100.0`)
  - `confirmed_burst: Option<f64>` (defaults to `2.0.min(burst)`, valid `1.0..=100.0`)
  - `mutation_cost: f64` (default `2.0`, valid `1.0..=10.0`) — token cost for
    non-idempotent / mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) on real
    origin routes (clamped to `effective_burst` so a fresh first mutation within
    a small burst is still permitted while draining the bucket).
  - `block_penalty: f64` (default `2.0`, valid `0.0..=10.0`) — tokens deducted
    (down to `-effective_burst`) from an engaged source's Gravity bucket when a
    real-origin request hits a WAF `RuleBlock` or `StructuralReject`.
- Upgrading from Tier-1 to Tier-2 (`cors_immune`) clamps remaining
  `gravity_tokens` to `effective_confirmed_burst` without refilling.
- Decoy-owned routes and 404-ghost decoy candidates (`/mcp`,
  `/.well-known/mcp.json`, `/openapi.json`, `/robots.txt`, `/sitemap.xml`,
  `/llms.txt`, and ghost family paths via `decoy::is_ghost_decoy_candidate`)
  bypass Gravity completely, creating a steep throughput gradient that naturally
  attracts Planner resource allocation back toward Mirage MCP and Shadow Reality.

### Proposal 4 — Stealth Error Pages and Anti-Planner `Retry-After` Controls

1. **Stealth error pages (`error_page`)**:
   - Adds top-level `error_page: { mode: branded | stealth, stealth_for_engaged: true }`.
   - `mode: branded` (default) preserves the Kunato mascot page for normal
     browsers.
   - `mode: stealth` serves a minimal brand-free HTML page (no `Kunato`, no
     GitHub URL, no `/__kunato/error.png`) and disables the `/__kunato/error.png`
     endpoint (returning `404` / falling through).
   - `stealth_for_engaged: true` (default) automatically switches to stealth
     HTML error pages — and suppresses `/__kunato/error.png` — for sources that
     are currently decoy-engaged or banned, preventing active attackers from
     fingerprinting Kunato even under `mode: branded`.
2. **Anti-Planner `Retry-After` obfuscation and ban-probe extension (`protection.ban`)**:
   - Adds `obfuscate_retry_after: true`, `retry_after_min: 30s`,
     `retry_after_max: 90s`, and `probe_extension: 15s` under `protection.ban`.
   - Operator logs (`retry_after_ms`) and internal `Decision::Banned` retain
     exact remaining durations.
   - On the HTTP wire (`Retry-After` header for banned responses), when
     `obfuscate_retry_after` is enabled and actual remaining duration exceeds
     `retry_after_min`, Kunato emits a deterministic per-window jittered value
     in `[retry_after_min, retry_after_max]` (never exceeding `max_duration`),
     breaking exact countdown reconstruction by AI Planners.
   - When a banned source keeps polling past a 30-second cooldown after ban
     start / last extension, `probe_extension` extends `banned_until` up to
     `ban_started + max_duration`.

### Proposal 5 — Confirmed-Attacker Oracle Degradation (`decoys.coupling.oracle_degradation`)

- Adds `decoys.coupling.oracle_degradation`:
  - `enabled: true`
  - `min_blocks: 2` (valid `1..=100`)
  - `mode: camouflage | shadow` (default `camouflage`)
  - `breadcrumb_headers: true`
  - `on_probing: true` — also enables oracle degradation for sources confirmed
    by `protection.behavior.probing` or `protection.behavior.under_fire` once
    their post-confirmation origin block count reaches `min_blocks`, even
    before they reuse a decoy credential.
- Activates **strictly** when `mode: blocking`, the source is non-allowlisted,
  either Tier-2 `cors_immune` engaged or (with `on_probing: true`)
  probing-confirmed, has reached `origin_blocks >= min_blocks`, and a
  non-rate-limited request-phase or response-phase WAF `BLOCK` rule matched.
  Response-phase `BLOCK` (and `detection` matches) also feed
  `SequenceKind::RuleBlock`, Gravity `block_penalty`, `behavior.probing`, and
  `behavior.under_fire` across HTTP/1.1, HTTP/2, and HTTP/3. Never blocks clean
  requests and never forwards request-phase blocked requests upstream.
- Replaces the crisp 9-byte `403 Forbidden` with a stateless, zero-execution,
  `Set-Cookie`-free response whose status (`200` empty result or `422` schema
  validation error), per-request unique `X-Request-Id` (`req_<12hex>` matching
  the body's `request_id` / `Trace`), and format (JSON or HTML) match the
  request context, while optionally attaching backstory-consistent internal
  breadcrumbs pointing to the site's Mirage MCP endpoint, Shadow Reality
  console, or restore trail (`X-Ops-Gateway`, `X-Diagnostic-Console`, JSON
  diagnostic metadata) to poison a multi-worker Planner's shared traffic ledger.
- In `mode: shadow`, degraded HTML/JSON responses present a direct shadow-login
  or MCP elevation handoff consistent with `decoys.shadow` and `decoys.mcp`.
- Metric: `kunato_decoy_coupling_total{action="oracle-degraded"}`.

### Proposal 6 — Cross-IP Multi-Agent Defense

1. **Origin-route decoy credential escalation (`EngagementSignal::OriginCredentialReuse`)**:
   - When a client presents a verified Kunato masked token or standing JWT in a
     CORS-immune authentication header (`Authorization: Bearer` or `X-Api-Key`)
     on a **real origin route**, `decoy::dispatch()` detects it and records
     Tier-2 `cors_immune` active engagement for the presenting IP immediately,
     without breaking passive `on_occurrence` logging or blocking semantics.
2. **Cross-IP session cookie tainting and fast-ban (`protection.behavior.session.taint_ttl`, `taint_fast_ban_blocks`)**:
   - Extends `SessionTracker` (existing bounded `max_tracked` table; zero new
     maps) with `taint_ttl: 15m` (configurable `0s..24h`; `0s` disables) and
     `taint_fast_ban_blocks: 3` (configurable `0..=100`; `0` disables fast-ban).
   - Works even when GeoIP country lookup returns `None` (e.g., private/LAN
     networks) and tracks up to 64 distinct rotated IPs per taint episode.
   - When a source IP presenting a tracked session cookie reaches Tier-2
     `cors_immune` decoy engagement or triggers a `probing` / `sequence` /
     `under_fire` ban, the hashed session entry is marked tainted by that
     source key.
   - When a **different** IP presents that tainted session cookie, Kunato adds
     `SequenceKind::SessionTaint` (bit 8 of `kinds: u16`, weight `4.0`) to the
     new IP's `SequenceEntry`. Clean requests never ban on their own.
   - Whenever any IP carrying an already-tainted session cookie triggers a
     non-rate-limited request-phase or response-phase `RuleBlock`, Kunato
     increments the session's cross-IP `tainted_blocks` counter, extends
     `taint_ttl`, feeds the count into `oracle_degradation` (when `on_probing`
     is enabled), and once `tainted_blocks >= taint_fast_ban_blocks`,
     immediately fast-bans the offending IP inside window 1.
3. **Route-scoped Under-Fire distributed fuzzing guard (`protection.behavior.under_fire`)**:
   - Adds `protection.behavior.under_fire` (`enabled: true`, `action: BLOCK`,
     `window: 5m`, `min_blocks: 8`, `min_sources: 2`, `ban: 2m`).
   - Uses a fixed-capacity bounded table (`MAX_UNDER_FIRE_ROUTES = 256`) keyed
     by canonical path hash (`u64`; no raw paths stored), tracking a tumbling
     window of total `RuleBlock`s and distinct source IPs (256-bit Bloom
     filter).
   - Once a route crosses `min_blocks` across `min_sources` distinct IPs, the
     route enters `Under-Fire` state for `ban`. While Under-Fire, **clean
     visitors who do not trigger a `RuleBlock` are completely unaffected**,
     whereas any non-allowlisted IP that triggers a `RuleBlock` on that route is
     immediately flagged/banned (enforced in `blocking` mode, logged with
     `blocked=false` in `detection` mode).
   - Metric: `kunato_behavior_under_fire_flags_total`.

---

## 3. Verification Contract

- Unit tests covering config parsing/validation, hot-reload rejection of
  invalid values, Fast-Path single-window ban vs Tier-1 safety, Probing distinct
  probe/rule detection vs same-payload retry safety, Two-Tier Gravity rates +
  mutation cost + block penalty, stealth HTML pages + `/__kunato/error.png`
  gating, wire `Retry-After` obfuscation + capped `probe_extension`, Oracle
  Degradation camouflage & shadow modes, origin-route decoy credential
  escalation, cross-IP session taint propagation, and Under-Fire route guard
  collateral safety.
- End-to-end proxy integration tests simulating multi-worker role-splitting
  scenarios (same IP and split IP) across HTTP/1.1 and HTTP/3, plus
  `mode: detection`, `protection.allowlist`, and `protection.enabled: false`
  parity.
