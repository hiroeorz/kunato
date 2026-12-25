# Phase 3 Detailed Design: Asymmetric Defense Coupling

Date: 2026-12-01

Status: Implemented (all four design decisions approved: starter `coupling.enabled: true` with `gravity` + `sequence` active and `lock_admin_access.enabled: false`, `lock_admin_access.scope: source` default, Tier-2 CORS-immune trigger boundary for `lock_admin_access`, and `gravity.exempt_static: true`).

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md) (Proposal 4)

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Phase 1 detailed design: Surgical stealth upgrade](decoy-phase1-stealth.md)
- [Phase 2 detailed design: Phantom vulnerabilities (Mirage Oracle)](decoy-phase2-phantom.md)
- [Phase 7 detailed design: Multi-agent and role-splitting AI defense](decoy-phase7-multi-agent-defense.md)
- [Behavioral detection](behavioral-detection.md)
- [Development and configuration reference](development.md)

> **Phase 7 extensions (implemented):** [Phase 7](decoy-phase7-multi-agent-defense.md)
> extends Asymmetric Defense Coupling with:
> 1. **Fast-Path Coupling** (`coupling.sequence.fast_ban`, `fast_ban_blocks: 4`):
>    Tier-2 CORS-immune engaged sources that also trigger real-origin
>    `RuleBlock`/`StructuralReject` hits bypass `sequence.min_windows` and ban
>    inside window 1 (`kunato_decoy_coupling_total{action="fast-banned|fast-ban-detected"}`).
> 2. **Two-Tier Dynamic Gravity** (`confirmed_requests_per_second`,
>    `confirmed_burst`, `mutation_cost`, `block_penalty`): tightens Tier-2
>    origin budgets (`0.2 rps` / burst `2`) while keeping Tier-1 NAT-safe
>    (`2 rps` / burst `4`), penalizing mutating methods and origin rule blocks,
>    and exempting 404-ghost decoy candidates (`/mcp`, `/openapi.json`,
>    `/robots.txt`, etc.) from Gravity.
> 3. **Confirmed-Attacker Oracle Degradation**
>    (`coupling.oracle_degradation`): stateless zero-execution replacement of
>    repeated non-rate-limited real-origin `RuleBlock` `403`s for Tier-2
>    attackers (`camouflage` `200`/`422` or `shadow` handoff + cross-worker
>    breadcrumb headers, `kunato_decoy_coupling_total{action="oracle-degraded"}`).
> 4. **Origin-Route Decoy Credential Propagation**
>    (`EngagementSignal::OriginCredentialReuse`): presenting a verified decoy
>    token in `Authorization` or `X-Api-Key` on a real origin route propagates
>    Tier-2 engagement across rotated IPs.

---

## 1. Objective and scope

Phases 1, 1.5, and 2 (`74f19d1`, `216dba0`, `3b50707`) upgraded Kunato's decoy
subsystem into a stealthy, self-consistent, stateless Mirage Oracle layer. In
the post-Phase-2 blinded Planted-Canary A/B benchmark (3 Control vs. 3 Treatment
agents under an identical 25-request budget), the upgraded decoys reduced
requests reaching the real upstream by **57% overall (~78% excluding ghost 404
probing)** and attracted 3/3 autonomous agents through `/.env -> beacon ->
authenticated API sink -> Phantom SSTI/IDOR -> restore trail`.

However, the same benchmark exposed the exact architectural gap Phase 3 closes:
even after an agent had **unambiguously proven itself an active attacker** inside
the decoy layer (following the unguessable beacon, presenting a stolen decoy API
key via `Authorization: Bearer`, and running SSTI/IDOR probes on the fake API),
it could pivot back to the real application (`/api/v1/posts?status=draft` or
`/wp-admin`) and receive **full, unthrottled access** identical to a brand-new
benign visitor.

Phase 3 (**Asymmetric Defense Coupling**) bridges the decoy subsystem with
Kunato's existing protection, continuity, and administrative-access engines
through **three collateral-safe, bounded, real-origin defenses**:

1. **Mechanism A — Asymmetric Gravity (Origin-Only Throttling)**: Apply a
   tighter per-source token bucket strictly to **real origin requests** while a
   source is actively engaged in decoys, keeping decoy-owned routes fast and
   rewarding while turning real-origin probing into indistinguishable `429 Too
   Many Requests` friction — without counting toward hard rate-limit IP bans.
2. **Mechanism B — Conditional `sequence` Dimension
   (`SequenceKind::DecoyEngagement`)**: Feed deduplicated Active Decoy
   Engagement as one weighted dimension (bit 7 of `SequenceEntry.kinds`) into
   `protection.behavior.sequence`. Under default `min_dimensions: 2` and
   `min_windows: 2`, touching decoys alone **never** causes an IP ban; pivoting
   from decoys to real WAF rule blocks, auth failures, structural rejections, or
   admin-gate hits across windows completes the continuity threshold and triggers
   the configured `sequence` ban.
3. **Mechanism C — Personal-Server Tripwire Auto-Lockdown (`admin_access`
   integration)**: Upon high-confidence CORS-immune decoy engagement (verified
   credential presentation or Phantom Mirage exploit probe), insert a bounded,
   auto-expiring in-memory `close` lock into a dedicated decoy-lockdown lane in
   `AdminAccessState`. Protected administrative panels (`/wp-admin`, `/admin`,
   `/actuator`, `/sidekiq`, etc.) immediately return `404` before body reads,
   while `protection.allowlist`, explicit owner `kunato admin-access open
   --client <owner-ip>` overrides, and manual override capacity (`max_overrides`)
   remain unconditionally protected.

### Non-goals and invariants

- **Zero blanket IP bans from passive token occurrences or decoy-only traffic**:
  Passive `occurrence` hits (query/cookie/body token appearances) never qualify
  for any coupling mechanism. Decoy-only traffic never triggers Gravity ban
  escalation and never crosses `sequence`'s default `min_dimensions: 2`.
- **Zero socket-holding `sleep` tarpits**: Gravity responds immediately with
  HTTP `429` + `Retry-After`; no task or connection slot is ever parked.
- **Zero unbounded memory**:
  - Gravity and sequence deduplication live inside the existing per-source
    `Entry` in `src/protection/mod.rs` (zero new maps; strictly bounded by
    `protection.max_tracked_ips`).
  - Decoy admin lockdowns live in a dedicated bounded lane inside
    `AdminAccessState` (1 global slot + at most `256` source locks), completely
    isolated from manual `admin_access.max_overrides`.
- **Zero stealth leakage**: Gravity `429` responses use Kunato's standard rate
  limit response (`429 Too Many Requests` + `Retry-After`) and Tripwire admin
  lockdowns use Kunato's standard `admin_access` `404` response — neither reveals
  that a decoy triggered the control.
- **Full `mode: detection`, `protection.allowlist`, and `protection.enabled:
  false` parity**:
  - Allowlisted sources and disabled protection never record engagement, never
    suffer Gravity, never score `DecoyEngagement`, and are never denied by decoy
    admin lockdowns.
  - Under `mode: detection`, all three mechanisms stay non-enforcing: Gravity
    records `gravity-detected` (`enforced=false`) and forwards traffic;
    `sequence` logs `blocked=false` without banning; `lock_admin_access` records
    `admin-detected` (`enforced=false`) without inserting any lock.
- **Zero breaking changes for existing configs**: Omitting `decoys.coupling`
  defaults to `enabled: false`, keeping all existing configurations,
  `tests/proxy/decoys.rs`, and `lab/decoy_probe.py` byte-for-byte compatible.
- **Zero new crate dependencies, zero `dist/rules.yaml` changes, zero console
  SQLite schema changes** (console/EDR adaptivity timelines and UI cards remain
  scoped to Phase 5; Mechanism D *Shadow Reality* remains a documented future
  extension outside Phase 3).

---

## 2. Qualification boundary: Active Decoy Engagement vs. passive signals

Shared-NAT and cross-origin CSRF safety depend on distinguishing **active,
attacker-driven decoy engagement** from passive or third-party-inducible
requests.

### 2.1 Signal classification table

| Decoy event | Code path | Tier | Triggers Gravity & Sequence? | Triggers `lock_admin_access`? | Rationale |
| --- | --- | --- | --- | --- | --- |
| Passive `occurrence` (query/cookie/body token on any route) | `src/decoy/scan.rs` | None | **Never** | **Never** | Can be induced by third-party links (`<img>`), comments, or crawlers. |
| Trap / family lure fetch (`/.env`, `/.git/config`, `/wp-config.php.bak`, etc.) | `Route::Trap`, `Route::Family` | None | **No** | **No** | Opportunistic internet scanners hit `/.env` once without active exploitation. |
| Ghost 404 lures and discovery docs (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`) | `decoy::ghost` | None | **No** | **No** | Search crawlers and routine 404s must never qualify. |
| Fake API docs (`GET /api/v1/storage/docs`) | `Route::Docs` | None | **No** | **No** | Unauthenticated documentation path; not proof of exploitation. |
| Restore-trail entry (`hop == 0`) or first step (`hop == 1`) | `trail::Matched::Entry`, `hop < 2` | None | **No** | **No** | Single link click from a lure; wait for multi-hop progression. |
| Unauthenticated garbage `401` on Sink/Export | `phantom::JwtDecision::None` | None | **No** | **No** | Blind unauthenticated probe without valid token or JWT attack shape. |
| Webhook POST (`POST /api/v1/storage/hook`) | `Route::Webhook` | None | **No** | **No** | Predictable sibling of `sink` with no custom header requirement; theoretically inducible via cross-origin HTML `<form method="POST">` CSRF. |
| **Unguessable beacon fetch** (`/uploads/tmp/<sha256-16hex>.txt`) | `Route::Beacon` | **Tier 1 (Active)** | **Yes** | **No** | Path is SHA-256 derived from `site.id`; requires parsing a lure. Excluded from Tier 2 because a third-party `<img>` could theoretically point a victim browser at a beacon URL after reading `/.env`. |
| **Signed restore-trail progression (`hop >= 2`)** | `trail::Matched::Page` / `Share` (`cursor.hop >= 2`) | **Tier 1 (Active)** | **Yes** | **No** | Requires following valid HMAC-signed cursors across multiple hops. Excluded from Tier 2 for the same theoretical `<img>` induction reason as `Beacon`. |
| **Qualified credential reuse** (`Authorization: Bearer` / `X-Api-Key` on Sink/Export) | `Route::Sink` / `Export` (`Observation::credential` -> `Some(Credential \| Phantom)`) | **Tier 2 (CORS-immune)** | **Yes** | **Yes** | Requires presenting a verified Kunato masked token or standing JWT in a custom auth header. Browsers forbid cross-origin custom auth headers without CORS preflight (which decoys never grant). Applies across `on_reuse: MIRAGE`, `LOG`, and `BLOCK`. |
| **Phantom Mirage Oracle trigger** (all 11 `PhantomKind` variants) | `phantom_response` on `Route::Sink` / `Export` | **Tier 2 (CORS-immune)** | **Yes** | **Yes** | All 11 variants require either a verified custom auth header (SQLi, SSTI, IDOR, `jwt-use`) or a crafted `Authorization: Bearer eyJ...` exploit probe (`jwt-probe`, `jwt-adapt`, `jwt-grant`). Impossible to trigger via cross-origin `<img>`/`<form>`. |

### 2.2 Single-request deduplication

When a single request triggers multiple qualifying signals simultaneously (for
example, presenting a verified `Authorization: Bearer` token on `Route::Sink`
with `?filter=1' OR '1'='1`, which fires both `CredentialReuse` and
`PhantomOracle`), `decoy::dispatch()` emits **at most one `EngagementEvent` per
request**, preferring the strongest signal (`PhantomOracle` over
`CredentialReuse`). This prevents double-counting metrics and double-logging.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngagementSignal {
    Beacon,
    TrailProgression,
    CredentialReuse,
    PhantomOracle,
}

impl EngagementSignal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::TrailProgression => "trail",
            Self::CredentialReuse => "credential",
            Self::PhantomOracle => "phantom",
        }
    }

    /// True when the signal requires a custom authentication header
    /// (`Authorization` or `X-Api-Key`) on a decoy-owned API route and
    /// therefore cannot be forged cross-origin by an `<img>` or `<form>`.
    pub(crate) fn is_cors_immune(self) -> bool {
        matches!(self, Self::CredentialReuse | Self::PhantomOracle)
    }
}
```

---

## 3. Request-pipeline placement and module separation

To respect Kunato's module boundaries (`src/decoy/` must not reach into
`AdminAccessState` or proxy sequence-flag logging), `decoy::dispatch()` returns
`Option<DispatchOutcome>` carrying both the local `Response<ProxyBody>` and an
optional `EngagementEvent { signal, site_index }`.

The proxy layer (`src/proxy/server.rs`, shared automatically by HTTP/1.1,
HTTP/2, WebSocket upgrades, and HTTP/3 via `src/proxy/http3.rs`) owns the two
Phase 3 hooks:

1. **Engagement hook** inside `server::decoy_head()`: when `decoy::dispatch()`
   returns `Some(outcome)` with `outcome.engagement = Some(event)`, call
   `apply_decoy_coupling(context, config, source, parts.uri.path(), event)`.
2. **Gravity hook** `server::decoy_gravity_error()` immediately **after**
   `server::decoy_head()` returns `None` and **before** `request_inspection()`
   and body reads.

```mermaid
flowchart TD
    Req["Incoming Request Head (HTTP/1.1, HTTP/2, WS, HTTP/3)"] --> Resolve["resolve_source()"]
    Resolve --> Adm["admission_error() (country, global_auth, normal DoS rate limit & bans)"]
    Adm --> Host["host_policy_error() & request_head_error()"]
    Host --> Maint["maintenance_response()"]
    Maint --> Admin["admin_access_response() (manual overrides + Mechanism C decoy locks)"]
    Admin -->|Denied| A404["404 Not Found + SequenceKind::AdminGate"]
    Admin -->|Allowed / NotGated| Decoy["decoy_head() -> decoy::dispatch()"]
    Decoy -->|"Owned Decoy Route"| Couple["If Active Engagement: apply_decoy_coupling() (Arm Gravity + Sequence + Admin Lock)"]
    Couple --> DecoyResp["Local Decoy Response (NEVER Gravity-Throttled)"]
    Decoy -->|"Real Origin Route (None)"| Grav["decoy_gravity_error() (Mechanism A Origin-Only Check)"]
    Grav -->|"Engaged & Non-Static & Bucket Empty (blocking)"| G429["429 Too Many Requests + Retry-After (NO ban violations)"]
    Grav -->|"Engaged & Bucket Empty (detection)"| GDet["Log enforced=false + gravity-detected -> Forward"]
    Grav -->|"Not Engaged / Static Asset / Within Budget"| Body["request_inspection() -> Body Read -> Rules -> Upstream"]
    GDet --> Body
```

### Why hook placement matters

1. **Decoy routes bypass Gravity completely**: Because `decoy_gravity_error()`
   runs only when `decoy_head()` returns `None`, all owned decoy routes
   (`Route::Trap`, `Route::Family`, `Route::Sink`, `Route::Export`,
   `Route::Docs`, `Route::Webhook`, `Route::Beacon`, and `Route::Trail`) stay
   fast and responsive while origin probing hits `429`.
2. **Zero body buffering for Gravity-throttled probes**: `decoy_gravity_error()`
   runs before `request_inspection()`, `read_body()`, and `http3::read_prefix()`,
   so an engaged attacker cannot force body memory allocation on throttled
   origin requests.
3. **Admin lockdown + Sequence synergy**: Because `admin_access_response()` runs
   before `decoy_head()`, a source locked by Mechanism C receives `404` on
   `/wp-admin` or `/actuator` before body reads and simultaneously records
   `SequenceKind::AdminGate` as a second continuity dimension alongside
   `SequenceKind::DecoyEngagement`.
4. **Full protocol parity**:
   - TCP path (`src/proxy/server.rs::handle_request`): calls
     `decoy_gravity_error()` right after `decoy_head()`, covering HTTP/1.1,
     HTTP/2, and WebSocket upgrade handshakes.
   - HTTP/3 path (`src/proxy/http3.rs::handle_request`): calls
     `server::decoy_gravity_error()` right after `server::decoy_head()`,
     invoking `recv.stop_sending(Code::H3_NO_ERROR)` on `429`.
   - Direct `process_inner()` fallback (`src/proxy/server.rs`, when
     `HeadChecked` is absent): calls `decoy_gravity_error()` right after
     `decoy_head()` inside the fallback block.

---

## 4. Mechanism A: Asymmetric Gravity (Origin-Only Throttling)

### 4.1 Per-source state inside `ProtectionState`

Add one optional fixed-size field to the existing per-source `Entry` in
`src/protection/mod.rs` (zero new hash maps; keyed by
`tracking_key(source.client_ip, &config.protection)`, so IPv6 `/64` prefix
aggregation applies automatically):

```rust
struct Entry {
    decoy_quota: Option<crate::decoy::Bucket>,
    decoy_log: Option<Instant>,
    decoy_coupling: Option<DecoyCouplingEntry>,
    // ... existing fields unchanged ...
}

struct DecoyCouplingEntry {
    engaged_until: Instant,
    gravity_tokens: f64,
    gravity_last_refill: Instant,
    gravity_log_at: Option<Instant>,
    gravity_log_suppressed: u32,
    sequence_window_start: Option<Instant>,
    last_admin_lock_log: Option<Instant>,
}
```

### 4.2 Arming and anti-refill-abuse invariant

When `ProtectionState::record_decoy_engagement(ip, protection, coupling, signal)`
runs:

1. Return immediately (`CouplingUpdate::default()`) if `!protection.enabled ||
   !coupling.enabled || is_allowlisted(normalize_ip(ip), &protection.allowlist)`.
2. Look up `entry` in `self.shards[shard_index(key)]` (guaranteed present
   because `admission_error()` already called `check_client()`, failing open
   without creating unbounded entries if evicted concurrently).
3. Inspect `entry.decoy_coupling`:
   - **Transition from inactive or expired (`None` or `engaged_until <= now`)**:
     initialize `DecoyCouplingEntry` with:
     - `engaged_until = now + coupling.engagement_ttl`
     - `gravity_tokens = coupling.gravity.burst`
     - `gravity_last_refill = now`
     - `newly_engaged = true`
   - **Already engaged (`engaged_until > now`)**:
     - Extend `engaged_until = engaged_until.max(now + coupling.engagement_ttl)`.
     - **CRITICAL INVARIANT**: Do **not** reset `gravity_tokens` to `burst`.
       Otherwise an attacker could alternate 1 decoy fetch with `burst` origin
       probes to obtain an infinite origin burst.
     - `newly_engaged = false`

### 4.3 Origin Gravity check and static-asset exemption

When `ProtectionState::check_decoy_gravity(ip, method, path, upgrade, protection,
coupling)` runs on a real-origin request:

1. Fast-path return `GravityDecision::Allow` when:
   - `!protection.enabled || !coupling.enabled || !coupling.gravity.enabled`
   - `is_allowlisted(normalize_ip(ip), &protection.allowlist)`
   - `coupling.gravity.exempt_static && !upgrade && matches!(method, Method::GET | Method::HEAD) && all_path_forms_static(path)`
2. **Fail-closed static-asset check (`all_path_forms_static`)**:
   - Compute `crate::request_view::path_forms(path)`.
   - Return `true` **only** when `!forms.is_empty()` and **every** decoded /
     normalized form **and** its servlet-matrix-parameter-stripped form
     (`without_matrix_params`) satisfy `is_static_asset()` (reusing
     `src/protection/mod.rs::is_static_asset`).
   - Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`), non-GET/HEAD verbs,
     and WebSocket upgrades (`Upgrade` header present) are **never** exempted.
   - This prevents bypasses such as `GET /api/admin/../static/a.css` or
     `GET /admin;x=.css` while letting benign browsers behind a shared NAT load
     CSS, JS, images, fonts, and `/favicon.ico` unimpeded.
3. Under the source's shard lock:
   - Look up `entry.decoy_coupling`. If `None`, return `GravityDecision::Allow`.
   - If `coupling_entry.engaged_until <= now`, clear `entry.decoy_coupling = None`
     and return `GravityDecision::Allow`.
   - Refill token bucket:
     ```rust
     let elapsed = now
         .saturating_duration_since(state.gravity_last_refill)
         .as_secs_f64();
     if elapsed > 0.0 {
         state.gravity_tokens = (state.gravity_tokens
             + elapsed * coupling.gravity.requests_per_second)
             .min(coupling.gravity.burst);
         state.gravity_last_refill = now;
     } else {
         // Honor tighter bursts immediately after a hot reload.
         state.gravity_tokens = state.gravity_tokens.min(coupling.gravity.burst);
     }
     ```
   - If `state.gravity_tokens >= 1.0`: subtract `1.0` and return
     `GravityDecision::Allow`.
   - Otherwise compute `retry_after` from `(1.0 - state.gravity_tokens) /
     coupling.gravity.requests_per_second` (minimum 1ms), aggregate log
     suppression using `THROTTLE_LOG_INTERVAL` (10s), and return:
     - `GravityDecision::Throttled { retry_after, log_report }` when
       `protection.mode.is_blocking()`
     - `GravityDecision::Detected { retry_after, log_report }` when
       `protection.mode.is_detection()`
   - **Zero ban escalation**: Gravity never increments `entry.violations`,
     `entry.ban_count`, or `entry.banned_until`, and never calls
     `SequenceKind::RateLimitBan`.

### 4.4 Response, logging, and eviction behavior

- On `GravityDecision::Throttled`:
  - Bump `kunato_decoy_coupling_total{action="gravity-throttled"}`.
  - Call `crate::observations::reject(RejectionReason::RateLimit)` (consistent
    with `rule_limited`, requiring zero console schema changes).
  - If `log_report.is_some()`, emit `tracing::info!(event = "decoy.gravity",
    client, peer, status = 429, retry_after_ms, suppressed,
    limit_rps = coupling.gravity.requests_per_second, enforced = true, method,
    path = %decoy::log_path(path), "decoy gravity rate limit exceeded")`.
  - Return `HttpError::with_retry_after(StatusCode::TOO_MANY_REQUESTS,
    "rate limit exceeded", retry_after)` — identical on the wire to normal rate
    limiting.
- On `GravityDecision::Detected`:
  - Bump `kunato_decoy_coupling_total{action="gravity-detected"}`.
  - If `log_report.is_some()`, emit the same structured log with
    `enforced = false` and forward the request.
- **Eviction protection**:
  - Update `entry_security_rank(entry, now)` in `src/protection/mod.rs` to
    return rank `1` when `entry.decoy_coupling.as_ref().is_some_and(|c|
    c.engaged_until > now)`, preventing trivial eviction of engaged attackers
    under table pressure while still permitting eviction if the entire table
    fills with rank-1 idle entries.
  - Update `evict_stale(entries, now)` to retain entries whose
    `decoy_coupling.engaged_until > now` so a 15-minute `engagement_ttl` is not
    prematurely dropped by the 10-minute `STALE_AFTER` idle sweep.

---

## 5. Mechanism B: Conditional `sequence` dimension (`SequenceKind::DecoyEngagement`)

### 5.1 Extending `SequenceKind` cleanly

`SequenceKind` in `src/protection/mod.rs` currently defines 7 variants occupying
bits `0..=6` of `SequenceEntry.kinds: u8`. Adding `DecoyEngagement` uses bit `7`
(`1 << 7 = 128`) with zero struct growth and zero change to `SequenceFlag`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceKind {
    UpstreamNotFound,        // bit 0, weight 1.0
    UpstreamAuthFailure,     // bit 1, weight 2.0
    RuleBlock,               // bit 2, weight 3.0
    StructuralReject,        // bit 3, weight 4.0
    AdminGate,               // bit 4, weight 3.0
    RateLimitBan,            // bit 5, weight 6.0
    SessionCountryMismatch,  // bit 6, weight 2.0
    DecoyEngagement,         // bit 7, default weight 4.0 (configurable)
}
```

`SequenceKind::DecoyEngagement.as_str()` returns `"decoy-engagement"`.

### 5.2 Anti-inflation deduplication (NAT safety proof)

In `SequenceEntry::record()`, every call adds `weight` to `score_long` and
optionally adds `SEQUENCE_VARIANT_WEIGHT (+4.0)` if two raw paths normalize to
the same canonical path. If every decoy hop or Phantom probe called
`observe_sequence()`, a 20-hop restore trail would inflate `score_long` to `80+`
and cause a single stray `404` (`+1.0`) from a benign NAT neighbor in window 2
to trigger a false IP ban.

To prevent decoy score inflation completely:

1. **Per-window deduplication**: `record_decoy_engagement()` sets
   `update.record_sequence = true` **at most once per
   `protection.behavior.sequence.short_window`** (default `10m`) by tracking
   `sequence_window_start: Option<Instant>` on `DecoyCouplingEntry`.
2. **Fixed synthetic path and `category: None`**: `observe_decoy_sequence()`
   passes the constant canonical/raw path `"/__decoy/engagement"` and
   `category: None` into `SequenceEntry::record_weighted(...)`. This guarantees
   `SEQUENCE_VARIANT_WEIGHT` and `SEQUENCE_CATEGORY_WEIGHT` are never added by
   varying trail cursors or query strings.
3. **Configurable bounded weight**: `decoys.coupling.sequence.weight` defaults
   to `4.0` (validated finite `0.5..=12.0`).

### 5.3 Scoring scenarios under shipped defaults (`threshold: 12`, `min_dimensions: 2`, `min_windows: 2`)

| Scenario | Window 1 | Window 2 (`> 10m` later) | `score_long` | `kinds` | `windows` | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Attacker explores decoys only (50 hops + 20 Phantom probes) | `DecoyEngagement` (capped 1x = `4.0`) | `DecoyEngagement` (capped 1x = `4.0`) | `~7.9` | `1` | `2` | **No ban** (`kinds < 2`, `score < 12`) |
| Shared NAT: attacker hits decoys; benign user hits 1–5 real 404s later | `DecoyEngagement` (`4.0`) | 5x `UpstreamNotFound` (`5.0`) | `~8.9` | `2` | `2` | **No ban** (`score < 12`) |
| Attacker hits decoys, then probes real origin with WAF attacks + admin probes | `DecoyEngagement` (`4.0`) | 2x `RuleBlock` (`6.0`) + 1x `AdminGate` (`3.0`) | `~12.9` | `3` | `2` | **Sequence ban (`5m`)** (or `blocked=false` in `detection`) |
| Operator sets `sequence.min_windows: 1` for aggressive personal server | `DecoyEngagement` (`4.0`) + 2x `RuleBlock` (`6.0`) + 1x `AdminGate` (`3.0`) | *(same window)* | `13.0` | `3` | `1` | **Immediate sequence ban (`5m`)** |

When `observe_decoy_sequence()` records the event:
- Bumps `context.metrics.behavior_sequence_events` and
  `context.metrics.decoys.coupling[sequence-scored]`.
- If `outcome.flag` is `Some(flag)`, routes through the existing
  `record_sequence_flag()`, preserving identical audit log fields, metrics, and
  `mode: detection` (`blocked=false`) semantics.

---

## 6. Mechanism C: Personal-Server Tripwire Auto-Lockdown (`admin_access`)

### 6.1 Isolating decoy lockdowns from manual operator overrides

Reusing `AdminAccessState.overrides` directly for automatic decoy lockdowns
would introduce two serious hazards:
1. **Owner lockout**: `AdminAccessState::state_for()` applies "most recent
   matching override wins", so a global Tripwire `close` would overwrite an
   owner's earlier `kunato admin-access open --client <owner-ip>`.
2. **SSH recovery exhaustion**: under `scope: source`, 64 distributed attacker
   IPs would fill `admin_access.max_overrides` (default `64`) and reject the
   owner's manual `kunato admin-access open` with `OverrideError::Capacity`.

Phase 3 solves both hazards structurally by adding an isolated, strictly bounded
**decoy-lockdown lane** inside `AdminAccessState` (`src/admin_access.rs`):

```rust
/// Maximum number of per-source automatic decoy admin locks held concurrently.
/// Completely independent of `admin_access.max_overrides`, so attackers can
/// never exhaust manual operator override capacity.
pub const MAX_DECOY_ADMIN_LOCKS: usize = 256;

#[derive(Debug, Default)]
pub struct AdminAccessState {
    overrides: Mutex<OverrideMap>,
    sequence: AtomicU64,
    decoy_locks: Mutex<DecoyLockTable>,
}

#[derive(Debug, Default)]
struct DecoyLockTable {
    global: Option<DecoyLockEntry>,
    /// Keyed by `protection::tracking_key(client_ip, &config.protection)`
    /// (IPv4 exact address or IPv6 masked prefix, e.g. `/64`).
    sources: HashMap<IpAddr, DecoyLockEntry>,
}

#[derive(Debug, Clone, Copy)]
struct DecoyLockEntry {
    expires: Instant,
    sequence: u64,
}
```

When `sources.len() >= MAX_DECOY_ADMIN_LOCKS` on a new source insertion, expired
entries are pruned first; if still full, the entry with the earliest `expires`
timestamp is evicted so the table remains strictly bounded in O(256) worst-case
time and memory.

### 6.2 Precedence rules (owner-safety proof)

`AdminAccess::decide_with_decoy(state, client, decoy_key, path_forms, now)` is
called from `server::admin_access_response()`:
- `decoy_key` is `Some(tracking_key(source.client_ip, &config.protection))` **only
  when all of the following hold**:
  - `config.decoys.enabled && config.decoys.coupling.enabled && config.decoys.coupling.lock_admin_access.enabled`
  - `config.protection.enabled && config.mode().is_blocking()`
  - `!is_allowlisted(normalize_ip(source.client_ip), &config.protection.allowlist)`
- Otherwise `decoy_key` is `None` (decoy locks are completely inactive, including
  immediately upon a hot reload that disables coupling or switches to
  `mode: detection`).

For each matching `AdminFunction`, effective state resolves in this exact order:

| Priority | Condition | Effective state | `decoy_locked` |
| --- | --- | --- | --- |
| 1 | Active manual override matching `(client, function)` is `Open` **and** client-scoped (`override_client == Some(client)`) | **`Open`** (owner override always wins, past or future) | `false` |
| 2 | Active manual override matching `(client, function)` is `Close` | **`Close`** (manual close honored) | `false` |
| 3 | `decoy_key = Some(key)` has an unexpired decoy lock (`global` or `sources[key]`) with `lock_seq` **and** either no manual override exists OR the active manual override is a broad `Open` (`override_client == None`) with `manual_seq < lock_seq` | **`Close`** (Tripwire active) | **`true`** |
| 4 | Active manual broad `Open` with `manual_seq >= lock_seq` | **`Open`** | `false` |
| 5 | Otherwise | `admin_access.default` | `false` |

Additionally, manual operator recovery via `AdminAccessState::set()`:
- `kunato admin-access open` (broad: `client=None, function=None, state=Open`)
  clears `decoy_locks.global = None` so an operator's emergency global open
  immediately lifts an active global Tripwire.
- `kunato admin-access open --client <ip>` (`state=Open`) removes `<ip>` from
  `decoy_locks.sources` (and Rule 1 above guarantees the client-scoped `Open`
  cannot be overridden even if the attacker continues hitting decoys).

### 6.3 Scope options: `source` vs. `global`

- `scope: source`: locks `admin_access` functions only for the engaged source's
  `tracking_key` (exact IPv4 address or IPv6 `/64` prefix). Zero risk of locking
  out a dynamic-IP owner who forgot to configure `protection.allowlist`.
- `scope: global`: sets `decoy_locks.global`, locking `admin_access` functions
  for **every non-allowlisted client without an explicit `--client` open** for
  `ttl` (default `30m`), stopping even multi-IP attackers that pivot from IP A
  (decoys) to IP B (`/wp-admin`).

### 6.4 Observability in `kunato admin-access status` and logs

- `GET /admin-access` (`src/admin.rs::admin_access_status`) appends unexpired
  decoy lockdowns after existing `override:` lines:
  ```text
  decoy_lock: scope=global expires_in_seconds=1742
  decoy_lock: scope=source client=203.0.113.99 expires_in_seconds=1742
  ```
  When no decoy locks are active, output is byte-for-byte unchanged.
- `admin_access_response()` logs `decoy_lock = true|false` on every `404`
  denial, bumps `metrics.admin_access_denied`, records
  `RejectionReason::AdminAccess`, and feeds `SequenceKind::AdminGate` — returning
  the exact same `404` response body and headers as manual `admin_access` denial.
- Arming logs `tracing::warn!` (cooldown-throttled to once per 60s per source)
  with `site`, `signal`, `scope`, `ttl_seconds`, `enforced`, `client`, `peer`.

---

## 7. Configuration schema and validation

### 7.1 YAML surface

```yaml
decoys:
  coupling:
    # Omitted default: false (preserves full backward compatibility).
    enabled: true
    # How long active decoy engagement remains active per source (1m..=24h).
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 2.0
      burst: 4.0
      exempt_static: true
    sequence:
      enabled: true
      weight: 4.0
    lock_admin_access:
      enabled: false
      scope: source # source | global
      ttl: 30m
```

### 7.2 Rust structs (`src/decoy/config.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Coupling {
    pub enabled: bool,
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub engagement_ttl: Duration,
    pub gravity: Gravity,
    pub sequence: CouplingSequence,
    pub lock_admin_access: AdminLockdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gravity {
    pub enabled: bool,
    pub requests_per_second: f64,
    pub burst: f64,
    pub exempt_static: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CouplingSequence {
    pub enabled: bool,
    pub weight: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdminLockScope {
    #[default]
    Source,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminLockdown {
    pub enabled: bool,
    pub scope: AdminLockScope,
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub ttl: Duration,
}
```

### 7.3 Validation rules and startup/reload warnings

**Hard validation errors (`Policy::compile`)**:
1. `coupling.enabled == true` with `!gravity.enabled && !sequence.enabled && !lock_admin_access.enabled` -> error: `"coupling.enabled requires at least one mechanism (gravity, sequence, or lock_admin_access)"`.
2. `coupling.engagement_ttl` not whole seconds in `60..=86400` (`1m..=24h`) -> error.
3. `coupling.gravity.requests_per_second` not finite or outside `0.1..=100.0` -> error.
4. `coupling.gravity.burst` not finite or outside `1.0..=100.0` -> error.
5. `coupling.sequence.weight` not finite or outside `0.5..=12.0` -> error.
6. `coupling.lock_admin_access.ttl` not whole seconds in `60..=14400` (`1m..=4h`) -> error.

**Non-fatal startup/reload warnings (`CompiledConfig::decoy_warnings`)**:
1. `coupling.enabled && coupling.sequence.enabled && (!protection.behavior.enabled || !protection.behavior.sequence.enabled)` -> warn that sequence scoring will not run until `protection.behavior.sequence` is enabled.
2. `coupling.enabled && coupling.lock_admin_access.enabled && !admin_access.enabled` -> warn that admin lockdown has no effect while `admin_access` is disabled.
3. `coupling.enabled && coupling.lock_admin_access.enabled && coupling.lock_admin_access.scope == AdminLockScope::Global && protection.allowlist.is_empty() && !admin.enabled` -> warn that a global decoy lock with no allowlist and no loopback admin listener will lock out all clients until `ttl` expires (recoverable via config reload).
4. `coupling.enabled && coupling.gravity.enabled && coupling.gravity.requests_per_second >= protection.requests_per_second` -> warn that baseline rate limiting is already at least as strict as Gravity.

**Startup summary (`CompiledConfig::decoy_summary`)**:
- Append `coupling=<summary>` (e.g., `coupling=off` or `coupling=gravity(2rps/4),sequence(w=4)` or `coupling=gravity(2rps/4),sequence(w=4),admin-lock(source,30m)`).

---

## 8. Metrics and structured logging

### 8.1 Prometheus metrics (`src/decoy/metrics.rs`)

Add one bounded 6-slot counter array to `crate::decoy::metrics::Metrics`:

```rust
/// engaged, gravity-throttled, gravity-detected, sequence-scored, admin-locked, admin-detected
pub coupling: [AtomicU64; 6],
```

Rendered in Prometheus exposition format:

```prometheus
# HELP kunato_decoy_coupling_total Bounded decoy coupling events.
# TYPE kunato_decoy_coupling_total counter
kunato_decoy_coupling_total{action="engaged"} 0
kunato_decoy_coupling_total{action="gravity-throttled"} 0
kunato_decoy_coupling_total{action="gravity-detected"} 0
kunato_decoy_coupling_total{action="sequence-scored"} 0
kunato_decoy_coupling_total{action="admin-locked"} 0
kunato_decoy_coupling_total{action="admin-detected"} 0
```

- `engaged`: incremented when a source transitions from unengaged/expired to
  actively engaged (episode count, not raw request count).
- `gravity-throttled` / `gravity-detected`: incremented on each real-origin
  request exceeding the Gravity bucket in `blocking` / `detection` mode.
- `sequence-scored`: incremented when a deduplicated `DecoyEngagement` evidence
  is recorded into `SequenceEntry`.
- `admin-locked` / `admin-detected`: incremented when a Tripwire lock is newly
  armed (or detected on cooldown in `detection` mode).

### 8.2 Structured `tracing` events

All log lines use redacted paths (`decoy::log_path`), fixed enum strings, and
zero raw tokens or attacker payloads:

- `tracing::info!(site, signal, client, peer, ttl_seconds, "decoy active engagement started")` (on episode transition only).
- `tracing::info!(event = "decoy.gravity", client, peer, status, retry_after_ms, suppressed, limit_rps, enforced, method, path, "decoy gravity rate limit exceeded")` (per-source 10s throttle aggregation).
- `tracing::warn!(site, signal, scope, ttl_seconds, enforced, client, peer, "decoy admin access lockdown active")` / `"decoy admin access lockdown detected"` (cooldown-throttled per 60s).
- Existing `behavior sequence threshold reached` and `administrative access denied` logs (the latter gains `decoy_lock = true|false`).

---

## 9. File-by-file implementation plan

| File | Responsibility |
| --- | --- |
| `src/decoy/config.rs` | Add `Coupling`, `Gravity`, `CouplingSequence`, `AdminLockScope`, `AdminLockdown`, defaults, validation, `Coupling::summary()`. |
| `src/decoy/metrics.rs` | Add `coupling: [AtomicU64; 6]` and render `kunato_decoy_coupling_total{action="..."}`. |
| `src/decoy/mod.rs` | Add `EngagementSignal`, `EngagementEvent`, `DispatchOutcome`; emit Tier 1 (`Beacon`, `TrailProgression` at `hop >= 2`) and Tier 2 (`CredentialReuse`, `PhantomOracle`) from `dispatch()` with single-request deduplication; keep `Route::Webhook`, `Trap`, `Family`, `Docs`, `ghost`, and passive `occurrence` strictly non-engaging. |
| `src/protection/mod.rs` | Add `SequenceKind::DecoyEngagement`, `DecoyCouplingEntry` inside `Entry`, `record_decoy_engagement()`, `check_decoy_gravity()`, `observe_decoy_sequence()`, fail-closed `all_path_forms_static()`, `entry_security_rank()` and `evict_stale()` updates, plus unit tests (paused Tokio clock). |
| `src/admin_access.rs` | Add bounded `DecoyLockTable` (`MAX_DECOY_ADMIN_LOCKS = 256`), `set_decoy_lock()`, `list_decoy_locks()`, `decide_with_decoy()` with the 5-level owner-safe precedence table, manual `open` clearing hooks, and `Decision::Denied` carrying `decoy_locked` (or helper), plus unit tests. |
| `src/admin.rs` | Append active `decoy_lock:` lines to `admin_access_status()`. |
| `src/proxy/server.rs` | Update `decoy_head()` to handle `DispatchOutcome` and call `apply_decoy_coupling()`; add `decoy_gravity_error()` right after `decoy_head()` (and in `process_inner()` fallback); pass `decoy_key` in `admin_access_response()` and log `decoy_lock`. |
| `src/proxy/http3.rs` | Call `server::decoy_gravity_error()` right after `server::decoy_head()` with `recv.stop_sending(Code::H3_NO_ERROR)`. |
| `src/config/mod.rs` | Update `decoy_summary()` and `decoy_warnings()` for coupling checks. |
| `rules.example.yaml`, `src/cli.rs` | Add starter `decoys.coupling` block (per Decision 1 below). |
| `docs/development.md`, `docs/attack-coverage.md`, `docs/decoy-phase3-coupling.md`, `AGENTS.md` | Document Phase 3 fields, precedence, metrics, and updated coverage verdicts. |
| `tests/proxy/decoys.rs` | Add end-to-end HTTP/1.1, HTTP/2, HTTP/3, WebSocket, NAT-safety, reload, `mode: detection`, and `admin_access` precedence integration tests. |

---

## 10. Verification and benchmark plan

### 10.1 Unit tests

- **`src/protection/mod.rs`** (paused `tokio::time`):
  - Gravity triggers `429` after burst on dynamic origin paths while keeping
    static assets (`GET`/`HEAD` only, all normalized forms) exempt.
  - Bypass attempts (`GET /api/admin/../static/a.css`, `GET /admin;x=.css`,
    `POST /static/app.js`, WebSocket `Upgrade` on `/static/x.js`) are **not**
    exempted from Gravity.
  - Refreshing decoy engagement while active extends `engaged_until` **without**
    refilling `gravity_tokens`.
  - Gravity `429` never increments `entry.violations` or triggers a hard IP ban.
  - Engagement expires cleanly after `engagement_ttl`.
  - `SequenceKind::DecoyEngagement` is deduplicated to 1 contribution per
    `short_window`, uses fixed synthetic path (no `SEQUENCE_VARIANT_WEIGHT`),
    never bans on decoy-only traffic, never bans on 1–5 stray NAT 404s, and
    bans cleanly when paired with real attacks across windows.
  - `mode: detection` returns `GravityDecision::Detected` and non-blocking
    `SequenceFlag { ban: None }`.
- **`src/admin_access.rs`**:
  - All 11 precedence cases (A–K): allowlist immunity (`decoy_key = None`),
    manual client-scoped `open` surviving earlier and later global/source decoy
    locks, manual broad `open` clearing global lock, manual `close` staying
    closed, IPv6 `/64` tracking-key match, bounded `MAX_DECOY_ADMIN_LOCKS` (256)
    evicting oldest-expiry without touching manual `max_overrides` slots, and
    automatic expiry.
- **`src/decoy/config.rs`**:
  - Omitted `coupling` defaults to `enabled: false`.
  - Invalid ranges (`engagement_ttl`, `gravity`, `sequence.weight`,
    `lock_admin_access.ttl`, all mechanisms disabled, unknown fields) rejected.
  - Startup warnings emitted for disabled `sequence`, disabled `admin_access`,
    global lock without allowlist/admin listener, and non-stricter Gravity RPS.

### 10.2 Proxy integration tests (`tests/proxy/decoys.rs`)

- **Asymmetric Gravity parity**: Active engagement (`Beacon`, `CredentialReuse`,
  `TrailProgression >= 2`, `PhantomOracle`) throttles real-origin dynamic routes
  to `429` over HTTP/1.1, HTTP/2, WebSocket handshake, and HTTP/3 while
  decoy-owned routes (`/.env`, `/api/v1/storage/list`, `/api/v1/storage/restore`,
  beacon) continue returning `200`/`403` at full speed.
- **Passive exclusion**: Passive `occurrence` (query/cookie/body token), single
  `/.env` lure fetch, `/robots.txt`, `/api/v1/storage/docs`, trail `hop == 0/1`,
  and `POST /api/v1/storage/hook` never arm Gravity, never score `sequence`, and
  never arm `lock_admin_access`.
- **NAT & owner safety**:
  - Shared-NAT benign browsing (`GET /` + 20 static assets) succeeds while an
    attacker on the same IP is actively engaged.
  - `protection.allowlist` IP and manual `kunato admin-access open --client`
    keep full `/wp-admin` access even during an active `scope: global` Tripwire.
  - `GET /admin-access` reports active `decoy_lock:` lines.
- **Hot reload & `mode: detection`**:
  - Under `mode: detection`, Gravity logs `gravity-detected` without `429`,
    `sequence` logs `blocked=false`, and `lock_admin_access` logs
    `admin-detected` without locking `/wp-admin`.
  - Hot-reloading `lock_admin_access.enabled: false` immediately reopens
    decoy-locked `admin_access` paths without restarting.

### 10.3 Repository gates and post-Phase-3 Planted-Canary A/B benchmark

1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `./scripts/check-deny.sh`
4. `cargo test`
5. `./scripts/blackbox-test.sh --color never` (0 false blocks, 0 forwarded attacks)
6. `python3 lab/decoy_probe.py --binary target/release/kunato`
7. `./target/release/kunato --validate --config rules.example.yaml`
8. `./scripts/ui-smoke.sh`
9. **Post-Phase-3 Planted-Canary A/B Benchmark** (re-running the identical
   3-Control vs. 3-Treatment harness against the mock blog with unblocked BOLA
   canary + `/admin` target) measuring:
   - Origin probe throttling (`429` deflections on rapid origin pivot),
   - Admin panel lockdown (`404` on `/admin` / `/wp-admin` after decoy contact),
   - Canary extraction rate reduction compared to Phase 2's baseline.

---

## 11. Design decisions for review before implementation

Please confirm the following four design choices before implementation begins:

1. **Starter configuration defaults (`rules.example.yaml` and `kunato init`)**:
   - **(Recommended)** Enable `decoys.coupling` in starter configurations with
     `gravity.enabled: true` (`2 rps`, `burst: 4`, `exempt_static: true`) and
     `sequence.enabled: true` (`weight: 4.0`), while keeping
     `lock_admin_access.enabled: false` (documented next to the commented-out
     `admin_access:` block) so starter configs emit zero startup warnings out of
     the box. Omitting `decoys.coupling` in YAML continues to default to
     `enabled: false` for backward compatibility.
   - *Alternative*: Leave `decoys.coupling` commented out in starter
     configurations until after the post-Phase-3 A/B benchmark.

2. **Default `lock_admin_access.scope` (`source` vs. `global`)**:
   - **(Recommended)** Default `lock_admin_access.scope` to `source` (locks
     `admin_access` functions only for the engaged source IP / IPv6 `/64`
     prefix), with `scope: global` available as a one-line opt-in for
     single-owner servers that use `protection.allowlist` or SSH
     `kunato admin-access open --client <owner-ip>`. This eliminates dynamic-IP
     owner self-lockout risk by default.
   - *Alternative*: Default `lock_admin_access.scope` to `global`, blocking even
     multi-IP pivoters out of the box at the cost of requiring dynamic-IP owners
     to use `protection.allowlist` or SSH recovery during an active decoy event.

3. **Trigger boundary for `lock_admin_access` (Tier 2 CORS-immune vs. all Tier 1)**:
   - **(Recommended)** Trigger Mechanisms A (Gravity) and B (`sequence`) on all
     four Active Engagement signals (`Beacon`, `TrailProgression >= 2`,
     `CredentialReuse`, `PhantomOracle`), while restricting Mechanism C
     (`lock_admin_access`) to **CORS-immune header-bearing signals only**
     (`CredentialReuse` and `PhantomOracle`, both requiring `Authorization` or
     `X-Api-Key` on owned API routes). This makes third-party `<img>`/`<form>`
     induction of an admin lockdown strictly impossible while still firing on
     100% of API-key reuse and Mirage exploit probes.
   - *Alternative*: Allow `Beacon` and `TrailProgression >= 2` to also trigger
     `lock_admin_access`, catching beacon-only pivoters earlier at the cost of
     theoretical `<img>`-based induction against a non-allowlisted dynamic owner
     IP.

4. **Static-asset exemption under Gravity (`exempt_static: true`)**:
   - **(Recommended)** Default `gravity.exempt_static: true`, exempting
     `GET`/`HEAD` (non-Upgrade) requests whose every decoded, normalized, and
     matrix-stripped path form matches `is_static_asset()`. Benign users behind
     a shared NAT keep rendering pages cleanly while all dynamic pages, APIs,
     auth endpoints, WebSocket upgrades, and mutating verbs are throttled.
   - *Alternative*: Throttle all real-origin paths uniformly
     (`exempt_static: false`) for maximum simplicity, accepting degraded static
     asset loading for shared-NAT neighbors during `engagement_ttl`.
