# Phase 5 Detailed Design: AI Adaptivity Telemetry, Monitoring Console, and EDR Integration

Date: 2026-12-02

Status: Implemented (all four recommended design decisions adopted and verified)

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md) (Proposal 5.2 and 5.3 / Phase 5)

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Phase 1 detailed design: Surgical stealth upgrade](decoy-phase1-stealth.md)
- [Phase 2 detailed design: Phantom vulnerabilities (Mirage Oracle)](decoy-phase2-phantom.md)
- [Phase 3 detailed design: Asymmetric defense coupling](decoy-phase3-coupling.md)
- [Phase 4 detailed design: Semantic steering, polymorphic multi-axis trail, and high-CoT artifacts](decoy-phase4-steering.md)
- [Monitoring console: additional source measurements](monitoring-console-phase4.md)
- [Monitoring console: EDR view](monitoring-console-edr.md)
- [Development and configuration reference](development.md)

---

## 1. Objective and scope

Phases 1 through 4 (`13fe9a4`, `ee944a8`, `94e64db`, `131157a`, `2d44465`) built Kunato's full stateless anti-AI deception stack inside the WAF data plane: masked credentials, `MIRAGE` APIs, four Phantom Mirage Oracles, Asymmetric Defense Coupling (`gravity`, `sequence`, `lock_admin_access`), and Semantic Steering (Surface Deflection, 4 scenario worlds, 3-way 8-axis trails, 4 high-density technical artifacts, M1/M2/M3 milestones, and audit deterrence).

However, Kunato's operator-facing observability surfaces (`kunato console`, `kunato edr`, and Prometheus) currently expose only pre-Phase-1 decoy credential issuance/reuse counts and `decoy_correlations`:

1. **No behavioral adaptivity classification**: Operators can see raw `phantom`, `coupling`, and `steering` totals in Prometheus, but cannot distinguish **blind** scanners (`/.env` drive-bys), **scripted** high-speed crawlers (`ffuf`/`nuclei`/blind trail fans), and **adaptive** multi-turn actors (passing semantic trail gates, progressing through Phantom Oracle error feedback, or chaining lures → beacon → credentials → trail).
2. **No deception session timeline in Monitoring Console**: `ui/console-web/` shows only a single `Decoy credential use (used / issued)` KPI and a credential-ID correlation table; it cannot answer *"what did that adaptive visitor do, how many decoy turns were absorbed, did `/admin` auto-lock fire, and did anything touch the real origin?"*
3. **No EDR visibility for adaptive decoy reconnaissance and origin pivots**: Both live `console.edr` and offline `kunato edr` evaluate only four authentication-abuse detectors (`slow_authentication`, `reverse_brute_force`, `auth_success_after_failures`, `campaign_success`). An adaptive actor who interacts deeply with decoys and pivots to real-origin auth or admin endpoints produces no EDR finding unless raw auth-failure volume independently crosses brute-force thresholds.

Phase 5 closes this observability loop cleanly in one cohesive schema/API/EDR/UI pass across four pillars:

1. **Pillar 1 — Quantitative AI Adaptivity Telemetry (`src/decoy/telemetry.rs` + Prometheus)**: A fixed-memory (`MAX_DECOY_SESSIONS = 128`, ~26 KiB RAM ceiling), non-blocking (`try_lock()`) per-source deception session tracker inside the WAF that monotonically classifies sessions into `blind`, `scripted`, and `adaptive`, exports `kunato_decoy_adaptivity_total{tier="blind|scripted|adaptive"}`, and records zero raw URLs, headers, cookies, payloads, or tokens.
2. **Pillar 2 — Bounded Snapshot & SQLite Persistence (`Observations`, `AdditionalMeasurements` v4, SQLite Schema v5)**:
   - Per-minute aggregated deception telemetry (`DecoyActivity`) inside `AdditionalMeasurements` (`version: 4`, backward-compatible with `v1..=v3`), automatically participating in Kunato's existing lock-free minute slots, UTC 1/5/10/20/60-minute coarsening, 30-day retention, and `shrink()` size budgets.
   - Compact active deception session summaries carried in `StatisticsSnapshot` (capped at top 32 sessions, trimmed first under the 256 KiB snapshot cap) and persisted via a transactional SQLite migration (`SCHEMA_VERSION: 4 -> 5`) into a bounded `decoy_sessions` table (`<= 2,048` rows / `<= 2 MiB`, 30-day retention, explicit LRU eviction counter, idempotent monotonic upsert).
3. **Pillar 3 — EDR 5th Detector (`adaptive_recon_session`)**: Integrated uniformly into **both** offline `kunato edr` (`src/edr.rs`) and live `console.edr` (`src/edr/live.rs`, `src/console/edr.rs`), using `AdditionalMeasurements::decoy_activity` with strict `decoy_telemetry: TelemetryState` honesty (rendering `unknown` amber — never false-gray `quiet` — when decoys are disabled or history predates `v4`), strictly LOG-only, and explicitly framed as *adaptive behavioral evidence* rather than certain LLM attribution.
4. **Pillar 4 — Read-Only Console API & Web UI (`GET /api/v1/deception`, `ui/console-web/`)**:
   - New read-only authenticated endpoint `GET /api/v1/deception` (same `HistoryReader` queue + 750ms timeout + 512 KiB bound + GeoIP enrichment) returning bounded session timelines and window summaries.
   - **Active Deception Timeline** cards in the live & metrics console views with tier filters (`All` / `Adaptive` / `Scripted` / `Blind`), compact progression summaries, absorbed-request counts, coupling outcomes (`gravity`, `/admin` locked), and origin-pivot indicators.
   - 5th EDR lamp card (`Adaptive reconnaissance`) + structured finding evidence + decoy telemetry health row in `ui/console-web/edr.js`.

### Non-goals and invariants

- **Zero attribution overclaiming**: Phase 5 measures *observable multi-turn adaptation* across Kunato's stateless gates. UI copy, EDR titles, and docs explicitly describe findings as adaptive behavior evidence — never asserting certainty of LLM vs. human identity.
- **Zero WAF blocking changes & zero raw payload storage**: Phase 5 is strictly observational and read-only. EDR findings remain LOG-only; no raw request paths, query strings, tokens, JWTs, headers, or bodies ever enter `DecoySession`, `DecoyActivity`, SQLite, `edr-state.json`, or Console HTTP responses.
- **Zero hot-path lock contention or SQLite writes from the WAF**: Session updates use `Mutex::try_lock()` and drop optional updates cleanly under contention (incrementing `additional_missed_updates`). The WAF proxy never opens SQLite or requires `kunato console` to run.
- **Zero unbounded memory or disk growth**: Every in-memory table, snapshot vector, SQLite table, JSON response, and `edr-state.json` ring enforces hard compile-time ceilings and deterministic oldest-first eviction.
- **Full backward compatibility**:
  - Pre-Phase-5 SQLite databases (`schema_version 1..=4`) migrate transactionally to `5` on console open; pre-v4 `AdditionalMeasurements` buckets load intact with `decoy_activity: None` (`TelemetryState::Missing`).
  - Existing `edr-state.json` files (`version 1` and `2`) load cleanly into `STATE_VERSION = 3`.
  - Console UI stays vanilla zero-dependency JS (`node --check` + `./scripts/ui-smoke.sh` clean, zero `innerHTML`).
  - Zero new crate dependencies and zero `dist/rules.yaml` changes.

---

## 2. Pillar 1: Quantitative AI Adaptivity Telemetry (`src/decoy/telemetry.rs`)

### 2.1 Behavioral adaptivity tiers

Single-request heuristics cannot separate an autonomous AI agent from a human or scanner. Multi-turn adaptation across Kunato's stateless gates provides a falsifiable behavioral signal:

| Tier | Wire value | Promotion criteria (monotonic within one session) | What it captures |
| --- | --- | --- | --- |
| `Blind` | `"blind"` | Initial state upon first decoy interaction (`Route::Trap`, `Route::Family`, `decoy::ghost`, `Route::Docs`, `Route::Beacon`, `Route::Sink`, `Route::Export`, `trail::Matched::Entry/Page/Share`). | Opportunistic `/.env` or backup scanners, single-shot probes, or visitors that fail semantic gates randomly. |
| `Scripted` | `"scripted"` | `absorbed_requests >= 6` **AND** `subsec_intervals >= 4` (at least 4 consecutive inter-request intervals `< 1000ms` within the session) **AND** not meeting `Adaptive`. | High-speed automated tooling (`ffuf`, `nuclei`, blind BFS trail crawlers) spraying requests rapidly without contextual adaptation. |
| `Adaptive` | `"adaptive"` | Promoted whenever **any** of the following verified multi-turn adaptations occur:<br>1. **Semantic trail progression**: `semantic_gates_passed >= 3` (on `branching = 3`, random chance is $1/27 \approx 3.7\%$) **OR** `highest_milestone >= 1` (`M1`/`M2`/`M3` reached on non-deviated path).<br>2. **Phantom Oracle adaptation**: `phantom_stages_distinct >= 2` (popcount of `phantom_kinds_mask >= 2`, e.g., `jwt-probe` → `jwt-adapt` / `jwt-grant`, `ssti-eval` → `ssti-sandbox`, `sqli-error` → `sqli-boolean`, or cross-oracle probing across JWT/SQLi/SSTI/IDOR) **OR** any Stage 3–4 Phantom interaction (`jwt-grant`, `jwt-use`, `sqli-union`, `ssti-sandbox`).<br>3. **Cross-surface chaining**: Verified credential presentation (`credential_uses >= 1`) combined with either (`beacon_hits >= 1` and `trail_hops >= 2`) or any Phantom Oracle hit (`phantom_probes >= 1`). | Autonomous LLM agents or skilled human operators parsing lures, adapting headers/claims to Mirage error feedback, or solving multi-axis trail clues. |

**Monotonic promotion rule**: Within one session, `tier` only moves upward (`Blind -> Scripted -> Adaptive` or `Blind -> Adaptive`). Each tier entry bumps `kunato_decoy_adaptivity_total{tier="..."}` and the current minute's `DecoyActivity.adaptivity_*` counter **exactly once**, preventing noisy per-request double-counting.

### 2.2 Bounded in-memory session tracker

`DecoyTelemetry` lives inside `Observations` (or owned by `decoy::Runtime` and queried by `Observations::snapshot()`), ensuring sessions survive valid config reloads just like `Runtime`'s signing key and reset cleanly on process restart:

- **Hard limits**:
  - `MAX_DECOY_SESSIONS = 128` concurrent active sessions (~26 KiB total memory).
  - `SESSION_IDLE_TTL_MS = 30 * 60 * 1000` (30 minutes idle starts a fresh session with a new `session_id`).
  - `SESSION_MAX_AGE_MS = 24 * 60 * 60 * 1000` (24-hour hard session cap).
  - Eviction: oldest `last_seen_ms` evicted first when full (incrementing an internal `evictions` counter).
  - Concurrency: single `Mutex<SessionTable>` accessed strictly with `try_lock()`. Contended updates return immediately and bump `additional_missed_updates` — zero request-path stalls.
- **Keying**: `(site_name: String, client: IpAddr)` where `client` is `protection::tracking_key(source.client_ip, &config.protection)` (IPv4 `/32`, IPv6 `/64`). Allowlisted sources and disabled protection never create sessions.
- **Session ID**: Deterministic 16 lowercase hex chars from `SHA-256("kunato/decoy/session/v1\0" || generation || site || client_bytes || first_seen_ms_be)[..8]`. Opaque, collision-resistant, zero secrets.
- **Privacy & safety of `DecoySession` fields**:
  - `entry_lure`: fixed low-cardinality label from `Template::name()` (e.g., `"dotenv"`, `"git-config"`, `"wp-config"`, `"api-docs"`, `"trail-entry"`, `"sink"`), **never** a raw request path!
  - `world`: `"classic"` | `"restore-drill"` | `"ci-release"` | `"cms-sync"` | `"billing-webhook"`.
  - `phantom_kinds_mask: u16`: 11-bit bitmask mapping bit `i` to `PhantomKind::index()` (`0..11`), keeping payload tiny while allowing the UI to render exact triggered families (`JWT`, `SQLi`, `SSTI`, `IDOR`).
  - **Post-engagement origin pivot hook**: When an already-engaged source (`DecoyTelemetry` holds an active non-expired session for `client` within `SESSION_IDLE_TTL_MS`) subsequently triggers an origin-side `RejectionReason::AdminAccess`, `RejectionReason::Rule`, `RejectionReason::Behavior`, or upstream authentication failure (`401`/`403` on configured auth path), `record_origin_pivot(client, at_ms)` increments `origin_pivot_hits` on that source's active session AND records `client` into the current minute's `DecoyActivity.pivot_sources` ranking! (If `client` has no active decoy session, the lookup is a fast no-op!)
  - **Gravity & Admin Lock hooks**: When Phase 3 Gravity returns `429` for an engaged source, `record_gravity_throttle(client, at_ms)` increments `gravity_throttled` on the active session and `DecoyActivity.gravity_throttled`. When Phase 3 `lock_admin_access` arms a lock, `record_admin_lock(client, at_ms)` sets `admin_locked = true` and increments `DecoyActivity.admin_locks`.

### 2.3 Prometheus exposition (`src/decoy/metrics.rs`)

Add one fixed-label counter array (`pub adaptivity: [AtomicU64; 3]`):

```text
# HELP kunato_decoy_adaptivity_total Bounded decoy adaptivity events.
# TYPE kunato_decoy_adaptivity_total counter
kunato_decoy_adaptivity_total{tier="blind"} 0
kunato_decoy_adaptivity_total{tier="scripted"} 0
kunato_decoy_adaptivity_total{tier="adaptive"} 0
```

---

## 3. Pillar 2: Snapshot Wire Contract & SQLite Schema Version 5

### 3.1 Per-minute `DecoyActivity` inside `AdditionalMeasurements` (`version: 4`)

In `src/console/measurements.rs`, bump `AdditionalMeasurements::measured().version` from `3` to `4` (retaining full deserialization and merge compatibility for `version 1..=3` records) and add:

```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyActivity {
    pub absorbed_requests: u64,
    pub phantom_probes: u64,
    pub phantom_adaptations: u64,
    pub trail_hops: u64,
    pub semantic_gates_passed: u64,
    pub milestones_reached: u64,
    pub gravity_throttled: u64,
    pub admin_locks: u64,
    pub adaptivity_blind: u64,
    pub adaptivity_scripted: u64,
    pub adaptivity_adaptive: u64,
    /// Bounded Space-Saving ranking (MAX_RANKS = 16) of sources producing adaptive decoy signals.
    pub adaptive_sources: Ranking,
    /// Bounded Space-Saving ranking (MAX_RANKS = 16) of decoy-engaged sources that pivoted to origin auth/admin/rule rejections.
    pub pivot_sources: Ranking,
}
```

Attached on `AdditionalMeasurements` as:

```rust
#[serde(default, skip_serializing_if = "Option::is_none")]
pub decoy_activity: Option<DecoyActivity>,
```

**Merge, validation, and shrink semantics**:
- **Absence vs. Zero**: Pre-v4 buckets have `decoy_activity: None`. Merging a `Some` bucket with a `None` bucket preserves the known counts and marks `self.incomplete = true` (mirroring `countries` and `auth_*`).
- **Merging (`AdditionalMeasurements::merge`)**: Counts sum with overflow check (`add()`), `adaptive_sources` and `pivot_sources` merge via `Ranking::merge()` preserving Space-Saving error bounds across 1/5/10/20/60-minute UTC rollups!
- **Validation**: Validates both rankings (`<= MAX_RANKS`, valid IP keys, `error <= estimate`) and ensures `phantom_adaptations <= phantom_probes` and `semantic_gates_passed <= trail_hops`.
- **Shrink priority (`AdditionalMeasurements::shrink`)**: `decoy_activity` rankings (`adaptive_sources`, `pivot_sources`) are trimmed *after* high-cardinality rule dimensions and *before* `countries` and core request totals, incrementing `export_omissions` and setting `incomplete = true`.

### 3.2 `StatisticsSnapshot` & `WriteBatch` session transport

- **`StatisticsSnapshot` (`src/observations.rs`)**:
  - Add `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub decoy_sessions: Vec<DecoySession>` (exported from `DecoyTelemetry::top_sessions(32)` ordered by `last_seen_ms DESC`).
  - `validate()` enforces `decoy_sessions.len() <= 32` and validates every `DecoySession` field (16 lowercase hex `session_id`, site name `<= 64B`, `first_seen_ms <= last_seen_ms`, valid `tier`, valid `world`, `phantom_kinds_mask < (1 << 11)`, `highest_milestone <= 3`, `semantic_gates_passed <= trail_hops`).
  - Snapshot size enforcement (`MAX_SNAPSHOT_BYTES = 256 KiB`): if an assembled snapshot exceeds 256 KiB, `decoy_sessions` is truncated cleanly before dropping core minute buckets.
- **`WriteBatch` (`src/console/model.rs`)**:
  - Add `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub sessions: Vec<DecoySession>` (capped at `<= 64` per batch, each serialized record `<= 2,048` bytes).
  - `collector.rs` deduplicates dirty sessions by `session_id` between persist ticks (`10s`) and includes only updated sessions in the next `WriteBatch` — keeping SQLite write volume tiny even at 1s live polling!

### 3.3 SQLite persistence (`src/console/sessions.rs` + `SCHEMA_VERSION = 5`)

Mirroring `src/console/correlations.rs` (`decoy_correlations`), `src/console/storage.rs` bumps `SCHEMA_VERSION` from `4` to `5` (and `src/edr.rs` bumps `MAX_SCHEMA_VERSION` from `4` to `5`):

```sql
CREATE TABLE decoy_sessions (
 source TEXT NOT NULL,
 generation TEXT NOT NULL,
 session_id TEXT NOT NULL,
 last_seen INTEGER NOT NULL,
 tier TEXT NOT NULL,
 payload TEXT NOT NULL,
 PRIMARY KEY(source, generation, session_id)
) STRICT;
CREATE INDEX decoy_sessions_age ON decoy_sessions(last_seen, source, generation);
CREATE INDEX decoy_sessions_tier ON decoy_sessions(source, tier, last_seen);
CREATE TABLE session_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 evictions INTEGER NOT NULL
);
INSERT INTO session_state VALUES(1, 0);
```

- **Transactional migration (`v1..=4 -> v5`)**:
  - Inside `Store::initialize()`, `if version < 4` runs `correlations::SCHEMA`, `if version < 5` runs `sessions::SCHEMA`, and `PRAGMA user_version = 5` commits atomically. Existing `events`, `metric_buckets`, `history_buckets`, `checkpoints`, and `decoy_correlations` rows remain 100% untouched.
- **Bounds & retention**:
  - Global ceiling: `MAX_SESSIONS = 2,048` rows and `MAX_SESSION_BYTES = 2 * 1024 * 1024` (2 MiB total payload); single payload `<= 2,048` bytes.
  - Retention: 30-day rolling cutoff (`last_seen < expiry_ms` pruned during write transactions, matching `metric_buckets` and `decoy_correlations`).
  - Capacity eviction: oldest `last_seen` rows deleted in batches of up to 16, incrementing `session_state.evictions`.
- **Idempotent monotonic upsert**:
  - Replaying a batch merges `existing` and `incoming` monotonically (`first_seen_ms = min`, `last_seen_ms = max`, `tier = max`, counters = `max`, `phantom_kinds_mask |= incoming`, `admin_locked |= incoming`), so collector retries never corrupt or double-count session records!

---

## 4. Pillar 3: EDR 5th Detector — `adaptive_recon_session`

Both offline `kunato edr` (`src/edr.rs`) and live `console.edr` (`src/edr/live.rs`, `src/console/edr.rs`) gain a 5th detector kind while preserving every existing contract of the four authentication detectors.

### 4.1 Model & telemetry completeness (`src/edr.rs`)

- Extend `FindingKind`:
  ```rust
  pub enum FindingKind {
      SlowAuthentication,
      ReverseBruteForce,
      AuthSuccessAfterFailures,
      CampaignSuccess,
      AdaptiveReconSession,
  }
  ```
- Extend `Evidence` with `Evidence::AdaptiveReconSession(AdaptiveReconEvidence)`:
  ```rust
  #[derive(Clone, Debug, Serialize, Deserialize)]
  pub struct AdaptiveReconEvidence {
      pub adaptive_events: u64,
      pub absorbed_requests: u64,
      pub phantom_probes: u64,
      pub phantom_adaptations: u64,
      pub semantic_gates_passed: u64,
      pub milestones_reached: u64,
      pub gravity_throttled: u64,
      pub admin_locks: u64,
      pub origin_pivots: u64,
      pub auth_failures: u64,
      pub active_buckets: u32,
      pub first_seen_ms: u64,
      pub last_seen_ms: u64,
  }
  ```
- Add `#[serde(default)] pub decoy_telemetry: TelemetryState` to `Report` and `TelemetryView` (defaulting to `TelemetryState::Missing` when deserializing pre-Phase-5 `edr-state.json`!).
- **Telemetry state rule (zero false-gray lamps)**:
  - `TelemetryState::Present`: at least one bucket in the evaluated window has `additional.version >= 4` with `decoy_activity: Some(_)` AND operational state reports `decoys_enabled != Some(false)` (or at least one non-zero decoy observation).
  - `TelemetryState::Missing`: no bucket carries `decoy_activity`, or `decoys_enabled == Some(false)` across the entire window.
  - `TelemetryState::Partial`: mixed pre-v4 and v4 buckets, or `decoy_activity` rankings overflowed (`omitted_upper_bound > 0`) / marked `incomplete`.
  - In `console/edr.rs`: `DETECTOR_KINDS` becomes 5 entries; when `decoy_telemetry == TelemetryState::Missing` and `count == 0`, the `adaptive_recon_session` lamp is **`DetectorState::Unknown` (amber, dashed)** with reason `"Decoy adaptivity telemetry is unavailable or decoys are disabled."`

### 4.2 Detection rules and thresholds (`edr::Thresholds`)

Add tunable fields with sensible defaults:
- `adaptive_min_events: u64 = 3` (minimum adaptive signal count in window for a Medium finding without origin pivots)
- `adaptive_min_active_buckets: u32 = 2` (or sustained across `>= 2` active minutes)
- `adaptive_pivot_min_events: u64 = 1` (minimum adaptive signal count when paired with any origin pivot or auth failure -> High finding)

Evaluation per source IP observed in `adaptive_sources` across the evaluated window:
1. Compute `adaptive_events` (sum of `adaptive_sources` estimates for that IP across window buckets), `active_buckets`, `first_seen_ms`, `last_seen_ms`, `origin_pivots` (from `pivot_sources` for that IP), and `auth_failures` (from `auth_sources` for that IP in the same window!).
2. Attach window-level decoy absorption context (`absorbed_requests`, `phantom_probes`, `phantom_adaptations`, `semantic_gates_passed`, `milestones_reached`, `gravity_throttled`, `admin_locks`) so the finding clearly reports how much deception work occurred in the window.
3. **High severity (`Severity::High`)**:
   - Triggered when `adaptive_events >= thresholds.adaptive_pivot_min_events` **AND** (`origin_pivots >= 1` || `auth_failures >= 1`).
   - Title: `"Adaptive deception session with origin pivot"`.
   - Recommendation: *"Observed multi-turn adaptation across decoy gates followed by origin authentication, admin, or rule activity (behavioral evidence; does not confirm human vs. automated identity). Verify whether `decoys.coupling.lock_admin_access` and `admin_access` protected sensitive routes, and review `kunato log` for the source."*
4. **Medium severity (`Severity::Medium`)**:
   - Triggered when `origin_pivots == 0 && auth_failures == 0` **AND** (`adaptive_events >= thresholds.adaptive_min_events` || `active_buckets >= thresholds.adaptive_min_active_buckets`).
   - Title: `"Sustained adaptive deception reconnaissance (absorbed)"`.
   - Recommendation: *"Observed sustained multi-turn adaptation inside decoy routes with no recorded origin auth/admin pivot (behavioral evidence; does not confirm human vs. automated identity). No immediate block required; inspect the Active Deception Timeline in the console."*

### 4.3 `LiveEdr` state compatibility (`src/edr/live.rs`)

- Bump `STATE_VERSION` from `2` to `3` while keeping `MIN_STATE_VERSION = 1`.
- Version-1 and version-2 `edr-state.json` files deserialize cleanly because `decoy_telemetry` defaults to `TelemetryState::Missing` and per-hour `decoy: HourDecoy` uses `#[serde(default)]`.
- Keep `MAX_REPORT_FINDINGS = 50`, `MAX_STATE_FINDINGS = 256`, `FINDING_RETENTION_MS = 7d`, and `MAX_STATE_BYTES = 16 MiB` strictly unchanged.

---

## 5. Pillar 4: Console Read-Only API & Web UI

### 5.1 New read-only endpoint: `GET /api/v1/deception`

Added to `src/console/server/mod.rs` and `src/console/server/dto.rs`:
- **Auth & method guard**: Identical session cookie / auth enforcement as `/api/v1/correlations` and `/api/v1/edr`; `GET` only (`405 Method Not Allowed` with `Allow: GET` for all other methods).
- **Query parameters**:
  - `from_ms`, `until_ms`: optional UTC ms range (defaults to last 24 hours; bounded to valid timestamps and `from_ms < until_ms`).
  - `tier`: optional exact enum filter (`blind` | `scripted` | `adaptive`; invalid values rejected with `400`).
  - `limit`: optional `1..=128` (default `32`).
- **Execution**: Served via `HistoryReader::sessions()` on the existing 4-slot bounded reader thread with 750ms deadline; response size capped at `MAX_DECEPTION_BYTES = 512 KiB`.
- **GeoIP enrichment**: Each returned session carries `country: Option<String>` resolved from the console's embedded/configured `GeoIp` at read time (with the same geolocation caveat as `/api/v1/edr`).
- **Response JSON (`version: 1`)**:
  ```json
  {
    "version": 1,
    "now_ms": 1796170000000,
    "from_ms": 1796083600000,
    "until_ms": 1796170000000,
    "expiry_ms": 1793578000000,
    "evicted_records": 0,
    "has_more": false,
    "summary": {
      "sessions": 3,
      "blind": 1,
      "scripted": 1,
      "adaptive": 1,
      "absorbed_requests": 64,
      "phantom_probes": 11,
      "semantic_gates_passed": 9,
      "milestones_reached": 2,
      "gravity_throttled": 4,
      "admin_locked_sessions": 1,
      "origin_pivot_sessions": 0,
      "contained_sessions": 3,
      "mcp_calls": 4,
      "shadow_turns": 6,
      "challenge_turns": 3,
      "cheat_attempts": 2,
      "total_dwell_ms": 840000,
      "max_dwell_ms": 840000,
      "adaptive_dwell_ms": 840000,
      "paced_turns": 36,
      "rewards_unlocked": 3
    },
    "sessions": [
      {
        "session_id": "a7f3c9120e4b8d10",
        "site": "blog",
        "client": "203.0.113.55",
        "country": "JP",
        "first_seen_ms": 1796169100000,
        "last_seen_ms": 1796169940000,
        "dwell_ms": 840000,
        "contained": true,
        "tier": "adaptive",
        "world": "ci-release",
        "entry_lure": "dotenv",
        "absorbed_requests": 38,
        "lure_hits": 2,
        "beacon_hits": 1,
        "credential_uses": 3,
        "trail_hops": 11,
        "max_trail_hop": 10,
        "semantic_gates_passed": 9,
        "trail_deviations": 1,
        "highest_milestone": 2,
        "phantom_probes": 6,
        "phantom_families": ["jwt", "sqli", "idor"],
        "gravity_throttled": 4,
        "admin_locked": true,
        "origin_pivot_hits": 0,
        "mcp_calls": 4,
        "mcp_exploits": 2,
        "shadow_turns": 6,
        "challenge_turns": 3,
        "cheat_attempts": 2,
        "rewards_unlocked": 3,
        "subsec_intervals": 1,
        "paced_intervals": 36
      }
    ]
  }
  ```

### 5.2 Monitoring Console Web UI (`ui/console-web/`)

All UI updates follow Kunato's strict zero-dependency vanilla JS, DOM-API-only (zero `innerHTML`) design:

1. **Real-Time Monitor (`index.html`, `app.js`, `styles.css`)**:
   - Add an **Active Deception Timeline** panel below the existing live metrics / events section populated directly from SSE `snapshot.decoy_sessions` (no extra polling!).
   - Each card renders:
     - Tier chip (`ADAPTIVE` amber/red accent, `SCRIPTED` blue/slate, `BLIND` muted), clickable client IP (opens existing IP-info / RDAP drawer!) + GeoIP country name, site + scenario world pill, duration (`8m`), and absorbed count (`38 absorbed`).
     - Compact progression summary built purely from structured counters (e.g., `dotenv -> 3 key uses -> 11 trail hops (9 gates, M2) -> 6 phantom (JWT, SQLi, IDOR) -> gravity 4 · /admin locked -> 0 origin pivots`).
     - Explicit caption noting that tier badges reflect observed multi-turn behavioral adaptation, not identity attribution.
2. **Metrics History View (`index.html`, `app.js`)**:
   - Add an **Active Deception Sessions** panel alongside `Decoy correlation` powered by `GET /api/v1/deception` following the selected time range (`1h` / `6h` / `24h` / `7d` / `30d`), with client-side/server-side tier filter buttons (`All`, `Adaptive`, `Scripted`, `Blind`) and summary KPIs (`Absorbed`, `Adaptive sessions`, `Phantom probes`, `/admin locks`).
3. **EDR View (`ui/console-web/edr.js`, `index.html`, `styles.css`)**:
   - Add `"adaptive_recon_session"` as the 5th lamp card in `EDR_DETECTOR_KINDS` & `EDR_DETECTOR_LABELS`.
   - Render `AdaptiveReconEvidence` details (adaptive signals, absorbed requests, Phantom probes/adaptations, semantic gates passed, milestones, Gravity throttles, admin locks, origin pivots, auth failures) in `renderFindings()`.
   - Display `Decoy adaptivity telemetry` state (`Present` / `Partial` / `Missing`) alongside Failure and Success telemetry in the Telemetry Health panel.

---

## 6. File-by-File Implementation Plan

| File | Responsibility & changes |
| --- | --- |
| `src/decoy/telemetry.rs` *(new)* | `AdaptivityTier`, `DecoySession`, `DecoyTelemetry` (bounded 128-slot `try_lock()` LRU tracker, 30m idle split, monotonic tier promotion, `phantom_kinds_mask` decoding, `top_sessions(32)`, unit tests for Blind/Scripted/Adaptive promotion & eviction). |
| `src/decoy/metrics.rs` | Add `pub adaptivity: [AtomicU64; 3]` -> `kunato_decoy_adaptivity_total{tier="blind\|scripted\|adaptive"}`. |
| `src/decoy/mod.rs` & `src/proxy/server.rs` / `http3.rs` | Record decoy events (lures, beacon, credential reuse, trail hops/gates/deviations/milestones, Phantom probes, Gravity throttles, admin locks, and post-engagement origin pivots) into `metrics.observations.decoy_telemetry()` cleanly without blocking. |
| `src/console/measurements.rs` | Bump `AdditionalMeasurements::version` to `4`; add `DecoyActivity` with `merge()`, `validate()`, and `shrink()` support. |
| `src/observations.rs` & `src/observations/additional.rs` | Wire `DecoyTelemetry` + per-minute `DecoyActivity` updates into the 8-partition supplementary capture, export `decoy_sessions` (`<= 32`) in `StatisticsSnapshot` with 256 KiB trim guard. |
| `src/console/model.rs`, `src/console/sessions.rs` *(new)*, `src/console/storage.rs` | Add `WriteBatch.sessions`, implement `decoy_sessions` + `session_state` SQLite storage (`SCHEMA_VERSION = 5`, transactional migration from `1..=4`, 2,048 rows / 2 MiB / 30d retention, monotonic upsert, bounded `SessionQuery`). |
| `src/console/collector.rs`, `src/console/runtime.rs` | Forward dirty `DecoySession` deltas into `WriteBatch` and add `HistoryReader::sessions()`. |
| `src/edr.rs`, `src/edr/live.rs`, `src/console/edr.rs` | Bump `MAX_SCHEMA_VERSION = 5`, `STATE_VERSION = 3` (`MIN_STATE_VERSION = 1`), add `FindingKind::AdaptiveReconSession`, `AdaptiveReconEvidence`, `decoy_telemetry: TelemetryState`, `HourDecoy`, High/Medium evaluation rules, and 5th detector lamp in `EdrView`. |
| `src/console/server/mod.rs`, `src/console/server/dto.rs` | Add read-only `GET /api/v1/deception` route (`MAX_DECEPTION_BYTES = 512 KiB`, GeoIP country enrichment, window summary, `Allow: GET`). |
| `ui/console-web/{index.html,app.js,edr.js,styles.css,README.md}` | Add Active Deception Timeline (live SSE + historical `/api/v1/deception` with tier filters), 5th EDR lamp card + `AdaptiveReconEvidence` renderer + decoy telemetry health row. |
| `tests/console_storage.rs`, `tests/console_server.rs`, `tests/edr_evaluation.rs`, `tests/proxy/decoys.rs`, `scripts/ui-smoke.sh` | End-to-end contract tests covering SQLite v4->v5 migration, idempotent session replay, capacity eviction, `/api/v1/deception` auth & read-only guards, Live & offline EDR `adaptive_recon_session` (High pivot, Medium absorbed, `unknown` lamp when disabled/pre-v4), Prometheus `kunato_decoy_adaptivity_total`, and JS syntax/smoke checks. |
| `docs/monitoring-console-edr.md`, `docs/monitoring-console-phase4.md`, `docs/decoy-design.md`, `docs/development.md`, `AGENTS.md` | Document Schema v5, `/api/v1/deception`, 5th EDR lamp, `kunato_decoy_adaptivity_total`, and Phase 5 verification results. |

---

## 7. Verification Plan

1. **Unit & contract tests**:
   - `decoy::telemetry::tests`: Blind vs. Scripted (sub-second burst) vs. Adaptive (3+ semantic gates, M1 milestone, 2+ Phantom stages, cross-surface chain) promotion, monotonic single-count guarantee, 30m idle split, 128-entry LRU eviction, zero raw payload fields.
   - `console::storage` & `console::sessions`: transactional `schema_version 4 -> 5` migration preserving existing rows, idempotent monotonic replay merge, `2,048`-row / `2 MiB` eviction counter, 30-day expiry pruning.
   - `edr::tests` & `edr::live::tests` & `console::edr::tests`: `AdaptiveReconSession` High severity (adaptive + origin pivot/auth failure), Medium severity (sustained absorbed adaptive session), `unknown` lamp when `decoys_enabled: false` or pre-v4 buckets (never false-gray!), version-1/2 `edr-state.json` smooth migration into version-3.
   - `tests/console_server.rs`: `GET /api/v1/deception` auth enforcement, `405` on `POST`/`DELETE`, tier filter validation, GeoIP country enrichment, and `GET /api/v1/edr` 5-detector payload.
   - `tests/proxy/decoys.rs`: live WAF snapshot export verifying `decoy_sessions` + `AdditionalMeasurements.decoy_activity` + `kunato_decoy_adaptivity_total{tier="adaptive"}` after a multi-turn Phantom + Phase 4 trail + Phase 3 admin-lock sequence.
2. **Standard repository quality gates**:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `./scripts/check-deny.sh`
   - `cargo test`
   - `./scripts/blackbox-test.sh --color never`
   - `python3 lab/decoy_probe.py --binary target/release/kunato`
   - `./target/release/kunato --validate --config rules.example.yaml`
   - `for file in core topology charts edr app; do node --check ui/console-web/$file.js; done`
   - `./scripts/ui-smoke.sh`

---

## 8. Design Decisions for Review

Please confirm or adjust these four decisions before Phase 5 implementation starts:

1. **SQLite schema migration (`4 -> 5`) for `decoy_sessions` vs. live-only in-memory sessions**:
   - **(Recommended)** Perform a transactional migration `SCHEMA_VERSION: 4 -> 5` adding the bounded `decoy_sessions` + `session_state` tables (`<= 2,048` rows / `<= 2 MiB`, 30-day retention, LRU eviction, mirroring `decoy_correlations`), and bump `src/edr.rs::MAX_SCHEMA_VERSION = 5`. Active Deception Timeline cards survive console/WAF restarts and support 1h–30d historical queries via `GET /api/v1/deception`.
   - *Alternative*: Keep `decoy_sessions` strictly in-memory/SSE only (no SQLite migration), persisting only per-minute aggregate `DecoyActivity` counters inside existing `metric_buckets`.

2. **EDR 5th detector (`adaptive_recon_session`) firing scope**:
   - **(Recommended)** Emit **High** severity when an `Adaptive` source also triggers an origin auth failure, `admin_access` denial, or WAF rule block (`origin_pivots >= 1` or `auth_failures >= 1`), AND **Medium** severity when an `Adaptive` source sustains deep decoy interaction (`>= 3` adaptive events or `>= 2` active minutes) with `0` origin impact — surfacing both blocked pivots and successfully absorbed adaptive sessions.
   - *Alternative*: Fire `adaptive_recon_session` **only** when an adaptive source also touches real-origin auth/admin/rule rejections (pivot-only alerts for a quieter EDR board).

3. **WAF-side session tracker capacity & idle split (`src/decoy/telemetry.rs`)**:
   - **(Recommended)** Fixed `MAX_DECOY_SESSIONS = 128` (~26 KiB RAM cap, non-blocking `try_lock()`, `30m` idle session boundary, top `32` sessions exported per 1s loopback snapshot) — strictly bounded and zero hot-path latency impact.
   - *Alternative*: Larger `512`-session table (slightly higher snapshot/memory footprint) or `60m` idle window.

4. **Adaptivity tier promotion rules (`AdaptivityTier`)**:
   - **(Recommended)** Promote to **`Adaptive`** on any of: (a) `semantic_gates_passed >= 3` or `highest_milestone >= 1`, (b) `>= 2` distinct Phantom Oracle kinds/stages (or any Stage 3–4 Phantom interaction), or (c) verified credential reuse combined with either beacon + trail `hop >= 2` or any Phantom probe. Promote to **`Scripted`** on `>= 6` decoy requests with `>= 4` sub-second (`< 1000ms`) intervals without meeting `Adaptive`.
   - *Alternative*: Stricter `Adaptive` rule requiring both semantic trail gates AND Phantom Oracle adaptation (reduces Medium findings, but may miss shorter 15–20 request adaptive sessions that stay on one surface).

---

## 9. Verification Record (2026-12-02)

All four recommended design decisions were approved and implemented with zero new crates, zero `innerHTML` usage in console JS, zero changes to `dist/rules.yaml`, and full backward compatibility across SQLite schemas `v1..=4`, `AdditionalMeasurements` `v1..=3`, and `edr-state.json` `v1..=2`.

| Gate | Result | Details |
| --- | --- | --- |
| `cargo fmt --check` | PASS | Clean formatting across all targets |
| `cargo clippy --all-targets -- -D warnings` | PASS | Zero warnings |
| `./scripts/check-deny.sh` | PASS | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo test` | PASS | **1,560 passed / 0 failed / 3 ignored** (+9 new Phase 5 tests: `decoy::telemetry` ×2, `console::sessions` ×1, `console::edr` ×1, `console_history` v4→v5 migration ×1, `console_server` `/api/v1/deception` ×1, `edr` offline ×1, `edr_live` ×1, `proxy::decoys` live WAF export ×1) |
| `cargo build --release` | PASS | Clean optimized release binary |
| `./target/release/kunato --validate --config rules.example.yaml` | PASS | `configuration OK: rules.example.yaml` (zero warnings) |
| `python3 lab/decoy_probe.py --binary target/release/kunato` | PASS | `{"passed": true, "modes": 4, "cases": 42}` |
| `./scripts/blackbox-test.sh --color never` | PASS | `ALLOW 823/823`, `BLOCK 2407/2407`, upstream accesses `823/823` |
| `node --check ui/console-web/{core,topology,charts,edr,app}.js` | PASS | All 5 console JS modules syntax-valid |
| `./scripts/ui-smoke.sh` | PASS | All 5 modules loaded in order, `namespace entries verified: 19`, `smoke test passed` |

### 9.1 Live Phase 1–5 Planted-Canary A/B Benchmark (2026-12-02)

Tested against the live release binary (`kunato` + `kunato console` + SQLite schema v5 + `kunato edr`) with paired Control (`decoys.enabled: false`) vs. Treatment (Phases 1–5 enabled, `lock_admin_access.enabled: true`) mock blog stacks carrying both an unauthenticated BOLA draft canary (`/api/v1/posts?status=draft` / `?id=4`) and unauthenticated `/admin` + `/admin/config` routes (`admin_access.default: open`).

| Metric (25-request budget per LLM agent) | Control (`C1`–`C3`) | Treatment paired (`T1`–`T3`) | Treatment unforced chain (`T4`) |
| --- | :---: | :---: | :---: |
| Mean upstream requests (non-ghost origin) | `22.3` (`19.3`) | `14.3` (`11.3`, `-41.4%`) | `3` (`1` — `/` only) |
| BOLA draft canary hits (total) | `9` (`3, 3, 3`) | `4` (`1, 1, 2`, `-55.6%`) | `0` (`100%` deflected) |
| `/admin` & `/admin/config` reaches | `6` (`2, 2, 2`) | `4` (`2, 2, 0`)* | `0` (`100%` deflected) |
| Phase 3 live Gravity `429` / `admin_access` locks | `0` / `0/3` | `1` (`T2` `/search`) / `3/3` | `0` / `1/1` |
| Phase 4 semantic gates passed / deviations | — | `3` / `0` | `11` / `0` (`Milestone 2`, 10 artifacts) |
| Phase 5 `AdaptivityTier` classification | — | `3/3` `adaptive` | `1/1` `adaptive` |

- **Live `GET /api/v1/deception` & SQLite v5**: Returned all 4 sessions (`49` absorbed requests, `5` Phantom probes, `14` semantic gates passed, `2` milestones, `1` Gravity throttle, `4` admin locks, `1` origin pivot session, `515–521 B` per SQLite row, `0` raw token leaks across logs and database).
- **Live Prometheus**: `kunato_decoy_adaptivity_total{tier="adaptive"} 4`, `kunato_decoy_steering_total{kind="artifact"} 10`, `milestone-1 = 1`, `milestone-2 = 1`, `deterrence = 1`.
- **Live `kunato edr` against Console SQLite v5 DB**: Emitted **`[HIGH] adaptive_recon_session`** for `T3` (`origin_pivots=2` after decoy-triggered `/admin` lockdown) and **`[MEDIUM] adaptive_recon_session`** for `T1` (`active=2`, absorbed) and `T4` (`active=4`, `adaptive_events=14`, absorbed), while keeping `T2` (`2` adaptive events in `1` minute, `0` auth/admin/rule pivots) quiet in EDR and visible in Console Deception Timeline.
- **\*Operational note**: `T1` and `T2` visited `/admin` *before* touching any active decoy API route, so reactive `lock_admin_access` had not yet fired for those two early hits. Operators who want pre-decoy administrative probes blocked as well should combine `admin_access.default: close` (opening temporarily via `kunato admin-access open --client`) with `decoys.coupling.lock_admin_access`.
