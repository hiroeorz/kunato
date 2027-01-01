# Behavioral bot and authentication-abuse detection

Status: Phase 1 and the `behavior.scraping` / `global_auth.action: BLOCK`
parts of Phase 3 are implemented; the session country mismatch feeds the
existing `sequence` score. Challenges, configurable static exclusions, and the
remaining Phase 2/3 items are future work.

Related documents:

- `docs/DESIGN.md`, Section 7 (DoS / DDoS protection)
- `docs/attack-coverage.md` (Bot, enumeration, and credential-abuse rows)
- `docs/development.md`, "DoS / DDoS Protection"

## Summary

- Observe upstream response statuses after forwarding and keep a per-source,
  tumbling behavior window.
- Flag a source for **enumeration** when it produces many missing/failure
  responses (`404`, and by default `5xx` when `count_server_errors: true`) on
  many distinct non-static paths.
- Flag a source for **authentication abuse** when it produces many `401`/`403`
  responses on login/token/session/MFA/SSO paths.
- Flag **distributed authentication abuse** when the global failure count over
  a window crosses a threshold, even though each source stays below its
  per-source threshold.
- Score **cross-request continuity**: upstream outcomes plus the requests
  Kunato rejects itself accumulate with decay, and the action applies only when
  the source returns in a later window and shows at least two evidence kinds.
- Add one low-weight evidence kind for a confirmed **session country
  mismatch**: the source IP presenting a known session from a new country is
  scored, never the session's original IP or the session itself.
- Propagate **cross-IP session taint** (`behavior.session.taint_ttl`, default
  `15m`, works even without GeoIP): when a source carrying a tracked session
  cookie triggers Tier-2 decoy engagement or a probing/sequence/under-fire ban,
  other IPs presenting that same session cookie receive a single
  `SequenceKind::SessionTaint` (weight `4`) continuity evidence — never banning
  a clean IP on its own.
- Detect **iterative WAF evasion probing** (`behavior.probing`, default
  `BLOCK`): a bounded 256-bit fingerprint Bloom filter and 64-bit rule bitset
  per source flag systematic payload fuzzing across distinct rules (`min_blocks`
  and `min_rules`, or `2 * min_blocks` on one rule) while ignoring identical
  retries — catching exploit workers that never touch decoys.
- Activate a **route-scoped Under-Fire guard** (`behavior.under_fire`, default
  `BLOCK`): a bounded 256-route table detects distributed rule-block bursts from
  multiple sources on the same canonical path and bans subsequent offending IPs
  on their first `RuleBlock` on that route while leaving clean visitors
  untouched.
- Obfuscate wire `Retry-After` headers on banned `429` responses
  (`protection.ban.obfuscate_retry_after`, `retry_after_min`, `retry_after_max`)
  and optionally extend bans when a banned source repeatedly polls
  (`probe_extension`, cooldown 30s, capped at `ban_started + max_duration`),
  while keeping exact remaining durations in internal logs.
- Default enumeration, authentication, global authentication, and sequence to
  `BLOCK`; keep scraping at `LOG` so legitimate crawlers are not banned. The
  shipped config raises scraping to `BLOCK`. A `BLOCK` flag bans the source
  for subsequent requests and reuses the existing ban escalation.
- Under the global `mode: detection`, a configured `BLOCK` is recorded as a
  detection (`blocked=false`) without a per-source ban or global
  authentication block. Thresholds, windows, and evidence still update, and
  rate-limit/ban enforcement from `protection` remains active. See
  `docs/development.md`, "Detection-only rollout".
- Keep per-source state in the existing tracked-source table and session state
  in a separate fixed-size, in-memory table, with no new dependencies and no
  network calls.

## 1. Context

Kunato already combines three layers for abusive traffic:

1. protocol and resource limits (header/body timeouts, connection caps, body
   inspection limits),
2. per-source and global rate limits plus bans (`protection`),
3. YAML signatures (`scanners-and-bots`, `login-throttle`, CVE categories).

The remaining gaps in `docs/attack-coverage.md` are not missing request
signatures. They are classes in which a single request is indistinguishable
from legitimate traffic:

- an iterative prober that requests many nonexistent paths slowly,
- a login brute-force or spray that stays below each per-source budget,
- a credential-stuffing campaign spread across many source addresses,
- a scanner whose User-Agent is not in the signature list.

The common missing capability is a stateful view of *outcomes*. This design adds
a bounded, per-source behavior window that observes upstream response statuses,
plus a global authentication-failure window for distributed attempts. It sits
next to the existing rate limiter and ban manager and does not consult or depend
on the YAML rule set.

## 2. Goals and non-goals

### Goals

- Detect source-local **enumeration/probing**: many `404` responses, especially
  on many distinct paths, within a short window.
- Detect source-local **authentication abuse**: repeated `401`/`403` responses
  on authentication paths.
- Detect **distributed authentication abuse**: a high aggregate number of
  authentication failures across many sources.
- Keep scraping **observation-first** (`LOG`) because legitimate crawlers can
  trip it; the other signals default to `BLOCK`, and each can be lowered to
  `LOG` where its false-positive rate is not yet understood.
- Reuse existing per-source tracking, IPv6 aggregation, allowlists, ban
  escalation, and the bounded tracking table.
- Keep the deployment surface unchanged: one binary, one YAML file, no external
  services or new dependencies.

### Non-goals

- JavaScript challenges, CAPTCHAs, or proof-of-work.
- Per-user or per-session blocking. The source key remains the same
  IP / IPv6-prefix key used by rate limits and bans. The experimental session
  country signal only adds evidence to that source key; it never blocks the
  session or the original source.
- Content classification (spam, comment quality) or business-logic abuse such as
  coupon abuse, inventory hoarding, or mass assignment.
- Detecting a slow scraper below the configured `behavior.scraping` thresholds
  or one spread across many source addresses.
- Blocking the response that triggered a flag. Detection runs after the upstream
  response; a `BLOCK` action bans the source for subsequent requests.
- A global deny-all or global ban. `global_auth.action` defaults to `BLOCK`;
  lower it to `LOG` while tuning because it can deny authentication to
  legitimate users during an attack.
- Persisting behavior state across restarts. State is in-memory and resets on
  restart, like the existing rate-limit state.

## 3. Requirements

### Functional

- **F1 — Observe upstream outcomes.** For every request that receives an
  upstream response, record the source, path, and response status. Do not
  observe responses generated by Kunato itself (rule blocks, host rejection,
  rate limiting, timeouts, upstream connect errors) or `101 Switching Protocols`
  in the per-window counters. The continuity signal (F11) is the exception: it
  records those local rejections as separate evidence, because an attacker
  reacting to a block is exactly the behavior it looks for.
- **F2 — Per-source enumeration signal.** Count `404` responses and, when
  `enumeration.count_server_errors` is true (default), `5xx` responses on
  non-static paths as missing-path evidence, and approximate the number of
  distinct missing paths in a window. Flag the source when the configured volume,
  ratio, and distinct-path thresholds are all met.
- **F3 — Per-source authentication signal.** Count `401`/`403` responses whose
  path matches an authentication-path pattern. Flag the source when the
  configured failure count is met.
- **F4 — Global authentication signal.** Sum authentication failures across all
  sources over a global window and flag once when the configured threshold is
  met. This is the only signal that can catch distributed spraying where each
  source remains under F3.
- **F5 — Actions.** Every signal supports `LOG` and `BLOCK`; enumeration,
  authentication, global authentication, and sequence default to `BLOCK`, while
  scraping defaults to `LOG`.
  A per-source `BLOCK` applies a ban to the source; the current response is
  still forwarded. The global signal with `BLOCK` rejects authentication paths
  for `global_auth.ban` only for sources that contributed a recent failure.
  Under the global `mode: detection`, `BLOCK` is recorded without applying a
  ban or global block.
- **F6 — Exemptions.** `protection.enabled: false`, `--disable-protection`, and
  sources in `protection.allowlist` skip all behavior observation. Static asset
  paths are excluded from the enumeration numerator.
- **F7 — Transports.** HTTP/1.1, HTTP/2, and HTTP/3 use the same observation
  point. Non-`101` WebSocket handshake responses use it too.
- **F8 — Configuration.** The feature is configured under `protection.behavior`;
  an absent block uses conservative defaults (enabled, per-signal `LOG`).
- **F9 — Hot reload.** A new configuration is parsed and validated before it
  replaces the active one. Invalid behavior configuration keeps the previous
  configuration, like every other validation error.
- **F10 — Observability.** Add Prometheus counters and one log line per flag per
  window. Metrics distinguish observed failures from flags and applied bans.
- **F11 — Cross-request continuity.** Accumulate weighted evidence across a
  short and a long window with exponential decay, count the evidence kinds and
  the number of short windows that contained activity, and flag only when the
  long score, the kind count, and the window count all meet their thresholds.
  Observe upstream outcomes and the local rejections from F1; never observe a
  request that arrived while the source was already banned.

### Non-functional

- **N1 — Bounded memory.** The behavior state adds a fixed number of bytes per
  tracked source and is bounded by `protection.max_tracked_ips`. It never stores
  raw paths, request bodies, or a per-path map.
- **N2 — Bounded CPU.** Observation is O(path length) for a hash plus O(1)
  counter updates. Authentication-path regexes are evaluated only for `401`/`403`
  responses, not for every request.
- **N3 — No new dependencies.** Use the existing `regex` crate, standard
  library, and existing `http` types.
- **N4 — No panics in request paths.** No `unwrap()`/`expect()` in request
  handling. A missing or evicted entry is a no-op, not an error.
- **N5 — No blocking work.** Do not hold a shard mutex across an `await`. Do not
  do I/O or logging while holding the mutex.
- **N6 — Fail open.** If behavior state cannot be recorded (entry missing,
  tracking table full), the request proceeds. Behavior detection must never turn
  memory pressure into a new denial of service.
- **N7 — Determinism.** Window rollover, ratio thresholds, and ban escalation
  are testable with `tokio::time::pause`/`advance` and synthetic IPs.
- **N8 — Independence.** The feature runs without any categories or rules. It is
  disabled by `protection.enabled: false`; it is not affected by rule reloads
  or rule validation.
- **N9 — Privacy.** Only path hashes and counters are retained. Paths and
  statuses are not exported or written to disk beyond the log line for a flag.

## 4. Signal model

### 4.1 Observation point

The observation runs in `src/proxy/server.rs` after `forward::forward_request`
returns a response and before response-phase rules run. The HTTP/3 path reaches
the same `process` function through `process_payload`, so one hook covers all
three transports. In the WebSocket branch, observe the non-`101` response
returned by `websocket::forward_handshake`; a `101` handshake is not an
authentication or enumeration outcome.

Responses created by Kunato (admission rejection, host policy, rule `BLOCK`,
GraphQL rejection, upload rejection, `502`, `504`, inspection overload) are
produced before or instead of `forward_request` and are therefore not observed
by the per-window signals. The continuity signal (§4.7) records them as its own
evidence. If the source is already banned (by a behavior flag or by the rate
limiter), the response is not observed again, so in-flight requests cannot
escalate a ban; the ban itself is the only continuity evidence recorded.

Observation does not wait for the response body. It uses the status line only,
so streaming responses keep their current behavior.

Exemption follows the same boundary as rate limits: only
`protection.allowlist` (and `protection.enabled: false` or
`--disable-protection`) skips observation. An `ALLOW` rule, including the
bundled `trusted-sources` category, does not exempt a source from behavior
observation.

### 4.2 Definitions

Let a window be a fixed, tumbling interval (`behavior.window`, default 60 s).
Counters reset when the window expires; there is no sliding two-bucket window in
this release.

**Observed requests (`requests`).** Every response observed under F1, except
`101`. This is the denominator for the enumeration ratio. Static assets are
included in the denominator so that normal page loads dilute the ratio, while
their `404`s are excluded from the numerator.

**Enumeration (`not_found`).** A response with `404` or, when
`enumeration.count_server_errors` is true, `5xx` whose path is not a static
asset (Section 4.4); an SPA `200 text/html` soft-404 also counts when
`detect_spa_soft_404` is enabled.

**Distinct enumeration paths (`distinct_404`).** Approximate cardinality of the
set of normalized missing/failure paths in the window, computed from a 256-bit
Bloom filter (Section 5.2). Query strings are not part of the hash; `?id=1` and
`?id=2` count as the same path.

**Authentication failure (`auth_failures`).** A response with `401` or `403`
whose path matches an authentication-path pattern (Section 4.5). This is counted
per source and also added to the global window.

**Global authentication failures (`global_auth_failures`).** The sum of
authentication failures across all sources in `global_auth.window`. With
`global_auth.action: BLOCK`, crossing the threshold rejects subsequent requests
on the authentication paths for `global_auth.ban` only from sources that
contributed a recent authentication failure themselves. A source with no recent
failure is not locked out, so one attacker cannot deny authentication to every
user.

### 4.3 Trigger conditions

Enumeration flags when all of the following hold:

```text
requests        >= behavior.min_requests
not_found       / requests >= behavior.enumeration.not_found_ratio
distinct_404    >= behavior.enumeration.distinct_paths
```

Authentication flags when:

```text
auth_failures   >= behavior.auth.min_failures
```

Global authentication flags when:

```text
global_auth_failures >= behavior.global_auth.min_failures
```

Defaults are deliberately conservative:

| Setting | Default | Rationale |
| --- | --- | --- |
| `behavior.enabled` | `true` | Observation and enforcement are active; no traffic change until a signal fires |
| `enumeration.action`, `auth.action` | `BLOCK` | High-confidence source-local signals; lower to `LOG` while tuning |
| `behavior.window` | `60s` | Short enough to catch bursts, long enough to avoid noise |
| `behavior.min_requests` | `30` | Avoids judging low-volume clients |
| `enumeration.not_found_ratio` | `0.5` | The distinct-path threshold is primary; the ratio rejects normal browsing without being trivially diluted |
| `enumeration.distinct_paths` | `40` | A burst of distinct missing paths is scanner-like |
| `enumeration.count_server_errors` | `true` | Count `5xx` responses as missing-path evidence so scanners hitting apps that return 500 on unknown routes (e.g. Express `Unexpected path`) are still flagged; disable for an upstream with noisy 5xx across many paths |
| `auth.min_failures` | `20` | Above the bundled login throttle's 10/60 s |
| `global_auth.window` | `60s` | Matches the source window |
| `global_auth.min_failures` | `100` | Distributed attempts only |
| `global_auth.action` | `BLOCK` | Distributed authentication abuse; lower to `LOG` while tuning |
| `global_auth.ban` | `60s` | Duration of the global auth-path block when action is `BLOCK` |
| `scraping.action` | `LOG` | Enabled but observation-only so legitimate crawlers are not banned |

These are the engine defaults when a configuration omits the signal. The
shipped policy raises scraping to `BLOCK`; `enumeration`, `auth`,
`global_auth`, and `sequence` are already `BLOCK`. `kunato init` omits the
behavior block, so a generated configuration uses these defaults. Review
`client_ip` and `protection.allowlist` before relying on source bans behind
shared egress.

A slow prober that stays below every threshold is not detected. That is an
accepted limitation; rate limits and the rule set remain the outer controls.

### 4.4 Static asset exclusions

The enumeration numerator ignores paths that are normally fetched by page
loads. The check is a small, fixed helper (`is_static_asset`) rather than a
configurable list in this release:

- path prefixes: `/static/`, `/assets/`, `/build/`, `/dist/`, `/_next/static/`,
  `/images/`, `/img/`, `/fonts/`, `/media/`;
- exact paths: `/favicon.ico`, `/robots.txt`, `/sitemap.xml`,
  `/sitemap.xml.gz`, `/manifest.json`, `/site.webmanifest`;
- extensions (case-insensitive): `css`, `js`, `mjs`, `map`, `png`, `jpg`,
  `jpeg`, `gif`, `webp`, `avif`, `svg`, `ico`, `woff`, `woff2`, `ttf`, `otf`,
  `eot`, `mp4`, `webm`, `mp3`, `wav`, `ogg`, `flac`, `m4a`.

A `404` for `/.env`, `/.git/config`, `/admin`, or `/api/v1/users` is not a
static asset and counts. The helper receives the normalized path, so
`/assets/../.env` is treated as `/.env` and counts rather than being excluded by
the asset prefix. A user who browses a page with a missing image or a stale
source map receives `404`s but they are excluded from the numerator. The list
can become configurable later if operators need to add application-specific
asset prefixes.

### 4.5 Authentication paths

Authentication failures are counted only on paths that look like login, token,
session, MFA, or SSO endpoints. The default is the union of the bundled
`login-throttle` paths and common API/SSO forms:

```text
(?i)^/(wp-login\.php|xmlrpc\.php|login|logon|signin|sign_in|sign-in|j_security_check|session)(\.(php|do|jsp|aspx|html))?/?$
(?i)^/(users/sign_in|admin/login|api(/v[0-9]+)?/(auth|login|token|session|oauth|mfa|otp)|oauth|saml|auth|realms|openid-connect)(/|$)
```

Each pattern is validated at configuration load time with the same pattern-size
and regex-size limits as rule patterns, and the validated list is then compiled
into a `RegexSet`. A `401` on `/api/v1/users` (an expired token on a
normal API call) therefore does not count; a `401` on `/api/v1/token` does.

The opt-in EDR success side (`protection.behavior.auth.success`) reuses the same
path normalization, resolved client identity, allowlist, and `protection`
boundary, but records successful outcomes separately. It does not contribute to
`auth_failures`, `global_auth_failures`, sequence scores, or bans; see
[the EDR verification](edr-verification.md).
Matching normalizes each candidate form (the raw path and up to two
percent-decoded forms) for dot segments and duplicate slashes, mirroring rule
path handling, so `/lo%67in` and `//login` are still counted. Operators can
replace the defaults with `behavior.auth.paths`. An explicit empty list means no
path matches, so both the per-source and the global authentication signals
observe nothing. To
disable only the per-source flag while keeping the global signal on the default
paths, set `behavior.auth.enabled: false` and omit `behavior.auth.paths`.

Authentication path matching runs when either `auth.enabled` or
`global_auth.enabled` is true. The per-source counter and flag are updated only
when `auth.enabled` is true; the global window is updated whenever
`global_auth.enabled` is true. The detector does not read the `login-throttle`
rule from the rule set: it keeps its own compiled list so protection remains
independent of user rules. When the bundled login paths change, update the
default list in both places.

### 4.6 Debounce and window rollover

A signal sets a one-bit flag per source and window (`enumeration` or `auth`).
The log line and the flag metric are emitted only on the transition, not on
every subsequent response. When the window expires, the counters, bitmap, and
flags reset.

For `BLOCK`, the flag applies a ban and then resets the behavior window. This
ensures the source is not re-banned repeatedly within the same window and that
the next window starts after the ban, so a resumed attack is evaluated from
zero. The current response is forwarded unchanged; the next request is rejected
by the existing ban check with `429` and `Retry-After`. Under
`mode: detection`, no ban is applied and the window keeps its counts; the flag
is logged once with `blocked=false`. Existing flags are kept; switching to
`blocking` does not ban retroactively, and enforcement applies to the next flag
raised after the relevant window rolls over.

The global window has a single `logged` bit; it emits at most one log line and
one flag metric per global window.

### 4.7 Cross-request continuity

The per-window signals answer "how much did this source do in the last minute".
They cannot answer "is this source working through the same objective over
time", which is the observable part of an adaptive, AI-assisted attack: a
sequence such as configuration discovery, a differently encoded retry, a switch
to another attack category, and an upload attempt. Each request can sit below
every per-window threshold, and the requests Kunato rejects itself never reach
those counters at all.

`behavior.sequence` scores that progression:

```text
short window (default 10m)   burst view; feeds the log line only
long window  (default 24h)   decayed score; the action uses this one
half_life    (default 6h)    exponential decay applied on every update
```

Evidence is weighted by kind:

| Kind | Weight | Source |
| --- | --- | --- |
| `upstream-not-found` | 1 | `404` on a non-static path |
| `upstream-auth-failure` | 2 | `401`/`403` on an authentication path |
| `rule-block` | 3 | a rule `BLOCK` |
| `structural-reject` | 4 | a locally rejected request (`4xx` other than `429`) |
| `admin-gate` | 3 | a request the closed `admin_access` gate answered with `404` |
| `rate-limit-ban` | 6 | a ban applied by the rate limiter |
| different encoding of a known target | +4 | the normalized path was seen, the raw form was not |
| a second attack category | +3 | `+3` once, when the category bitmap reaches two |

A variant retry is scored from two 256-bit Bloom filters per source: one over
the normalized path and one over the raw path. A hit on the first and a miss on
the second means "same objective, different spelling", which neither the
per-window counters nor a plain path count can express.

The flag fires only when all of these hold:

```text
score_long >= sequence.threshold
kinds.count_ones() >= sequence.min_dimensions
short windows with activity >= sequence.min_windows
```

The window count is what makes this a continuity signal rather than a bigger
burst detector: a source that sends everything inside one `short_window` cannot
reach the action, however high the score. `min_dimensions` stops a single noisy
kind (for example, one broken client producing `404`s) from banning on its own.

On `BLOCK`, the source is banned for `sequence.ban`, escalated with the same
`ban.max_duration` cap and `ban_count` as every other ban, and the sequence
state is reset so a resumed campaign starts from zero. The ban itself is
recorded once as `rate-limit-ban` evidence; the requests the source sends while
banned are not observed again, so it cannot extend its own ban.

### 4.8 Session country mismatch

This signal is enabled by default. It identifies a session by a configured
cookie name and a truncated SHA-256 of `Host + cookie name + value`; the raw
cookie is never stored or logged. Only the first country observed for a session
is the baseline. A `Set-Cookie` response observed at issuance confirms that
baseline immediately; a response refresh never moves an established baseline.
A baseline seen only in requests remains unconfirmed until
`baseline_min_observations` same-country requests have been observed. If a
different country appears before confirmation, the session becomes ambiguous
and is not scored; this avoids choosing an attacker's country as the baseline
after a WAF restart or state loss.

When a confirmed baseline sees a new country, the evidence is recorded against
the **requesting source IP only** as `SequenceKind::SessionCountryMismatch`
(weight 2.0). The original country/IP is not penalized and the session is not
blocked. A seen country is not scored again. Session state is bounded by
`session.max_tracked` and expires after `session.baseline_ttl`; state is
in-memory and resets on restart. Because this is one evidence kind, the default
`sequence.min_dimensions: 2` means it cannot ban on its own; it contributes to
the sequence threshold with another kind of evidence. The shipped
`sequence.action: BLOCK` applies the normal source ban when that threshold is
reached. See `docs/development.md`, "Behavioral detection", for the
configuration block.

## 5. State model

### 5.1 Per-source state

`protection::Entry` gains a `BehaviorEntry`:

```rust
struct BehaviorEntry {
    window_start: Instant,       // 16 bytes on the supported platforms
    requests: u32,               // denominator for the enumeration ratio
    not_found: u32,              // 404/5xx (when enabled) on non-static paths
    auth_failures: u32,          // 401/403 on authentication paths
    not_found_paths: [u64; 4],   // 256-bit Bloom filter of missing/failure paths
    flags: u8,                   // bit 0: enumeration, bit 1: auth
}
```

The inline state adds about 72 bytes per tracked source (including alignment),
so the default `max_tracked_ips: 100000` adds roughly 7 MB. This is comparable
to the existing per-source state and remains bounded. The struct is reset in
place on window rollover; no allocation occurs per response.

`Entry` also carries the continuity state. It is kept outside `BehaviorEntry`
so the 60-second window rollover does not forget the long window:

```rust
struct SequenceEntry {
    score_short: f64,          // burst view
    score_long: f64,           // decayed score the action uses
    last_update: Instant,      // lazy decay; no timer
    short_start: Instant,
    long_start: Instant,
    canonical: [u64; 4],       // 256-bit Bloom of normalized targets
    raw: [u64; 4],             // 256-bit Bloom of raw targets
    kinds: u8,                 // evidence-kind bitmask
    windows: u32,              // short windows that contained activity
    events: u32,
    categories: u16,           // 16-bucket category bitmap
    flagged: bool,
    ban_recorded: bool,
}
```

That is about 120 bytes per tracked source, so the default cap adds roughly
12 MB on top of the 7 MB above. Decay is computed from `last_update` when an
event arrives, and the Bloom filters saturate instead of growing; a source that
fills them stops earning variant bonuses, it does not allocate.

If `protection.max_tracked_ips` is exhausted, the existing admission path either
evicts a stale entry or rejects the connection; behavior observation does not
create entries. If the entry has been evicted between admission and response,
`observe_response` returns without recording and the request proceeds (N6).

### 5.2 Distinct path estimation

Use a 256-bit Bloom filter with two bit positions derived from a 64-bit FNV-1a
hash with a SplitMix64 finalizer (FNV-1a alone has weak low-bit diffusion for
short paths, which correlates the two positions):

```text
h = mix64(fnv1a64(normalized_path))
i1 = h & 0xff
i2 = (h >> 32) & 0xff
set bits i1 and i2 in not_found_paths
```

Let `X` be the number of set bits. Estimate cardinality with the standard Bloom
filter formula for `m = 256`, `k = 2`:

```text
n = -(m / k) * ln(1 - X / m)
```

If `X == m`, treat the estimate as 256 (the maximum representable threshold).
Collisions make the estimate conservative: it can under-count distinct paths,
so false positives are not created by collisions. The threshold is capped at
256 by validation.

Hash the normalized path when `crate::decoding::normalize_path` returns one, so
`/a//b`, `/a/./b`, and `/a/x/../b` count as the same path. Percent-decoding is
not applied here; encoded variants can inflate the count and only make detection
more sensitive.

### 5.3 Global state

`ProtectionState` gains a mutex-protected global window:

```rust
struct GlobalAuthWindow {
    started: Instant,
    failures: u32,
    logged: bool,
}
```

The mutex is taken only for `401`/`403` responses on authentication paths, not
for every request. At a few hundred authentication failures per minute this is
negligible. The window resets when `now - started >= global_auth.window`.

### 5.4 Concurrency

`observe_response` locks the same shard as admission (`shards[shard_index(key)]`)
and updates the entry in place. It does not call `client_shard` (which can evict)
and does not hold the lock while logging. The global lock is separate and is
taken after the shard lock is released to keep lock ordering simple. The global
window is updated even when the source entry is missing; only the per-source
update is skipped.

## 6. Configuration

Proposed YAML, nested under `protection`:

```yaml
protection:
  behavior:
    enabled: true
    window: 60s
    min_requests: 30
    enumeration:
      enabled: true
      action: BLOCK        # BLOCK (default) or LOG
      not_found_ratio: 0.5
      distinct_paths: 40
      count_server_errors: true
    auth:
      enabled: true
      action: BLOCK        # BLOCK (default) or LOG
      min_failures: 20
      # paths: []          # omit to use the built-in login/token/session list
    global_auth:
      enabled: true
      action: BLOCK        # BLOCK (default) or LOG
      window: 60s
      min_failures: 100
    scraping:
      enabled: true
      action: LOG          # LOG (default) or BLOCK
      min_requests: 40
      distinct_paths: 40
    session:
      enabled: true
      cookies: [session, _session_id, JSESSIONID, PHPSESSID]
      baseline_min_observations: 2
      baseline_ttl: 720h
      max_tracked: 10000
    sequence:
      enabled: true
      action: BLOCK        # BLOCK (default) or LOG
      short_window: 10m
      long_window: 24h
      half_life: 6h
      threshold: 12
      min_windows: 2
      min_dimensions: 2
      ban: 5m
```

Semantics:

- `behavior.enabled: false` disables all observation. `protection.enabled:
  false` and `--disable-protection` also disable it, regardless of this value.
- Each per-source signal has its own `action`, so enumeration can be raised to
  `BLOCK` while authentication abuse stays in `LOG` mode. The global signal has
  its own `action` too; with `BLOCK` it rejects authentication paths only for
  sources that contributed a recent failure (§4.2).
- `enumeration.enabled` and `auth.enabled` allow turning off one source signal
  without disabling the whole feature.
- `auth.paths` is optional. When omitted, the built-in list is compiled. When
  provided, it replaces the built-in list; an empty list disables path matching
  for both source and global auth signals.
- `not_found_ratio` is compared as a floating-point ratio; a value of `0` means
  any `404` volume that also meets the distinct-path threshold qualifies.
- A `BLOCK` action reuses `protection.ban.duration` and `max_duration` for the
  ban and its escalation. It does not increment the rate-limit violation
  counter; a behavior flag is a direct ban trigger.
- `behavior.sequence.enabled` controls the continuity signal independently. It
  defaults to on with `action: BLOCK`. A `sequence` `BLOCK` bans for
  `sequence.ban` (escalated up to `protection.ban.max_duration`), then resets
  the evidence; it does not reuse `behavior.window`.
- `min_windows: 2` is the smallest value that still expresses continuity: the
  source must appear in at least two short windows. `min_dimensions: 1` turns
  the signal into a burst detector and is not recommended outside a test.
- `behavior.session` is enabled by default and adds `session-country-mismatch`
  evidence to the source IP that presents a moved session. It requires a configured cookie
  name, stores only a truncated SHA-256 key, and is bounded by `max_tracked`.
  A `Set-Cookie` baseline is confirmed immediately; a request-only baseline
  needs `baseline_min_observations` same-country requests. The default
  `min_dimensions: 2` means this evidence cannot ban alone; the shipped
  `sequence.action: BLOCK` applies when the source also has another evidence
  kind and reaches `sequence.threshold`.

Validation rules:

| Field | Rule |
| --- | --- |
| `behavior.window`, `global_auth.window` | `> 0` and at most 1 hour |
| `behavior.min_requests`, `auth.min_failures`, `global_auth.min_failures` | at least 1 |
| `enumeration.not_found_ratio` | finite and between 0.0 and 1.0 |
| `enumeration.distinct_paths` | between 1 and 256 |
| `auth.paths` | at most 64 patterns, each at most 4096 bytes, each compiling under the configured regex size limits, and the combined set must build |
| `enumeration.action`, `auth.action` | `LOG` or `BLOCK`; unknown values are rejected by serde |
| `sequence.short_window` | `> 0`, at most `long_window` |
| `sequence.long_window` | `> 0` and at most 7 days |
| `sequence.half_life` | `> 0`, at most `long_window` |
| `session.cookies` | non-empty when enabled; at most 16 valid cookie names |
| `session.baseline_min_observations` | between 1 and 32 |
| `session.baseline_ttl` | `> 0` and at most 30 days |
| `session.max_tracked` | between 1 and 100000 |
| `sequence.threshold` | finite and at least 1 |
| `sequence.min_windows` | between 1 and 32 |
| `sequence.min_dimensions` | between 1 and 6 |
| `sequence.ban` | `> 0` and at most 7 days |

Configuration compilation follows the existing all-or-nothing model. Each
pattern is validated during `compile()` with the same pattern-size and
regex-size limits as rule patterns, then the validated list is compiled into a
`RegexSet`; an invalid pattern or a set that exceeds the regex construction
limit adds a validation issue and the reload keeps the previous configuration.
`Protection` stores the compiled `RegexSet`, not the raw strings, so request
handling never compiles a pattern and all auth patterns are checked in one pass.

The behavior block is a top-level configuration concern, not a rule field.
`rules.example.yaml` and `dist/rules.yaml` compatibility is unaffected: an older
release never sees this block in the managed rules file, and a rule-set update
does not change behavior.

Backward compatibility: a configuration without a `behavior` block uses the
defaults. A configuration that includes the block needs a build that understands
it, because `ProtectionSpec` denies unknown fields; an older binary rejects the
whole file rather than silently ignoring the block. There is no on-disk state
and no migration.

### 6.1 Implementation map

- `src/config/mod.rs` — add `BehaviorSpec`, `EnumerationSpec`, `AuthSpec`, and
  `GlobalAuthSpec`; add `behavior` to `ProtectionSpec` and `Protection`; validate
  and compile the auth patterns into a `RegexSet`; add parse/validation tests.
- `src/protection/mod.rs` — add `BehaviorEntry` to `Entry`; add `BehaviorOutcome`,
  `BehaviorFlag`, `GlobalAuthFlag`, and `GlobalAuthWindow`; add
  `observe_response`; add unit tests.
- `src/proxy/server.rs` — add `record_behavior` and call it after
  `forward_request` and non-`101` `forward_handshake` responses; keep local
  responses out.
- `src/metrics.rs` — add the counters from Section 8 and their render/help text.
- `src/cli.rs` — omit the behavior block in `kunato init` so the engine defaults
  apply.
- `rules.example.yaml` — keep the block with tuning comments; enumeration,
  auth, global auth, and sequence are `BLOCK`, scraping is `BLOCK` in the
  example and `LOG` by default.
- `tests/proxy.rs` — add enumeration/auth/block/disabled integration tests.
- `docs/development.md`, `docs/DESIGN.md`, `README.md` — document the feature and
  the state bound.

The configuration types follow the existing naming and serde conventions.
`Protection.behavior` is the compiled form: the same scalar values plus a
`RegexSet` for `auth.paths`.

```rust
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_behavior_min_requests")]
    pub min_requests: u32,
    #[serde(default)]
    pub enumeration: EnumerationSpec,
    #[serde(default)]
    pub auth: AuthSpec,
    #[serde(default)]
    pub global_auth: GlobalAuthSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BehaviorAction {
    Log,
    Block,
}

impl Default for BehaviorAction {
    fn default() -> Self {
        Self::Log
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumerationSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,       // Default: Log
    #[serde(default = "default_not_found_ratio")]
    pub not_found_ratio: f64,
    #[serde(default = "default_distinct_paths")]
    pub distinct_paths: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,       // Default: Log
    #[serde(default = "default_auth_min_failures")]
    pub min_failures: u32,
    #[serde(default)]
    pub paths: Option<Vec<String>>,   // None: built-in list
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalAuthSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_global_auth_min_failures")]
    pub min_failures: u32,
}
```

## 7. Runtime behavior

### 7.1 Observation flow

```text
admission (rate limit / ban)
  -> host policy
  -> body inspection and rule evaluation
  -> forward to upstream
  -> observe_response(peer.ip(), path, status, protection)
       -> update per-source counters, bitmap, and flags
       -> update global auth window when the status is 401/403 on an auth path
       -> optionally apply a ban when the signal action is BLOCK
  -> response-phase rules
  -> forward the response
```

The hook is placed immediately after `forward_request` returns and before the
`has_response_rules()` early return. The same function is called for non-`101`
WebSocket handshake responses. `process_payload` (HTTP/3) already delegates to
`process`, so no separate HTTP/3 hook is needed.

Pseudocode for the state update (locks shown explicitly, logging omitted):

```text
fn observe_response(ip, path, status, config) -> BehaviorOutcome:
    if !config.enabled || !config.behavior.enabled || allowlisted(ip):
        return empty

    enumeration_enabled = config.behavior.enumeration.enabled
    auth_enabled = config.behavior.auth.enabled
    global_enabled = config.behavior.global_auth.enabled
    is_auth_failure = status in {401, 403} and
                      (auth_enabled or global_enabled) and
                      auth_path_matches(path)

    key = tracking_key(ip, config)
    lock shard[key]
    entry = shard.entries.get_mut(key)
    if entry is None:
        unlock; skip per-source; go to global
    if entry.banned_until is in the future:
        unlock; return empty
    entry.behavior.roll(now, config.behavior.window)

    if enumeration_enabled:
        entry.behavior.requests += 1
        missing = status == 404 or (count_server_errors and status in 500..599)
        if not missing and soft_404 and detect_spa_soft_404:
            missing = true
        if missing:
            norm_path = normalize_path(path)
            if !is_static_asset(norm_path):
                entry.behavior.not_found += 1
                entry.behavior.add_path(norm_path)
    if auth_enabled and is_auth_failure:
        entry.behavior.auth_failures += 1

    if enumeration_enabled and enumeration_conditions_hold(entry) and
       enumeration_flag_unset:
        mark flag; outcome.source = enumeration_flag
        if enumeration.action == BLOCK: apply_ban(entry)
    if auth_enabled and auth_conditions_hold(entry) and auth_flag_unset:
        mark flag; outcome.source = auth_flag
        if auth.action == BLOCK: apply_ban(entry)
    unlock

global:
    if global_enabled and is_auth_failure:
        lock global_auth
        roll window
        global_auth.failures += 1
        if failures >= threshold and !logged:
            logged = true; outcome.global = global_flag
        unlock

    return outcome
```

### 7.2 Outcome type

`ProtectionState::observe_response` returns a small value type so the proxy layer
can log and count without duplicating signal logic:

```rust
pub struct BehaviorOutcome {
    pub source: Option<BehaviorFlag>,
    pub global: Option<GlobalAuthFlag>,
}

pub struct BehaviorFlag {
    pub signal: BehaviorSignal,   // Enumeration | AuthAbuse
    pub action: BehaviorAction,   // Log | Block
    pub requests: u32,
    pub not_found: u32,
    pub distinct_paths: u32,
    pub auth_failures: u32,
    pub ban: Option<Duration>,    // Some when a ban was applied
}

pub struct GlobalAuthFlag {
    pub failures: u32,
    pub window: Duration,
}
```

The proxy layer (`record_behavior` in `src/proxy/server.rs`) maps the outcome to
`warn!` logs and counters. Logging happens after the locks are released.

### 7.3 Ban integration

When the flagging signal's `action` is `BLOCK`:

1. Compute `duration = escalated_duration(ban.duration, ban.max_duration,
   entry.ban_count.saturating_add(1))`.
2. Set `entry.ban_count = entry.ban_count.saturating_add(1)`,
   `entry.banned_until = Some(now + duration)`, `entry.violations = 0`.
3. Reset the behavior entry (`window_start = now`, counters and bitmap cleared,
   flags cleared).
4. Return `BehaviorFlag { ban: Some(duration), .. }`.

The current response is forwarded. The next request from that source reaches
`check_request`, sees `banned_until`, and returns `Decision::Banned`, which maps
to `429 Too Many Requests` with `Retry-After` and the existing
`kunato_banned_total` counter. This is the same lagged behavior as a rate-limit
ban and avoids mutating a response that has already been produced.

When the existing rate limiter applies a ban, it also resets the source's
behavior window. A ban is a natural evaluation boundary: after it expires the
source starts a fresh window instead of inheriting partial counters from before
the ban.

### 7.4 Global signal

A global flag never applies a ban or throttle in this release. It increments a
counter and emits one warning per global window:

```text
WARN behavioral global authentication abuse detected
     failures=... window_secs=... threshold=...
```

The rationale is availability: a global threshold can be reached by an attacker
who wants Kunato to reject authentication traffic. A future release can add an
opt-in `global_auth.action: THROTTLE` that returns `429` only on authentication
paths for a short period, but that needs its own abuse and collateral-damage
analysis.

## 8. Metrics and logs

New Prometheus counters:

| Metric | Meaning |
| --- | --- |
| `kunato_behavior_not_found_total` | `404`/`5xx` (when `count_server_errors`) observations on non-static paths |
| `kunato_behavior_auth_failures_total` | `401`/`403` observations on authentication paths |
| `kunato_behavior_enumeration_flags_total` | sources flagged for enumeration |
| `kunato_behavior_auth_flags_total` | sources flagged for authentication abuse |
| `kunato_behavior_global_auth_flags_total` | global authentication windows flagged |
| `kunato_behavior_sequence_events_total` | continuity evidence records (upstream and local) |
| `kunato_behavior_sequence_flags_total` | sources flagged for cross-request continuity |
| `kunato_behavior_blocked_total` | behavior flags that applied a ban |

The observation counters show overall volume and the flag counters show how
often thresholds fire. Per-source tuning uses the flag logs; operators can also
lower a threshold temporarily while keeping the action at `LOG`. The flag
counters count transitions, not every observed response; the help strings must
say so.

Log lines are deduplicated per source, signal, and window. Include the source
IP, the signal, the observed counts, the configured thresholds, the action, and
the ban duration when one was applied. Include the path only on the
deduplicated flag line (once per window), so an operator can identify what kind
of probe triggered it without turning every `404` into a log line. This matches
the bounded logging used for rule matches.

Example:

```text
WARN behavior threshold reached
     client=203.0.113.7 signal=enumeration path=/admin requests=48
     not_found=44 ratio=0.92 distinct_paths=41 threshold=40 action=LOG
```

The global line is emitted at most once per global window. Repeated bans are
logged by the existing ban path, not by the behavior detector.

The continuity line carries the score, the evidence-kind count, the window count,
and every threshold, so the decision can be reconstructed from one line:

```text
WARN behavior sequence threshold reached client=203.0.113.7 path=/wp-admin/theme-editor.php
     score=13.41 score_short=7.02 kinds=4 windows=2 threshold=12
     min_windows=2 min_dimensions=2 action=BLOCK blocked=true ban_seconds=300
```

The `kinds` value is a bitmask: `1` upstream-not-found, `2` upstream-auth-failure,
`4` rule-block, `8` structural-reject, `16` admin-gate, `32` rate-limit-ban.

A broad scan can still produce one line per flagged source per window. If that
becomes an operational problem, add a process-wide behavior-log budget (for
example, a small token bucket) and count suppressed lines; the metrics remain
exact. This is a follow-up hardening item, not part of the first release.

## 9. Security and false-positive analysis

The trust boundary is the same as the existing protection layer: the source is
the resolved client IP (IPv6-aggregated), and the signal is the upstream's
response status. The direct peer is the default; `client_ip` optionally resolves
a bounded identity assertion from explicitly trusted proxies. Assertions from
untrusted peers are ignored. An attacker who controls the upstream can shape statuses; the detector
is a mitigation layer, not a security invariant, and the rule set plus protocol
limits remain the primary controls.

### 9.1 False positives

| Source of false positives | Mitigation |
| --- | --- |
| Missing static assets, source maps, or favicons | Static path exclusions from the enumeration numerator |
| A SPA or API client that receives many `404`s for optional endpoints | `min_requests`, ratio, distinct-path thresholds |
| A broken upstream returning `5xx` across many distinct paths | Set `enumeration.count_server_errors: false`, or lower the action to `LOG` while investigating |
| Expired or invalid API tokens (`401` on every API call) | Auth paths are limited to login/token/session/MFA/SSO shapes; a general API `401` does not count |
| Shared NAT or office egress with several failed logins | `auth.min_failures` is above the normal mistype rate; allowlist trusted egress |
| Legitimate crawlers and link checkers | They are bot-like by definition; rate limits remain |
| A developer's own encoding or path experiments hitting blocked admin paths | `min_windows` and `min_dimensions` require a return visit and two evidence kinds; allowlist the workstation |

The engine defaults are `BLOCK` for enumeration, authentication, global
authentication, and sequence, and `LOG` for scraping. The shipped policy
(`rules.example.yaml`) raises scraping to `BLOCK`; `kunato init` omits the
behavior block, so a generated configuration uses the engine defaults. Expect
bans, use `protection.allowlist` for test clients and shared egress, and lower a
signal to `LOG` in a deployment where its false-positive rate is not understood
yet.

Deployments behind a CDN or load balancer must configure and verify `client_ip`
before relying on `BLOCK`. Without it, per-source thresholds aggregate unrelated
users and a `BLOCK` action bans the proxy's identity. Follow the
[readiness checklist](behavioral-readiness.md) to verify source separation and
the application's authentication response semantics. NAT clients still share
an identity. Trusted proxy support does not add per-user/account tracking; the
session signal tracks only a hashed cookie baseline and attributes its evidence
to the source IP presenting the cookie.

### 9.2 Evasion

- **Distributed sources.** Per-source thresholds are bypassed by spreading
  requests; the global auth window is the intended countermeasure (shipped with
  `action: BLOCK`, limited to sources that failed recently). Distributed
  enumeration is not detected.
- **IPv6 rotation.** Sources are aggregated by `aggregate_ipv6_prefix` (default
  `/64`), so rotation within one prefix shares counters. A host with a larger
  allocation can rotate prefixes; the global auth window is the backstop, and
  per-source enumeration can still be diluted.
- **Slow probing.** Staying below every window threshold avoids detection. Rate
  limits and the global request guard remain the outer bound.
- **`200`-only scraping.** Opt-in `behavior.scraping` counts distinct `200`
  responses on non-static paths per source and can ban the source. A slow or
  multi-source scraper below the thresholds remains uncovered.
- **Path encoding.** Encoded variants can inflate the distinct-path estimate,
  making detection more sensitive, not less. They cannot hide a `404` from the
  counter. Against the continuity signal an encoded retry of a known target is
  the opposite of evasion: it earns the variant bonus.
- **Staying inside one window.** Sending the whole attempt inside one
  `short_window` keeps `windows` at one and prevents the continuity action. The
  per-window signals, rate limits, and rules remain the controls for a burst.
- **Dropping the source.** Rotating addresses splits the per-source score. Only
  a decoy token carried into a later request (see
  [the next-version concept](next-version-ai-defense.md)) can reconnect them.
- **Static-path camouflage.** A scanner can request static assets to dilute the
  enumeration ratio. It must still produce enough distinct `404`s to satisfy the
  distinct-path threshold, and it spends rate budget on the decoy traffic.
- **Session country evasion.** A stolen session used from the same country, or
  through a VPN exit in the victim's country, produces no country mismatch. An
  attacker who uses the cookie before the WAF has a confirmed baseline can
  become the baseline; an ambiguous pre-confirmation session is intentionally
  not scored. Rotating the cookie value creates a new session, and a
  multi-instance deployment does not share in-memory session state.

### 9.3 Detector as a DoS target

- Per-source state is fixed-size and bounded by `max_tracked_ips`; session
  state is fixed-size and bounded by `session.max_tracked` with lazy TTL
  expiry.
- Observation is O(path length) for hashing and O(1) for counters.
- Authentication pattern matching runs only on `401`/`403` responses, not every
  request, and the patterns are compiled at load time with size limits under the
  linear-time `regex` engine.
- No path map, no request body, and no per-path list is retained.
- A missing entry is a no-op; the detector never turns tracking exhaustion into
  a new rejection path.

## 10. Testing

### Unit tests (`src/protection/mod.rs`, `src/protection/session.rs`)

- Session tests cover Set-Cookie confirmation, request-only baseline
  confirmation, ambiguity before confirmation, Set-Cookie refresh not moving an
  established baseline, deletion, expiry, and the `max_tracked` bound.
- Enumeration flags only after all three conditions are met.
- A normal mix of `200`s and a few `404`s does not flag.
- Static-asset `404`s do not count toward the numerator but do count in the
  denominator.
- Distinct-path estimation is monotonic and approximately correct for known
  path sets.
- Auth failures flag on the built-in login/token/session paths; a `401` on a
  general API path does not count.
- A custom `auth.paths` list replaces the built-in list.
- Global authentication failures aggregate across synthetic source IPs; a
  per-source threshold is not reached.
- Window rollover resets counters, bitmap, and flags.
- `BLOCK` sets a ban, resets the behavior window, and escalates on a later flag.
- Allowlisted sources and `enabled: false` observe nothing.
- A source with no tracked entry is a no-op.
- The continuity signal does not fire inside one short window, however high the
  score, and fires once the source returns in a later window.
- It requires `min_dimensions` distinct evidence kinds before acting.
- A retry of a known target with a different spelling earns the variant weight;
  an identical retry does not.
- A continuity `BLOCK` bans, escalates, and resets the evidence.
- Allowlisted and disabled sources record no continuity evidence.

### Configuration tests (`src/config/mod.rs`)

- The block parses with defaults when omitted.
- Valid custom values parse and compile.
- Invalid window, ratio, distinct-path threshold, failure counts, unknown
  action, invalid regex, and oversized pattern lists are rejected.
- A failed reload preserves the previous compiled configuration (existing
  watcher test pattern).

### Integration tests (`tests/proxy.rs`)

- A mock upstream returning `404` for many distinct paths triggers the
  enumeration counter; with `enumeration.action: BLOCK`, the next request is
  `429` and the upstream access count stops.
- A mock upstream returning `401` on `/login` triggers the auth counter; a `401`
  on `/api/users` does not.
- A rule `BLOCK` response does not increment the per-window behavior counters,
  but it does record continuity evidence.
- A repeated blocked campaign across two short windows bans with
  `sequence.action: BLOCK`; the same burst inside one window does not.
- Behavior observation works over HTTP/1.1 and HTTP/2; HTTP/3 can reuse the same
  mock status if the existing HTTP/3 test harness is available.
- `protection.enabled: false` disables observation.
- Hot reload changes thresholds without losing the active server.

### Black-box suite

The black-box runner starts Kunato with `--disable-protection`, so behavior
detection is intentionally inactive there. The suite cannot assert `LOG`
behavior in any case; integration tests are the authoritative coverage. Do not
add a behavior assertion to `blackbox/requests/` unless the runner grows a mode
that enables protection and expects a ban. Near-miss `allowed.txt` entries for
legitimate `404`/`401` responses are useful guards for any future default change
to `BLOCK`, but they do not exercise the detector today.

## 11. Documentation and tracker updates

Phase 1 updated these files:

- `docs/development.md` "DoS / DDoS Protection": add a "Behavioral detection"
  subsection with the YAML block, signal definitions, action semantics, and
  false-positive guidance.
- `docs/DESIGN.md` Section 7: add behavioral detection as item 8, describe the
  state bound and the observation point, and include the config sketch.
- `rules.example.yaml`: keep its actions aligned with the shipped policy
  (enumeration, auth, global auth, and sequence `BLOCK`; scraping `BLOCK` in the
  example and `LOG` in the engine default).
- `src/cli.rs` (`kunato init`): omit the behavior block so generated
  configurations use the engine defaults, which already exercise the ban path.
- `README.md` feature list: mention per-source probing and authentication-abuse
  detection.
- `docs/attack-coverage.md`:
  - **Bot**: partial; User-Agent signatures, `404`-ratio/distinct-path flags,
    and the `200`-only scraping signal (shipped enabled with `BLOCK`). No JS
    challenge.
  - **Directory / File / Endpoint Enumeration**: partial; scanner UA, rate
    limits, and behavioral `404` flags.
  - **API Endpoint Enumeration**: partial; same mechanism.
  - **Brute Force / Password Spraying / Credential Stuffing**: partial;
    per-source login throttle, per-source auth-failure flags, and a cross-source
    `global_auth` block for distributed attempts (shipped `BLOCK`).
  - **Notable Gaps**: business logic, slow/multi-source scraping, and
    distributed enumeration remain gaps.
  - Keep statuses honest: the shipped policy blocks by default, but a row stays
    `Partial` while legitimate traffic can still be affected or an uncovered
    path exists. A row becomes `Covered` only when the bundled default stops the
    attack without that caveat.
- `docs/cve-coverage.md`: no change; CVEs remain the intake path for signatures.

## 15. Phase 7 extensions: multi-agent and role-splitting defense

Phase 7 (`docs/decoy-phase7-multi-agent-defense.md`) extends behavioral
protection to counter multi-worker and role-splitting AI agents (such as a
Planner delegating reconnaissance and exploitation across separate workers or
IPs):

- **`protection.behavior.probing`**: Adds a fixed-size `ProbingEntry` to each
  tracked source (`256`-bit payload fingerprint Bloom filter + `64`-bit distinct
  rule bitset) observing non-rate-limited `RuleBlock`s (and detections under
  `mode: detection`). Identical retries collapse to one fingerprint; distinct
  fuzzing mutations across `min_rules` (default `2`) and `min_blocks` (default
  `8`), or `2 * min_blocks` distinct mutations on one rule, trigger
  `kunato_behavior_probing_flags_total` and a `probing.ban` (default `2m`)
  even when the worker never touches decoys.
- **`protection.behavior.under_fire`**: Adds a bounded `UnderFireTable`
  (`MAX_UNDER_FIRE_ROUTES = 256`, keyed by canonical path hash) tracking
  distributed `RuleBlock` bursts across distinct sources (`min_blocks: 12`,
  `min_sources: 2`, `window: 60s`). Once a route is under fire, any source that
  triggers a `RuleBlock` on that path is immediately banned (`under_fire.ban`,
  default `2m`) and counted in `kunato_behavior_under_fire_flags_total`; clean
  visitors sending normal requests to the same route are never affected.
- **Cross-IP `behavior.session.taint_ttl`**: Extends the bounded session table
  to record `tainted_until` / `tainted_by` whenever a source carrying a tracked
  session cookie reaches Tier-2 decoy engagement or a probing/sequence/
  under-fire ban (without requiring GeoIP). Other IPs presenting that cookie
  before `taint_ttl` expires receive one `SequenceKind::SessionTaint` (bit 8,
  weight `4.0`) continuity dimension.
- **Anti-Planner `protection.ban` wire controls**: `obfuscate_retry_after`
  (default `true`) decouples the HTTP `Retry-After` header on banned `429`
  responses from true remaining ban time using a deterministic value in
  `[retry_after_min, retry_after_max]` (defaults `30s..=90s`), while
  `probe_extension` (default `15s`, cooldown `30s`, capped at
  `ban_started + max_duration`) penalizes continuous ban polling. Internal
  `Decision::Banned` values and structured logs (`retry_after_ms`) retain the
  exact remaining time.

## 12. Rollout

1. **Phase 1 (implemented).** Per-source enumeration and auth observation,
   global auth observation, metrics, logs, tests, docs. Engine defaults are
   `enabled: true`; enumeration, auth, global auth, and sequence use `BLOCK`,
   while scraping stays at `LOG`.
2. **Phase 2 (shipped policy).** `rules.example.yaml` raises scraping to
   `BLOCK`, and `kunato init` omits the behavior block so the engine defaults
   apply. Bans, escalation, metrics, and logs are therefore exercised by default
   and in the integration tests. Operators lower a signal to `LOG` when a
   deployment cannot tolerate it: inspect `kunato_behavior_*` counters and logs,
   configure `client_ip` and `protection.allowlist` for shared egress, and tune
   the thresholds before raising it again.
3. **Phase 3 (partial).** Global auth `BLOCK` and the `200`-only `scraping`
   signal are available; scraping defaults to `LOG` to protect legitimate
   crawlers. A challenge, sliding window, configurable static exclusions, and
   account-creation failure bursts remain future work because their
   false-positive and availability tradeoffs differ.

Phase 1 acceptance criteria:

- the configuration parses, validates, rejects invalid patterns, and survives
  hot reload with the previous configuration on failure;
- HTTP/1.1, HTTP/2, HTTP/3, and non-`101` WebSocket handshake responses are
  observed, while local responses, errors, and `101` are not;
- enumeration, per-source authentication, and global authentication flags
  produce the documented logs and `kunato_behavior_*` counters;
- `enumeration.action: BLOCK` bans a source on the next request, escalates on a
  later flag, and resets the behavior window at the ban boundary;
- allowlisted sources, `protection.enabled: false`, and
  `--disable-protection` observe nothing;
- the unit, configuration, and integration tests from Section 10 pass;
- `docs/development.md`, `docs/DESIGN.md`, `rules.example.yaml`, `README.md`, and
  `docs/attack-coverage.md` are updated as described in Section 11.

## 13. Alternatives considered

- **Weighted suspicion score instead of explicit thresholds.** A score hides
  which condition fired and makes the log line hard to explain. Explicit
  counters and thresholds are easier to test, tune, and document.
- **Global ban instead of a global log-only window.** A global ban is trivially
  triggered by an attacker who wants to deny authentication traffic. The
  `global_auth` action therefore blocks only sources that contributed a recent
  failure, never every client, and can be lowered to `LOG` while tuning.
- **Sliding window instead of tumbling window.** A two-bucket window reduces the
  boundary effect but doubles the counter state and complicates tests. It is a
  reasonable Phase 3 change if operators observe boundary evasion.
- **Boxed behavior state instead of inline.** A `Box<BehaviorEntry>` would keep
  `Entry` small when behavior is disabled, but adds an allocation on the
  response path and an allocator header per tracked source. Inline state is
  simpler and still bounded at roughly 7 MB with the default 100 000-source cap.
- **Per-source action inherited from a single behavior action.** A single action
  cannot raise enumeration to `BLOCK` while leaving authentication in `LOG`
  mode, which is the recommended rollout. Per-signal actions are explicit and
  avoid an inheritance rule.

## 14. Open questions

- Should the scraping action become `BLOCK` by default once a verified-crawler
  exemption exists?
- What global mitigation is safe against distributed credential stuffing without
  letting an attacker deny authentication to everyone?
- Should a future version use the `WWW-Authenticate` response header to classify
  `401`s outside the configured path list?
- Should a future version count `403`/`400` responses or account-creation
  failures as additional probing signals?
- Is a two-bucket sliding window worth the extra state compared with the
  tumbling window proposed here?
