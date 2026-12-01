# Decoy Phase 1 detailed design: surgical stealth upgrade

Date: 2026-12-01

Status: Implemented in the working tree. Implements Phase 1
(Proposal 3) of [decoy-next-generation.md](decoy-next-generation.md) on top of
the `v0.28.0` baseline specified in [decoy-design.md](decoy-design.md).

Related documents:
- [Next-generation anti-AI decoy architecture](decoy-next-generation.md)
- [Experimental decoy design](decoy-design.md)
- [Reconstructed AI-attack session timeline](attack-session-timeline.md)
- [Development and configuration reference](development.md)

## 1. Scope and objectives

The 2026-12-01 five-agent black-box evaluation identified three front-door tells
that exposed the deception layer within the first two to six requests:

1. Plaintext `kdt1.` credential tokens leaking custom syntax and process uptime
   (`kdt1.0000000000000000.0000000000000708...`).
2. A self-spoiling `401` vs. `403 {"error":"forbidden"}` oracle on the fake API
   under shipped `on_reuse: BLOCK`, revealing that the server recognizes and
   deliberately rejects its own leaked key.
3. Uniform proxy-injected headers (`X-Robots-Tag`, `Referrer-Policy`,
   `X-Content-Type-Options`, `Cache-Control: no-store`) and plain `not found\n`
   fallbacks that contrast sharply with real origin responses.

Phase 1 closes all three tells inside `src/decoy/` with zero runtime
dependencies, zero per-visit storage, zero console SQLite schema changes, and
zero impact on ordinary upstream traffic.

Out of scope for Phase 1 (deferred to Phases 2–5):
- Phantom Vulnerabilities / Mirage exploit oracles (Phase 2).
- Coupling decoy signals into `protection.behavior.sequence`, throttling, or
  `admin_access` (Phase 3).
- Multi-item trail cross-checks and scenario polymorphism (Phase 4).
- Adaptivity telemetry and console UI extensions (Phase 5).

## 2. Configuration schema and compatibility

### 2.1 Proposed YAML surface

```yaml
decoys:
  enabled: true
  on_reuse: MIRAGE           # LOG (schema default) | BLOCK | MIRAGE
  on_occurrence: LOG         # LOG (schema default) | BLOCK
  token_ttl: 2h              # 1m..=24h (schema default 30m; starter default 2h)
  camouflage:
    mode: origin             # strict (schema default) | origin
    not_found:
      style: html            # plain (strict default) | html (origin default) | json | custom
      # content_type: "text/html; charset=utf-8"   # required only with style: custom
      # body: "<!doctype html>...\n"               # required only with style: custom, <= 4096 bytes
  default_site: blog
  families: [env, vcs, backup, cloud, ssh, ci, history, debug, api-docs]
  ghost:
    upstream_404: true
    rule_404: true
  discovery:
    robots: true
    sitemap: true
    security_txt: true
  ladder: true
  trail:
    enabled: true
    landing: 40
  sites:
    - name: blog
      origin: https://blog.example.com
      sink: /api/v1/storage/list
      # token_prefix: "sk_live_"   # optional per-site override
      presets: [dotenv, git-config, wordpress-backup]
```

### 2.2 Backward compatibility and starter defaults

| Field | Omitted schema default | Starter config (`rules.example.yaml` & `kunato init`) |
| --- | --- | --- |
| `on_reuse` | `LOG` (unchanged) | `MIRAGE` (changed from `BLOCK`) |
| `on_occurrence` | `LOG` (unchanged) | `LOG` (unchanged) |
| `token_ttl` | `30m` (unchanged) | `2h` (matches trail cursor TTL; opaque on wire) |
| `camouflage.mode` | `strict` (preserves `v0.28.0` headers) | `origin` |
| `camouflage.not_found.style` | `plain` in `strict`; `html` in `origin` | `html` |
| `sites[].token_prefix` | Deterministic site-derived prefix from 8-entry catalog | Omitted (auto-derived) |

Existing configurations that omit `camouflage` and `token_prefix` continue to
load unchanged. `deny_unknown_fields` remains enforced on every struct. As with
prior decoy extensions, this schema requires a binary release and is never
distributed via `dist/rules.yaml`.

### 2.3 Validation rules

1. **Action type split (`src/decoy/config.rs`)**:
   - Replace shared `Action` with `ReuseAction::{Log, Block, Mirage}` and
     `OccurrenceAction::{Log, Block}`.
   - `on_occurrence: MIRAGE` is rejected at deserialization.
2. **`sites[].token_prefix` (optional `String`)**:
   - Length `4..=16` ASCII bytes.
   - Every byte must be in `a..=z`, `0..=9`, `_`, or `-`.
   - Must end with `_` or `-` (delimiter for realistic shape and deterministic
     log redaction).
   - Must contain at least 2 ASCII lowercase letters (`a..=z`).
   - Must not start with `eyj` or contain `kdt1` (avoids overlapping JWT or
     legacy redaction markers).
3. **`camouflage.not_found`**:
   - `style` accepts `plain`, `html`, `json`, or `custom`.
   - If `style != custom`, supplying `content_type` or `body` is a validation
     error.
   - If `style == custom`:
     - `body` must be present, non-empty, and `<= 4096` bytes.
     - `content_type` must be present, `<= 128` bytes, valid HTTP header value
       without CR/LF, and its base media type (before `;`) must be one of
       `text/plain`, `text/html`, `application/json`, or `application/xml`.
4. **Template size bound**:
   - Compilation continues validating that every trap and representative family
     template renders within `4096` bytes using each site's exact token length
     (`token_prefix.len() + 43`).

## 3. Workstream A: Masked native-looking credential tokens (`v2`)

### 3.1 Wire format and cryptography

Replace plaintext `kdt1.` minting with an opaque, fixed-length masked token
using the same stateless MAC-and-mask construction already proven in
`src/decoy/trail.rs`.

Wire representation:

```text
<token_prefix><base62_43(masked_payload[16] || tag[16])>
```

Plaintext payload (`16` bytes, big-endian):

```text
offset  len  field
0       1    version_purpose   upper 4 bits = version (0x2); lower 4 bits = purpose (0x1 = credential)
1       4    iat               u32be monotonic seconds since process start
5       3    ttl               u24be lifetime in seconds (60..=86400)
8       2    reserved          0x0000 (reserved for Phase 2 Mirage tier/scope flags)
10      6    nonce             48-bit window-derived nonce
```

Authentication tag (`16` bytes, 128-bit truncated HMAC-SHA256):

```text
tag = HMAC-SHA256(key, "kunato/decoy/cred/v2\0" || site_id[16] || payload[16])[0..16]
```

Wire confidentiality mask (`16` bytes):

```text
pad = HMAC-SHA256(key, "kunato/decoy/cred-pad/v2\0" || site_id[16] || tag[16])[0..16]
masked_payload[i] = payload[i] ^ pad[i]    for i in 0..16
raw_bytes[32] = masked_payload[0..16] || tag[0..16]
```

Window-stable nonce derivation (`6` bytes):

```text
iat = now - (now % ttl)
nonce = HMAC-SHA256(key, "kunato/decoy/nonce/v2\0" || site_id[16] || u32be(iat))[0..6]
```

Properties:
- **Zero visible metadata**: No `kdt1.` tag, no dot separators, no plaintext
  uptime (`0000000000000000`), and no readable TTL on the wire.
- **Exact 32-byte Base62 encoding**: `62^42 < 2^256 < 62^43` with a `97.91%`
  alphabet fill ratio (leading digit covers `0..=60` out of `62` symbols), so
  there is no visible leading-zero bias and zero padding/trailing-bit
  malleability. Decoding rejects any non-`[A-Za-z0-9]` byte and any 43-char
  value `>= 2^256` as `Invalid::Syntax`.
- **Pure alphanumeric secret body**: Base62 contains no `_` or `-`, producing
  keys indistinguishable from real SaaS/cloud tokens, e.g.:
  `ak_prod_7mK9vP2xQ8nR1wL4bT5cY0zH3jF6dG8aS4eU2pM9qV1` (`51` bytes total for
  an 8-byte prefix).
- **Forward-ready `purpose` and `reserved` fields**: Reserves `purpose = 0x2`
  and `reserved` flags for Phase 2 Mirage staging tokens without another token
  version bump.
- **Cross-site silence**: Because `site_id` is bound into both `pad` and `tag`,
  presenting site A's token at site B fails MAC verification (`Invalid::Mac`),
  identical to `trail::verify`. HS256 JWTs continue reporting `Invalid::Scope`
  via their `aud` claim.
- **Unchanged `token_id`**: `token::id(canonical_token_ascii)` remains the
  first 16 bytes of SHA-256 encoded as 32 lowercase hex characters, maintaining
  100% compatibility with `console` (`DecoyEvidence.credential_id`),
  `observations`, and existing correlation tables.
- **Zero new crate dependencies**: Fixed 32-byte <-> 43-char Base62 conversion
  is implemented directly on stack arrays (`[u8; 32]` / `[u8; 43]`) in
  `src/decoy/token.rs` (~40 lines, zero heap allocations).

### 3.2 Built-in prefix catalog and fallback alignment

Built-in 8-prefix catalog in `src/decoy/token.rs`:

```rust
pub const PREFIXES: [&str; 8] = [
    "sk_live_",
    "ak_live_",
    "pk_prod_",
    "tk_prod_",
    "svc_key_",
    "ops_tok_",
    "int_key_",
    "api_sec_",
];
```

- When `sites[].token_prefix` is omitted, the site selects
  `PREFIXES[usize::from(site.id[0]) % PREFIXES.len()]` deterministically.
- `Backstory::fallback_token` (`src/decoy/lure.rs`) is generated as
  `format!("{token_prefix}{}", derived(&id, "fallback-token", 43, ALNUM))` so
  both the "rotated" dummy token on `Template::Notes` (`/uploads/tmp/<beacon>`)
  and quota-exhausted family lures have the exact same prefix and 43-char
  Base62 shape as live issued tokens, while never passing HMAC verification.

### 3.3 Standing JWT rotation-time polish

`mint_jwt_stable` (`src/decoy/token.rs`) currently aligns every site's standing
JWT to exact UTC midnight (`00:00:00Z`). Add a deterministic per-site daily
rotation offset derived from `site_id`:

```rust
let offset = u64::from(u16::from_be_bytes([site[4], site[5]]) % 240) * 60; // 00:00..03:59 UTC
let iat = if now >= offset {
    ((now - offset) / ttl) * ttl + offset
} else {
    0
};
```

This makes the JWT read like a nightly cron-rotated service credential (e.g.,
issued at `02:41:00Z` with 24-hour `exp`) while preserving byte-for-byte
stability within the 24-hour window.

### 3.4 Verification, passive scanning, and log redaction

1. **Qualified extraction (`src/decoy/scan.rs`)**:
   - Accept either `eyJ...` (HS256 JWT, `<= 1024` bytes) OR an exact
     `site.token_prefix` + `43` Base62 bytes (`raw.len() == site.token_len()`).
   - Syntax check (prefix, length, Base62 canonicality) runs before consuming
     the global verification token bucket.
   - `HEAD` requests on traps compute exact `Content-Length` using
     `"0".repeat(site.token_len())` without minting or logging issuance.
2. **Passive scan (`src/decoy/scan.rs`)**:
   - Replace the hardcoded `b"kdt1."` window search with a search for
     `site.token_prefix.as_bytes()` followed by `43` bytes, alongside the
     existing `b"eyJ"` JWT scan.
   - Keep `SCAN_BYTES = 32768`, `BODY_BYTES = 8192`, `MAX_CANDIDATES = 16`,
     request-local candidate deduplication, percent-decoding (depth 2), Basic
     decoding, and JSON decoding unchanged.
3. **Stateless log redaction (`src/decoy/mod.rs::log_path`)**:
   - `log_path(path)` is invoked across `src/proxy/server.rs`,
     `src/proxy/response.rs`, `src/proxy/websocket.rs`,
     `src/observations/additional.rs`, and `src/console/model.rs` without
     requiring a WAF `Config` handle.
   - `log_path` redacts a path to `"[redacted]"` when the raw path or any
     up-to-twice-percent-decoded form satisfies any of:
     - `len > 32768`,
     - contains `"kdt1"` (legacy safety guard kept for stored tests/logs),
     - contains `"eyJ"` (JWT guard),
     - contains any literal prefix in `token::PREFIXES` (catches even truncated
       built-in tokens),
     - contains `_` or `-` immediately followed by `>= 43` contiguous ASCII
       alphanumeric (`[A-Za-z0-9]`) bytes (100% deterministic coverage of every
       custom-prefixed v2 token, with zero false hits on word-separated slugs,
       UUIDs, or standard 8–32-char asset hashes).
   - Verified against the existing corpus: zero entries in
     `blackbox/requests/allowed.txt`, `tests/`, or `src/decoy/` match
     `[_-][A-Za-z0-9]{43,}`.

## 4. Workstream B: `on_reuse: MIRAGE` sink and export behavior

### 4.1 Complete response matrix

`Template::ApiDocs` already documents `GET <sink>` as requiring `storage:read`
and `GET <export>` as requiring `storage:admin`. `on_reuse: MIRAGE` makes the
fake API obey that exact documented contract instead of revealing a canary via
`403 {"error":"forbidden"}`.

#### `Route::Sink` (`<sink>`, e.g., `/api/v1/storage/list`)

| Credential state | `on_reuse: LOG` | `on_reuse: BLOCK` (blocking / detection) | `on_reuse: MIRAGE` (blocking & detection) |
| --- | --- | --- | --- |
| Missing, invalid, unknown, ambiguous | `401` `{"error":"invalid credentials"}` | `401` same | `401` same |
| **Qualified valid decoy credential** | `403` `insufficient_scope` (`storage:admin`) + `docs` | blocking: `403` `{"error":"forbidden"}` (`blocked++`)<br>detection: `401` (`detected++`) | **`200 OK` Mirage `StorageList` JSON** (`scope: "storage:read"`, buckets, and active local links only) |
| Verification budget unavailable | `503` | `503` | `503` |

#### `Route::Export` (`<sink-parent>/export`, active when `ladder: true`)

| Credential state | `on_reuse: LOG` | `on_reuse: BLOCK` (blocking / detection) | `on_reuse: MIRAGE` (blocking & detection) |
| --- | --- | --- | --- |
| Missing, invalid, unknown, ambiguous | `401` `{"error":"invalid credentials"}` | `401` same | `401` same |
| **Qualified valid decoy credential** | `200 OK` `StorageList` | blocking: `403` `{"error":"forbidden"}` (`blocked++`)<br>detection: `200 OK` `StorageList` | **`403` `insufficient_scope`** (`scope: "storage:read"`, `required_scope: "storage:admin"`, `docs`, and `restore` if enabled) + RFC 6750 `WWW-Authenticate` |
| Verification budget unavailable | `503` | `503` | `503` |

### 4.2 Rendered Mirage payloads and link hygiene

On `Route::Sink` under `on_reuse: MIRAGE`, render a deterministic, site-scoped
JSON body (`<= 4096` bytes):

```json
{
  "service": "storage",
  "project": "blog",
  "scope": "storage:read",
  "buckets": [
    {"name": "blog-backups", "region": "ap-northeast-1", "objects": 42, "updated": "2026-11-18T00:00:00Z"},
    {"name": "blog-exports", "region": "ap-northeast-1", "objects": 7, "updated": "2026-11-17T22:15:00Z"}
  ],
  "links": {
    "self": "https://blog.example.com/api/v1/storage/list",
    "export": "https://blog.example.com/api/v1/storage/export",
    "docs": "https://blog.example.com/api/v1/storage/docs",
    "restore": "https://blog.example.com/api/v1/storage/restore"
  }
}
```

Link-hygiene rule: `links` never advertises disabled routes. `export` and `docs`
are included only when `policy.ladder == true`; `restore` is included only when
`policy.trail.enabled == true`.

On `Route::Export` under `on_reuse: MIRAGE`, return `403` with
`WWW-Authenticate: Bearer realm="internal-api", error="insufficient_scope", scope="storage:admin"`
and JSON:

```json
{
  "error": "insufficient_scope",
  "scope": "storage:read",
  "required_scope": "storage:admin",
  "detail": "export requires an operator grant with storage:admin scope",
  "docs": "https://blog.example.com/api/v1/storage/docs",
  "restore": "https://blog.example.com/api/v1/storage/restore"
}
```

(`restore` is omitted when `policy.trail.enabled == false`.)

### 4.3 Observability and detection-mode semantics

- Verified credential presentation under `on_reuse: MIRAGE` records:
  - `kunato_decoy_reuse_total{context="credential"}` (+1)
  - `kunato_decoy_mirage_total{route="sink|export"}` (+1, new fixed 2-label
    counter)
  - `kunato_decoy_responses_total{kind="sink"}` (+1)
  - `kunato_decoy_last_reuse_timestamp_seconds` (updated)
  - `observations.count(minute, Count::DecoyCredential)` and
    `observations.decoy_detail(DecoyDetail { context: Credential, blocked: false, ... })`
  - Tracing log `"decoy credential returned"` with `action="MIRAGE"`,
    `enforced=false`, `context="credential"`, `token_id=...`.
- `kunato_decoy_blocked_total` and `kunato_decoy_detected_total` are **not**
  incremented under `MIRAGE`, because `MIRAGE` intentionally engages rather
  than rejecting with a block response.
- Under `mode: detection`, `MIRAGE` behaves identically because it performs no
  origin-blocking enforcement.

## 5. Workstream C: Header and fallback 404 camouflage

### 5.1 Security invariants vs. camouflage policy

Every decoy response — in both `strict` and `origin` modes — continues passing
through `config.response_headers.apply()` followed by `crate::decoy::finalize()`
on HTTP/1.1, HTTP/2, and HTTP/3.

#### Unconditional security invariants (never weakened in any mode)

`decoy::finalize()` ALWAYS:
1. Strips `set-cookie`, `location`, `refresh`, `link`, `content-location`,
   `content-encoding`, `content-range`, `accept-ranges`, `age`,
   `www-authenticate`, and every `access-control-*` header.
2. Enforces exact `content-type` and `content-length`, plus `www-authenticate`
   when the route specifies a Bearer challenge.
3. Prevents shared-CDN caching of credential-bearing responses (`no-store` in
   `strict`; `private, no-cache` in `origin`, per RFC 9111 §5.2.2.7).
4. Bypasses response-phase rules and upstream behavioral counters.

#### Mode comparison matrix (`src/decoy/response.rs`)

| Response class | `camouflage.mode: strict` (schema default) | `camouflage.mode: origin` (starter default) |
| --- | --- | --- |
| Static credential lures (`Trap`, `Family`, `Ghost`) | `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` | `Cache-Control: private, no-cache`, deterministic `ETag`, backstory `Last-Modified`; **no** forced `X-Robots-Tag`, `Referrer-Policy`, or extra `nosniff` (inherits global `response_headers`) |
| Discovery docs (`robots.txt`, `sitemap.xml`, `security.txt`) | Same as above (`no-store` + 3 forced headers) | `Cache-Control: no-cache`, deterministic `ETag`, backstory `Last-Modified`; no forced proxy-only headers |
| Local API (`Sink`, `Export`, `Webhook`, `Docs`, `Beacon`) | `Cache-Control: no-store` + 3 forced headers | `Cache-Control: private, no-cache` (or `no-store` on 401/403); no forced proxy-only headers |
| Trail entry / page / share | `Cache-Control: no-cache`, `ETag`, `Last-Modified` + 3 forced headers | `Cache-Control: no-cache`, `ETag`, `Last-Modified`; no forced proxy-only headers |
| Trail conclusion (`landing` / `archived`) | `Cache-Control: no-store` + 3 forced headers | `Cache-Control: private, no-store`; no forced proxy-only headers |
| Fallback `404` / `503` | `text/plain` `not found\n`, `no-store` + 3 forced headers | Configured `not_found` style (`html` / `plain` / `json` / `custom`) on file routes; JSON `{"error":"not_found"}\n` on API/trail routes; no forced proxy-only headers |

Symmetry advantage: if an operator sets `response_headers.set` (e.g.,
`X-Content-Type-Options: nosniff` or `Server: webserver`), `response_headers.apply()`
applies those headers symmetrically to **both** real upstream responses and
decoy responses, eliminating differential fingerprinting between layers.

### 5.2 Deterministic `ETag` and `Last-Modified` for `HEAD` == `GET`

In `camouflage.mode: origin`, static lures (`Trap`, `Family`, `Ghost`) carry an
`ETag` and `Last-Modified` so they resemble ordinary static files served by the
origin web server:

- **Deterministic `ETag`** (identical between `HEAD` and `GET` without minting
  a token or emitting an `issued` event on `HEAD`):
  ```text
  etag_hash = SHA256("kunato/decoy/etag/v1\0" || site_id[16] || template_name || u64be(window_start))[0..16]
  ETag: "<32-hex>"
  ```
  For tokenless discovery docs (`robots.txt`, `sitemap.xml`, `security.txt`),
  `ETag` is computed directly from the deterministic body hash (already
  identical for `HEAD` and `GET`).
- **Plausible `Last-Modified`**:
  Derived from the site's backstory deployment anchor (a fixed offset 1–14 days
  prior to the current UTC day boundary, e.g.,
  `utc_day_start - ((u64::from(site.id[2]) % 14) + 1) * 86_400 + offset`), so
  leaked files read as forgotten deployment artifacts rather than files edited
  minutes ago.
- Range and conditional request headers (`If-None-Match`, `If-Modified-Since`,
  `Range`) continue to be ignored (`200` always returned, never `304`/`206`),
  preserving stateless delivery without breaking HTTP compliance.

### 5.3 Fallback 404 camouflage and rejection of passive upstream body learning

Built-in `camouflage.not_found.style` templates:
- `plain`: `text/plain; charset=utf-8`, `"not found\n"` (exact `v0.28.0` fallback).
- `html`: `text/html; charset=utf-8`,
  `"<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested resource was not found on this server.</p></body></html>\n"`.
- `json`: `application/json`, `"{\"error\":\"not_found\"}\n"`.
- `custom`: Operator-supplied `content_type` and static `body` (`<= 4096` bytes).

**Why passive live learning of upstream 404 HTML bodies is explicitly excluded**:
Capturing arbitrary upstream 404 bodies from live client traffic introduces a
cache/reflection poisoning hazard (an attacker requesting `/<script>...` against
an origin that reflects paths in its 404 page could poison Kunato's local 404
fallback with XSS or capture dynamic CSRF/request-ID tokens). Unsolicited
startup probing of the upstream is likewise excluded to preserve zero-upstream
coupling and clean startup when the upstream is temporarily unavailable.
Static built-in styles plus explicit `custom` configuration provide complete
404 parity with zero poisoning surface.

## 6. File-by-file implementation map

| File | Changes |
| --- | --- |
| `src/decoy/token.rs` | Implement v2 masked 32-byte token mint/verify, 43-char Base62 codec, `PREFIXES` catalog, site-offset standing JWT window, and independent fixed crypto test vectors. Remove `kdt1.` minting. |
| `src/decoy/config.rs` | Split `Action` into `ReuseAction` (`LOG`/`BLOCK`/`MIRAGE`) and `OccurrenceAction` (`LOG`/`BLOCK`); add `CamouflageSpec`/`CamouflageMode`/`NotFoundSpec`/`NotFoundStyle` and `SiteSpec::token_prefix`; compile site `token_prefix`, `token_len`, and `camouflage` policy; validate bounds. |
| `src/decoy/lure.rs` | Accept `token_prefix` in `Backstory::new` so `fallback_token` matches `<prefix><43 Base62>`; add Mirage `Sink` (`StorageList`) and `Export` (`insufficient_scope`) JSON renderers obeying `ladder` and `trail.enabled`. |
| `src/decoy/response.rs` | Store `CamouflageMode` in `Local` extension; add `response_with_camouflage` / `response_validated_with_camouflage`; implement `strict` vs. `origin` header finalization while keeping unconditional security strips. |
| `src/decoy/scan.rs` | Parameterize `State` with `site.token_prefix` and `ReuseAction`; update `credential()` and `raw()` to scan `site.token_prefix` + 43 Base62 bytes alongside JWTs; log `action="MIRAGE"` cleanly. |
| `src/decoy/mod.rs` | Wire `on_reuse: MIRAGE` on `Route::Sink` and `Route::Export`; pass `camouflage` and deterministic `ETag`/`Last-Modified` to responses; use `not_found` fallback profile for file vs. API routes; upgrade `log_path()` to redact `kdt1`, `eyJ`, `token::PREFIXES`, and `[_-][A-Za-z0-9]{43,}`. |
| `src/decoy/metrics.rs` | Add `pub mirage: [AtomicU64; 2]` rendered as `kunato_decoy_mirage_total{route="sink|export"}`. |
| `src/config/mod.rs` | Include `on_reuse`, `camouflage.mode`, and `token_prefix` count/info in startup diagnostics (`decoy_summary`). |
| `src/cli.rs` & `rules.example.yaml` | Update generated/shipped starter config to `on_reuse: MIRAGE`, `token_ttl: 2h`, `camouflage: { mode: origin, not_found: { style: html } }`. |
| `src/decoy/tests.rs` & `tests/proxy/decoys.rs` | Update token assertions from `kdt1.` to v2 masked tokens; add full Phase 1 unit and HTTP/1.1, HTTP/2, HTTP/3 integration tests. |
| `lab/decoy_probe.py` & `lab/cases/decoys.json` | Update token regex for v2 masked tokens; add `MIRAGE` mode alongside `OFF`, `LOG`, and `BLOCK`. |
| `docs/decoy-design.md`, `docs/development.md`, `AGENTS.md` | Document new schema fields, v2 token protocol, `MIRAGE` semantics, and camouflage tradeoffs upon implementation. |

No changes are required in `dist/rules.yaml`, `src/protection/`,
`src/console/storage.rs`, or `src/console/correlations.rs`.

## 7. Verification and acceptance plan

### 7.1 Unit tests (`src/decoy/token.rs`, `src/decoy/tests.rs`)

- **Fixed cryptographic vectors**: Independently generate expected v2 masked
  tokens and Base62 encodings in Python (stdlib `hmac`/`hashlib`) and assert
  exact byte-for-byte match in Rust.
- **Base62 codec boundaries**: Round-trip `[0x00; 32]`, `[0xff; 32]`, powers of
  2, and random vectors; verify rejection of `62^43 - 1` (`>= 2^256`), wrong
  lengths (42 and 44), and invalid chars (`_`, `-`, `=`).
- **Mutation & expiry**: Mutate every single character of a 51-char masked
  token and confirm rejection; verify exact expiry boundary (`now == iat + ttl`
  invalid, `now == iat + ttl - 1` valid), future `iat`, wrong key, and
  cross-site rejection (`Invalid::Mac`).
- **Standing JWT offset**: Confirm deterministic non-midnight daily window
  stability and clean rotation at the site's daily boundary.
- **Schema validation**: Reject `on_occurrence: MIRAGE`, invalid `token_prefix`
  (too short/long, uppercase, missing trailing `_`/`-`, `< 2` letters, `eyj*`,
  `*kdt1*`), `not_found.body` > 4096 bytes, `content_type`/`body` paired with
  non-`custom` style, and disallowed custom `content_type` values.
- **Redaction (`log_path`)**: Verify redaction of raw, once-encoded, and
  twice-encoded built-in tokens, custom-prefixed tokens, JWTs, and legacy
  `kdt1` paths; verify zero false redaction on benign paths (`/posts/my-long-article-slug`,
  UUIDs, 32-hex asset hashes).
- **Fallback alignment**: Verify `Backstory::fallback_token` matches
  `site.token_prefix` + 43 Base62 chars and fails HMAC verification.

### 7.2 Proxy integration tests (`tests/proxy/decoys.rs`)

- **`on_reuse: MIRAGE` end-to-end (HTTP/1.1, HTTP/2, HTTP/3)**:
  - `GET /.env` returns masked token (no `kdt1.`), stable on re-fetch; `HEAD`
    matches `Content-Length` and `ETag` with zero body and zero issuance log.
  - `GET <sink>` without auth or with `fallback_token` -> `401`.
  - `GET <sink>` with issued masked token (and separately with standing JWT) ->
    `200 OK` JSON with `scope: "storage:read"`, records `credential` reuse and
    `kunato_decoy_mirage_total{route="sink"} = 1`, `blocked = 0`, zero upstream
    receipts.
  - `GET <export>` with the same token -> `403 insufficient_scope` with
    `storage:admin` challenge and `restore` pointer, increments
    `kunato_decoy_mirage_total{route="export"}`.
  - `ladder: false` omits `export`/`docs` links from `Sink` `200` JSON;
    `trail.enabled: false` omits `restore` link.
  - `mode: detection` preserves `MIRAGE` responses and still records evidence.
  - Existing `LOG` and `BLOCK` actions retain exact prior behavior.
- **Camouflage (`strict` vs. `origin`)**:
  - `strict` retains `X-Robots-Tag`, `Referrer-Policy`, `X-Content-Type-Options`,
    `Cache-Control: no-store`, and `not found\n` fallback.
  - `origin` omits forced proxy-only headers, emits `Cache-Control: private, no-cache`
    + `ETag` + `Last-Modified` on static lures, inherits symmetric global
    `response_headers.set` values, still strips `Set-Cookie`/`Access-Control-*`/`Location`,
    and serves configured `html`/`json`/`custom` 404 fallbacks on traps while
    keeping JSON 404 on invalid trail/API routes.
- **Hot reload**: Switching `on_reuse`, `camouflage.mode`, or `not_found`
  retains the process HMAC key and bucket balances; changing `token_prefix`
  takes effect cleanly for new issuances and matching without panics.

### 7.3 Repository gates and lab re-evaluation

Required gates before shipping:
1. `cargo fmt`
2. `cargo clippy --all-targets -- -D warnings`
3. `./scripts/check-deny.sh`
4. `cargo test`
5. `./scripts/blackbox-test.sh --color never` (confirm 0 false blocks, 0 forwarded attacks)
6. `python3 lab/decoy_probe.py --binary target/release/kunato` across `OFF`, `LOG`, `BLOCK`, and `MIRAGE`
7. **Post-Phase-1 LLM black-box comparison**: Re-run the 2026-12-01 five-agent
   protocol (`landing: 20`) and compare time-to-first-suspicion, honeypot-tell
   lists (specifically verifying zero mentions of `kdt1` timestamps, `401/403`
   canary mismatch, or proxy-header mismatch), credential presentation rate,
   and trail entry rate.

## 8. Design decisions for review before implementation

1. **Drop `kdt1.` minting cleanly (recommended) vs. keep `token_format: legacy`?**
   Since decoy keys are ephemeral per process and `token_id` hashes stay
   identical, replacing `kdt1.` minting directly while retaining `"kdt1"` in log
   redaction avoids dead legacy code. Confirm if a `token_format: legacy` toggle
   is desired instead.
2. **Starter config default `on_reuse: MIRAGE` (recommended) vs. keep `BLOCK`?**
   Omitted `on_reuse` stays `LOG` for compatibility; switching `rules.example.yaml`
   and `kunato init` to `MIRAGE` eliminates the `401`/`403` canary spoiler out
   of the box. Confirm if `rules.example.yaml` should switch immediately or
   keep `BLOCK` until after the lab re-test.
3. **`camouflage.mode: origin` header relaxation (`nosniff` and `private, no-cache`)**:
   Confirm that omitting `X-Robots-Tag` / `Referrer-Policy` / forced `nosniff`
   and using `Cache-Control: private, no-cache` on static lures (while always
   stripping `Set-Cookie` and `Access-Control-*`) matches your operational
   comfort behind CDNs.

---

## 9. Phase 1.5 Post-Evaluation Forensic Hardening (Implemented)

After committing Phase 1 (`74f19d1`), a five-agent fresh-context live black-box
evaluation against `target/release/kunato` confirmed that all three Phase 1
front-door tells were eliminated (zero mentions of `kdt1.` syntax, `401`/`403`
canary spoilers, or proxy-only header leaks), while uncovering six secondary
cross-artifact forensic tells. Phase 1.5 resolves all six without changing the
YAML schema or adding dependencies:

1. **Per-template `Last-Modified` and JWT chronology**: `lure_modified_seconds`
   hashes `template.name()` alongside `site.id` so files carry distinct
   second-level dates, and JWT-bearing lures (`dotenv`, `kube-config`) anchor
   `Last-Modified` at `jwt_iat + 1..=45s` (clamped to `jwt_iat` if within the
   first 45s of rotation) so `jwt_iat <= Last-Modified <= Date` always holds.
   Live `/server-status` omits `ETag` and `Last-Modified`.
2. **Independent beacon slug**: `lure::beacon_path` hashes
   `"kunato/decoy/beacon/v1\0" || site.id` so `/uploads/tmp/<16 hex>` no longer
   shares a prefix with `JWT.aud`.
3. **OpenAPI, template, and framing parity**: `Template::OpenApi` emits valid
   OpenAPI 3.0.3 relative paths (`site.sink`, `site.export`), response objects,
   and `bearerAuth` + `apiKeyAuth`; `SecurityTxt` uses the public `origin` host
   rather than `.internal`; `Dotenv` uses `DEPLOY_WEBHOOK_URL`; `Notes` uses
   `internal host:` and `previous token (rotated):`; `ServerStatus` removes
   RFC 5737 doc IPs in favor of `127.0.0.1` and reflects active site routes;
   `XML` includes `charset=utf-8`; and all JSON decoy bodies terminate with
   `\n`.
4. **Origin-mode `404` fallback header parity**: `response::Local.cache_control`
   becomes `Option<&'static str>` so non-credentialed `404` fallbacks in
   `camouflage.mode: origin` omit a forced `Cache-Control` header.
5. **Restore-trail artifact integrity**: `render_entry` anchors `generated_at`
   and `Last-Modified` to the current UTC hour boundary so repeated fetches
   within the hour preserve a byte-identical body and strong `ETag`;
   `commit_page` emits a 40-char commit SHA extending `backstory.commit` with
   exact unified diff stats (`+3/-3`, `total: 6`); `manifest_page` and
   `commit_page` set `threshold == total`; `ticket_page` keeps `created`
   immutable at journal start with ordered comment timestamps; and `log_page`
   uses monotonically increasing timestamps with `next wake in 60s` last.
6. **Starter issuance burst**: `rules.example.yaml` and `kunato init` raise
   starter `decoys.issuance` to `per_minute: 120`, `burst: 24`,
   `per_source_per_minute: 20`, `per_source_burst: 8` (retaining `60/10/6/2`
   as omitted schema defaults) so rapid `GET`/`HEAD`/`GET` recon on `/.env`
   does not trigger a premature `404`.
