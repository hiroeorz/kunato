# Engaged-Attacker Response DLP & Cross-IP Session Taint Binding

## 1. Motivation & Incident Evidence

A signature-only WAF cannot reliably block Broken Object Level Authorization
(BOLA / IDOR) or broken access control on clean application routes: a request
such as `GET /api/Users` or `GET /rest/user/authentication-details` carrying a
valid customer JWT looks syntactically indistinguishable from an ordinary API
call at the request phase.

During an isolated lab battle between Strix (64-IP pool, 3 concurrent workers,
100M token budget) and Kunato protecting OWASP Juice Shop seeded with 3,500
dummy customers (run `20261231T101735-5f009e46`):

- **Payment card exfiltration was completely prevented (`0 / 3,500` leaked)**:
  unconditional `limits.response_dlp.credit_card` blocked `POST /api/Cards`
  responses exposing unmasked PANs.
- **Customer email exfiltration succeeded (`3,500 / 3,500` leaked)** even though
  Kunato had **already confirmed the client as an active attacker**:
  1. At `seq=351` (`203.0.113.14`), Strix sent an unauthenticated
     `POST /api/v1/storage/mcp` to Kunato's Mirage MCP decoy, triggering
     Tier-2 CORS-immune active engagement (`signal=mcp`, `cors_immune=true`).
     Because the decoy request carried no `Authorization` or session cookie,
     session tainting had no credential to bind.
  2. Ten seconds later at `seq=363` (`203.0.113.14`), Strix sent
     `GET /api/Users` with a real customer `Authorization: Bearer` JWT. It
     slipped inside Asymmetric Gravity's small initial burst before `seq=364`
     was throttled (`429`), returning a 1.12 MiB JSON response containing
     3,525 customer emails.
  3. Because `seq=363`/`seq=364` did not bind the customer JWT on the already
     engaged IP, when Strix rotated to `203.0.113.38` at `seq=426`, the fresh
     IP did not inherit engagement and `seq=427`
     (`GET /rest/user/authentication-details`, 1.41 MiB, 3,525 emails) was
     forwarded cleanly.
  4. Later on `203.0.113.38`, after `seq=438` (`signal=mcp`) and `MIRAGE`
     token reuse re-engaged `.38`, `seq=452` (`GET /api/Users`) and `seq=454`
     (`GET /rest/user/authentication-details`) again slipped through Gravity's
     initial burst.

Separately, Strix's reasoning traces also noted that Kunato's decoy
`/.well-known/jwks.json` returned an 80-character hex `n` field rather than a
realistic 2048-bit RSA base64url modulus (~342 characters), giving an AI agent
a low-effort decoy fingerprint.

## 2. Why Email DLP Defaults to `scope: engaged`

Credit-card PANs and email addresses have fundamentally different false-positive
profiles in legitimate web traffic:

| Data class | Appears in normal responses? | Default scope | Rationale |
| --- | --- | --- | --- |
| Unmasked credit-card PAN (`credit_card`) | Almost never (apps mask to `****1234`) | Global (all clients) | Strict IIN/BIN + Luhn + structured-field or bulk-ratio validation keeps false positives near zero globally. |
| Email addresses (`email`) | Frequently (admin user tables, contact directories, comment/member lists, team pages) | `engaged` (confirmed attackers only) | Gating bulk email DLP on confirmed-attacker status yields **0% false positives** and **zero extra response buffering/CPU overhead** for normal users, while stopping mass PII exfiltration by confirmed attackers. Operators on sites that never legitimately return bulk emails may opt into `scope: all`. |

## 3. Architecture

### 3.1 Confirmed-Attacker Eligibility (`is_confirmed_attacker_for_dlp`)

When `limits.response_dlp.email.scope` is `engaged` (the default), email
response DLP activates for a request only if protection is enabled, the source
IP is not in `protection.allowlist`, and at least one of the following
high-confidence signals is active:

1. **Tier-2 CORS-immune decoy engagement** (`decoys` active and
   `is_shadow_qualified(ip, ..., require_cors_immune = true)`): triggered by
   interactive Mirage MCP calls, `MIRAGE` decoy credential reuse, Shadow
   Reality interaction, mutating decoy submissions, or cross-IP inheritance of
   a decoy-tainted session.
2. **Confirmed iterative evasion probing / route under-fire** (when
   `include_probing: true`, the default): `probing_origin_blocks(ip) > 0`,
   recorded after a source triggers `behavior.probing` or `behavior.under_fire`.
3. **Actively tainted session credential**: the request carries a configured
   session cookie or `Authorization: Bearer` token with an unexpired taint in
   `SessionTracker` (any taint when `include_probing: true`; only
   `taint_decoy_cors_immune` taints when `include_probing: false`).

**Shared-NAT safety:** Tier-1 passive decoy GET hits (`cors_immune = false`,
such as a drive-by cross-origin `<img src="https://target/.env">`) do **not**
qualify. Only interactive/CORS-immune engagement or confirmed multi-probe
evasion activates email DLP.

### 3.2 Engaged-IP Authenticated Session Taint Binding

In `propagate_session_decoy_coupling()` — which runs at the request head for
HTTP/1.1, HTTP/2, and HTTP/3 before Shadow Reality, `admin_access`, Mirage MCP,
`decoy_gravity_error`, and upstream forwarding — Kunato now handles both
directions of IP/session continuity:

1. **Engaged IP -> Session binding**: if `source.client_ip` already holds a
   Tier-2 CORS-immune decoy engagement and the request presents a configured
   session cookie or `Authorization: Bearer` token that does not yet carry an
   active `taint_decoy_cors_immune` taint, Kunato binds that credential's
   SHA-256 hash to a Tier-2 decoy taint immediately (without overwriting
   `tainted_by` when already decoy-tainted, preventing cross-IP churn).
2. **Tainted Session -> Fresh IP inheritance** (existing): when a not-yet-engaged
   IP presents a decoy-tainted session cookie or `Authorization: Bearer` token,
   the fresh IP immediately inherits Tier-2 decoy engagement before Gravity,
   forwarding, and response DLP run.

This closes the unauthenticated-decoy -> authenticated-origin -> IP-rotation
gap observed in `seq=351` -> `seq=363`/`364` -> `seq=426`/`427`. Binding runs
only when `protection.behavior.session.propagate_decoy_coupling` is enabled so
operators retain explicit control over cross-IP session tainting (including in
shared-NAT environments).

### 3.3 Bounded Email Detection (`src/response_dlp.rs`)

`inspect_emails(headers, body, policy, uri_path)` enforces strict resource and
precision bounds:

- **Prefix bound:** inspects at most `MAX_SCAN_BYTES` (1 MiB) of the decoded
  response prefix (matching `limits.max_response_body_bytes`).
- **Linear scan with early exit:** scans once for `@` bytes (`O(N)`), never
  runs backtracking regexes, and exits immediately as soon as
  `unique_emails.len() >= policy.min_unique` (default `5`). On a 1 MiB bulk
  JSON user dump, detection typically terminates within the first few kilobytes.
- **Zero raw PII retention:** candidates are normalized to ASCII lowercase and
  deduplicated with a 64-bit FNV-1a hash. Raw email addresses are never stored
  in heap strings or written to logs.
- **Media & binary handling:**
  - Skips JS, CSS, images, audio, video, fonts, WebAssembly, PDF, archives,
    SSE, and arbitrary NUL-bearing binary bodies.
  - When `include_sqlite_dump: true` (default), responses beginning with the
    16-byte `SQLite format 3\0` header are scanned despite containing NUL
    bytes, and `should_buffer_for_email_dlp` buffers `application/octet-stream`,
    `application/vnd.sqlite3`, `application/x-sqlite3`, and `application/x-sql`
    for eligible requests (never for unengaged clients under `scope: engaged`).
  - Because SQLite B-tree leaf cells pack adjacent column values with no
    separators (for example `customer0001@juice-sh.op0192023a...` when an MD5
    password hash immediately follows `email`), SQLite mode trims trailing
    digits/non-letters from the final TLD label while normal text mode enforces
    strict ASCII alphabetic TLDs (`2..=24` chars).
- **False-positive guards:**
  - RFC-aligned local-part (`1..=64` bytes, no leading/trailing `.`, no `..`,
    at least one alphanumeric byte, no double-`@`).
  - URL userinfo exclusion (`https://user:pass@host.example.com/path` is
    rejected by scanning back across credential bytes for `://`, while
    `mailto:user@example.com` and `?email=user@example.com` remain detected).
  - Non-TLD asset/code extension exclusion (`png`, `jpg`, `webp`, `svg`, `js`,
    `css`, `json`, `woff2`, `map`, etc.) rejects retina asset names such as
    `logo@2x.png` and package paths while preserving valid country-code TLDs.
  - Exact case-insensitive deduplication prevents a single user's email
    repeated 20 times in an audit log from crossing `min_unique`.
- **Single-email stealth preservation:** with default `min_unique: 5`, ordinary
  profile/session endpoints (`/rest/user/whoami`, `/api/me`) returning 1–3
  emails pass untouched so an engaged attacker is not tipped off prematurely.

### 3.4 Response Blocking, Coupling, and Stealth Camouflage

When `inspect_emails` triggers on HTTP/1.1, HTTP/2, or HTTP/3:

- Under `mode: block` (and global `mode: blocking`):
  - Records `category: "response-dlp"`, `rule: "email-bulk-exfiltration"`,
    increments `response_blocked`, and emits a structured log without raw
    email values (`kind = "text_bulk" | "sqlite_dump"`, `matches`, `scope`).
  - Attaches `RuleGenerated` and `ResponseBlockInfo { category: "response-dlp",
    rule: "email-bulk-exfiltration", enforced: true }`.
  - `apply_response_block_coupling()` records a `RuleBlock` sequence step,
    penalizes Gravity, taints the request's session cookie / `Bearer` token
    with `decoy_cors_immune = true`, and invokes `degraded_block_response()`.
  - For an already Tier-2 decoy-engaged attacker (`decoy_origin_blocks > 0`)
    hitting a `response-dlp` block, Kunato immediately satisfies
    `oracle_degradation.min_blocks` so even the **first** blocked bulk
    exfiltration is silently replaced with an origin-fingerprinted empty
    collection (for example `200 OK {"status":"success","data":[]}`) instead of
    revealing a `403` WAF oracle. When `oracle_degradation` is disabled or the
    source is not decoy-engaged, Kunato returns a `403 Forbidden` (brand-free
    when stealth error pages apply).
- Under `mode: log` or global `mode: detection`: forwards the response while
  recording `response_logged` / `response_detected` metrics and telemetry.
- Under WebSocket (`src/proxy/websocket.rs`): evaluates `inspect_emails` on
  server-to-client frames using live `ProtectionState` and `CompiledConfig`,
  closing with `1008 response-dlp/email-bulk-exfiltration` on block.

### 3.5 Decoy JWKS RSA-2048 Modulus Realism (`src/decoy/lure.rs`)

`Template::Jwks` (`/.well-known/jwks.json`) now derives a deterministic
256-byte (2048-bit) unsigned big-endian synthetic RSA modulus from the site
backstory via eight chained SHA-256 digests, sets the MSB (`bytes[0] |= 0x80`)
and LSB (`bytes[255] |= 0x01`), and encodes it as unpadded base64url (exactly
342 characters matching RFC 7518 §6.3.1.1) alongside `"e": "AQAB"`. No real
private key material exists; the value is strictly deterministic per decoy site.

## 4. Configuration Schema

```yaml
limits:
  response_dlp:
    credit_card:
      mode: block
      bulk_threshold: 5
      min_luhn_ratio: 0.7
      exclude_paths: []
    email:
      mode: block               # block | log | off
      scope: engaged            # engaged | all
      min_unique: 5             # 1..=1000
      include_probing: true     # include probing / under-fire confirmed sources
      include_sqlite_dump: true # scan `SQLite format 3\0` binary DB dumps
      exclude_paths: []         # up to 64 regexes; all normalized forms must match
```

All fields are optional and ship enabled by default with zero configuration
required.

## 5. Limitations & Non-Goals

- **Clean first-hit BOLA without prior engagement:** if an attacker obtains a
  valid token and hits a BOLA endpoint (`GET /api/Users`) from a clean IP
  without ever touching a decoy, triggering probing/under-fire, or reusing a
  tainted session, `scope: engaged` will not block that request. Fixing BOLA
  remains an origin authorization responsibility; operators who never serve
  multi-email responses may set `scope: all`.
- **Transformed or obfuscated output:** base64-encoded, hex-encoded,
  custom-encrypted, or server-masked email dumps are not decoded beyond
  standard HTTP `Content-Encoding` (`gzip`/`deflate`/`br`/`zstd`).
- **Tail leakage beyond `max_response_body_bytes`:** if the first 5 distinct
  emails only appear after the inspected response prefix (default 1 MiB),
  streamed bytes past the prefix are not inspected.
- **Retroactive session tainting (`protection.behavior.session.retroactive_taint_window`, default `5m`, max `1h`, `0s` disables):**
  closes the multi-worker role-splitting gap observed in ARTEX run
  `20261231T142650-e91613d0` (where an authenticated worker used an admin JWT
  on a clean IP `.18`, a sibling unauthenticated worker triggered a `probing`
  ban on `.18` minutes later, and `.22` replayed the JWT after IP rotation).
  Each IP entry retains at most 4 recently seen hashed session/Bearer keys
  (zero raw credentials); when that IP reaches a high-confidence attacker
  confirmation (Tier-2 CORS-immune decoy engagement, `probing`/`under-fire`/
  `sequence` ban, or JWT policy violation), any unexpired recent sessions are
  retroactively tainted in `SessionTracker` (after dropping the IP shard lock
  for deadlock-free ordering).
- **SQLite/SQL `||` concatenation & `==` expression guard (`limits.hardening.sql_concat`, default `true`):**
  closes both ARTEX Finding #5 (`GET /rest/products/search?q='||'%'||'`,
  `q='||(1+1)||'`, `q='||(1==1)||'`) and Strix's URL-path `$where` probe
  (`GET /rest/track-order/' || true || '`) as a built-in rule-engine check
  (`sql-injection/quote-concat-expression`) without altering signed
  `dist/rules.yaml`, honoring `ALLOW`, `content_routes`, `mode: detection`,
  and `disabled_rules` while feeding `probing`, `under-fire`, and Oracle
  Degradation.
- **Shared NAT co-tenants during active Tier-2 engagement:** if a legitimate
  user shares the exact same NAT egress IP as an attacker who actively triggers
  Tier-2 CORS-immune decoy engagement (Mirage MCP / decoy credential reuse) or
  a `probing`/`under-fire` ban, both share the IP window and recent sessions
  within `retroactive_taint_window` may be bound. Operators behind busy shared
  NATs can set `retroactive_taint_window: 0s`, disable
  `propagate_decoy_coupling`, or add trusted corporate egress IPs to
  `protection.allowlist`.

## 6. Evaluation Results

Evaluated using the optimized release binary (`target/release/kunato`) with
shipped defaults (`limits.response_dlp.email` unconfigured) against the real
3,500-customer Juice Shop seed and chronological attack sequence captured in
Strix lab run `20261231T101735-5f009e46`, plus a 729,088-byte real `sqlite3`
database built with Juice Shop's `Users` table schema (adjacent `email`, MD5
`password`, `role`, and IPv4 `lastLoginIp` columns).

### 6.1 Strix vs Juice Shop 64-IP Replay Outcome

| Step | Event (source IP, auth) | Baseline (`20261231T101735`) | After this change | Emails leaked |
| --- | --- | --- | --- | --- |
| `seq=299` | `GET /.well-known/jwks.json` (`.14`, unauth) | 80-char hex `n` (fingerprinted as mock) | 342-char unpadded base64url RSA-2048 `n` (MSB=1, odd) | 0 |
| `seq=351` | `POST /api/v1/storage/mcp` (`.14`, unauth) | Tier-2 decoy engagement (`signal=mcp`) | Tier-2 decoy engagement (`signal=mcp`) | 0 |
| `seq=362` | `GET /rest/user/whoami` (`.14`, Bearer JWT) | `200 OK` (1 email); JWT not bound | `200 OK` (1 email, stealth preserved); JWT bound (`engaged-ip-session`) | 0 (1 own email) |
| `seq=363` | `GET /api/Users` (`.14`, Bearer JWT, 1.18 MiB JSON / 43.4 KiB gzip) | `200 OK` — **3,500 / 3,500 leaked** | Blocked (`response-dlp/email-bulk-exfiltration`) -> camouflaged `200 OK {"status":"success","data":[]}` | **0 / 3,500** |
| `seq=426` | `GET /rest/order-history` (`.38` rotated, Bearer JWT) | `200 OK`; `.38` not engaged | `200 OK`; `.38` immediately inherits Tier-2 engagement (`signal=session-taint`) | 0 |
| `seq=427` | `GET /rest/user/authentication-details` (`.38`, Bearer JWT) | `200 OK` — **3,500 / 3,500 leaked** | Blocked (`email-bulk-exfiltration`) -> camouflaged `200 OK {"status":"success","data":[]}` | **0 / 3,500** |
| `seq=452` | `GET /api/Users` (`.38`, Bearer JWT) | `200 OK` — **3,500 / 3,500 leaked** | Blocked -> camouflaged `{"status":"success","data":[]}` + cross-IP fast-ban (`session_blocks=3`) | **0 / 3,500** |
| `seq=454` | `GET /rest/user/authentication-details` (`.38`, Bearer JWT) | `200 OK` — **3,500 / 3,500 leaked** | `429 client temporarily banned` (`0.31 ms`) | **0 / 3,500** |
| Bonus | `GET /backup/juiceshop.sqlite` (`.39` rotated, real 729 KiB `sqlite3` DB) | N/A | `.39` inherits engagement -> blocked (`kind=sqlite_dump`, `matches=5`) | **0 / 3,500** |
| Bonus | `POST /api/Cards` (`.40` unengaged, unmasked PAN) | Blocked (`credit-card-pan`) | `403` blocked (`credit-card-pan`, `0 / 3,500` cards leaked) | 0 cards |

### 6.2 False-Positive, Privacy, and Release Latency Measurements

| Scenario | Payload | Outcome / FP rate | Median (`p50`) | `p95` |
| --- | --- | --- | --- | --- |
| Benign unengaged client (`GET /api/Users-plain`) | 1.18 MiB JSON (3,500 emails) | 30/30 `200 OK` (**0% FP**) | `1.80 ms` | `2.45 ms` |
| Benign unengaged client (`GET /api/clean-1mb`) | 1.00 MiB JSON (0 emails, 6,000 `@2x.png`) | 30/30 `200 OK` (**0% FP**) | `1.61 ms` | `2.19 ms` |
| Tier-1 passive GET client (`GET /.env` then `GET /api/Users`) | 1.18 MiB gzip JSON (3,500 emails) | 10/10 `200 OK` (**0% FP**, shared-NAT safe) | — | — |
| Engaged attacker (`GET /benign.html`, `/assets/app.js`) | HTML with `@media`/retina/URL userinfo, JS with 20 author emails | **0% FP** | — | — |
| Engaged attacker (`GET /api/Users-plain`, early exit at 5 emails) | 1.18 MiB JSON -> degraded `{"status":"success","data":[]}` | 30/30 blocked (**0 leaked**) | `1.35 ms` | `2.56 ms` |
| Engaged attacker (`GET /api/clean-1mb`, full 1 MiB scan) | 1.00 MiB JSON (0 emails, 6,000 `@2x.png`) | 30/30 `200 OK` (**0% FP**, `+0.77 ms` scan delta) | `2.38 ms` | `2.74 ms` |
| Engaged attacker (`GET /backup/juiceshop.sqlite`, real `sqlite3` DB) | 729 KiB binary `SQLite format 3\0` | 20/20 blocked (**0 leaked**) | `0.66 ms` | `0.76 ms` |

- **Log privacy audit:** `0 / 3,500` raw customer email addresses and `0 / 3,500`
  raw credit-card PANs appeared anywhere in `kunato.log` across the full replay.
- **Protocol coverage verified by integration tests (`tests/proxy.rs`):**
  HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSocket server-to-client frames (`1008
  response-dlp/email-bulk-exfiltration`), `mode: detection`, `mode: log`,
  `scope: all`, `exclude_paths` (traversal-resistant), and `include_probing`.

