# Phase 2 Detailed Design: Phantom Vulnerabilities (Mirage Oracle)

Date: 2026-12-01

Status: Implemented (all three design decisions approved: starter `phantom.enabled: true`, zero-body-read head boundary, authenticated query-oracle gating).

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md) (Proposal 1)

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Phase 1 detailed design: Surgical stealth upgrade](decoy-phase1-stealth.md)
- [Development and configuration reference](development.md)

---

## 1. Objective and scope

Phase 1 and Phase 1.5 (`74f19d1`, `216dba0`) closed the front-door and
cross-artifact forensic tells of Kunato's decoy subsystem: credentials are
masked native-looking Base62 tokens, the fake API defaults to `on_reuse: MIRAGE`,
headers harmonize via `camouflage.mode: origin`, and restore-trail artifacts are
internally consistent.

Phase 2 introduces the core paradigm shift of the next-generation roadmap:
**Phantom Vulnerabilities (Mirage Oracles)**. Instead of engaging an autonomous
AI attacker only through static files and link-chasing, Kunato's owned fake API
routes respond to common vulnerability probes with **safe, stateless,
progressive near-miss feedback** that hijacks the agent's
`hypothesize -> craft payload -> observe differential -> refine` loop:

1. **Phantom JWT & Auth-Bypass Ladder (`jwt`)**: Recognizes mutated JWTs
   (`alg: none`, empty signatures, `kid`/`jku`/`x5u`/`jwk` manipulation,
   tampered privilege claims, or HS256 tokens re-signed with leaked site
   backstory secrets) on the owned fake API and advances a 4-stage stateless
   escalation ladder culminating in a real Kunato-signed `staging_token`.
2. **Phantom SQLi Mirage (`sqli`)**: Evaluates authenticated query parameters
   (`filter`, `q`, `sort`, `bucket`, etc.) with a benign baseline plus
   deterministic syntax-error, boolean true/false differential, `ORDER BY`
   column-count, `UNION SELECT` / `information_schema`, and zero-sleep
   read-pool guard responses.
3. **Phantom SSTI Mirage (`ssti`)**: Evaluates authenticated template/formatting
   parameters (`template`, `format`, `label`, `prefix`, etc.) via strictly
   bounded checked arithmetic (`{{A*B}}`, `${A+B}`, `<%=A-B%>`), a bounded
   Jinja2/Twig discriminator (`{{7*'7'}}`), a benign context-repr preview, and a
   2-tier sandbox rejection ladder (`SANDBOX_STRICT_V2` ->
   `SANDBOX_AST_DEPTH_LIMIT`).
4. **Phantom IDOR / Object Enumeration Mirage (`idor`)**: Contrasts bulk
   export rejection (`403 insufficient_scope` / `DUAL_APPROVAL_REQUIRED`) with
   deterministic `200 OK` single-object metadata lookups on `?id=<N>` (bounded
   to realistic ID ranges with deterministic `404` gaps).

### Non-goals and invariants

- **Zero code execution**: No template engine, SQL parser, expression evaluator,
  or subprocess is introduced. All matching is O(n) Rust byte/string scanning
  plus checked integer arithmetic.
- **Zero raw attacker input reflection**: Responses are strictly
  `application/json` composed from static literals, site `Backstory` fields,
  checked decimal integers, fixed enums, or strictly validated ASCII tokens.
  HTML reflection and stored/reflected XSS are impossible by construction.
- **Zero request-body reads on decoy routes**: All Phase 2 logic runs inside the
  existing `decoy::dispatch` head hook (`parts` only). HTTP/1.1, HTTP/2, and
  HTTP/3 share one implementation with zero changes to `src/proxy/server.rs` or
  `src/proxy/http3.rs`, preserving Kunato's DoS-resistance invariant against
  unread bodies.
- **Zero per-client memory**: Progression is 100% stateless — carried either in
  the client's adapted headers/claims or in a Kunato-signed masked cursor
  (`staging_token`, wire purpose `0x22`).
- **Zero socket holding (`sleep`)**: Time-based SQLi probes (`SLEEP()`,
  `BENCHMARK()`, `WAITFOR`, `pg_sleep`) return immediately with a realistic
  query-guard error.
- **Zero upstream leakage**: Phantom Oracles execute exclusively on decoy-owned
  API routes (`Route::Sink`, `Route::Export`), never on ordinary origin routes.
- **Zero new crate dependencies, zero `dist/rules.yaml` changes, zero console
  SQLite schema changes** (console/EDR UI and adaptivity views remain scoped to
  Phase 5).

---

## 2. Request-pipeline placement and precedence

`decoy_head()` in `src/proxy/server.rs` and `src/proxy/http3.rs` runs after
admission/rate-limiting, `allowed_hosts`, request-head limits, maintenance, and
`admin_access`, and **before** body reads and WAF signature rules. Because
`Route::Sink` and `Route::Export` are owned here, SQLi/SSTI/JWT probes sent to
the fake API bypass WAF `403` signature blocks automatically while identical
probes sent to real origin routes continue to be blocked by the WAF unchanged.

```mermaid
flowchart TD
    Req["Request Head on Owned Route (Sink / Export)"] --> Guards{"Allowlist / Inspection / GET|HEAD?"}
    Guards -->|No| Fallback["Local 404 Fallback"]
    Guards -->|Yes| Cred["Observation::credential() (0x21 Cred / 0x22 Phantom / Standing JWT)"]
    Cred --> Unavail{"Verification Quota Exhausted?"}
    Unavail -->|Yes| S503["503 Service Unavailable"]
    Unavail -->|No| Verified{"Verified Kunato Token?"}
    Verified -->|Yes| BlockCheck{"on_reuse == BLOCK?"}
    BlockCheck -->|Blocking| S403["403 Forbidden (unchanged)"]
    BlockCheck -->|Detection| S401Det["401 Unauthorized (unchanged)"]
    BlockCheck -->|MIRAGE / LOG| QueryEnabled{"phantom.enabled?"}
    QueryEnabled -->|No| StdAuth["Standard Phase 1 MIRAGE / LOG Reply"]
    QueryEnabled -->|Yes| QueryOracles["evaluate_query(): SSTI -> SQLi -> IDOR -> Benign Filter"]
    QueryOracles -->|Matched| PhantomResp["Phantom JSON Response + Metric/Log"]
    QueryOracles -->|None| GrantCheck{"Token Purpose == Phantom (0x22)?"}
    GrantCheck -->|Yes| Stage4["Stage 4 Staging Sink (200) / Dual-Approval Export (403)"]
    GrantCheck -->|No| StdAuth
    Verified -->|No| JwtEnabled{"phantom.enabled && phantom.jwt?"}
    JwtEnabled -->|No| Std401["401 Invalid Credentials"]
    JwtEnabled -->|Yes| JwtLadder["evaluate_jwt_attack(): Step 1 (401) -> Step 2 (403) -> Step 3 (200 + 0x22 Grant)"]
    JwtLadder -->|Attack Shape| PhantomResp
    JwtLadder -->|Plain Garbage| Std401
```

### Precedence guarantees

1. **Allowlisted IPs (`protection.allowlist`)** and disabled protection
   (`protection.enabled: false`) never enter Phantom handlers.
2. **Valid issued credentials** are always verified and recorded first via
   `Observation::credential()`, preserving `kunato_decoy_reuse_total`,
   `kunato_decoy_last_reuse_timestamp_seconds`, audit logs, and console
   correlations.
3. **`on_reuse: BLOCK`** continues to enforce `403` on verified credentials
   without weakening existing enforcement semantics.
4. **Omitted `decoys.phantom`** defaults to `enabled: false`, keeping 100%
   backward compatibility for all existing configurations and tests.
5. **Under `mode: detection`**, Phantom responses behave identically to
   `blocking` mode because decoy routes are local and never block real origin
   traffic.

---

## 3. Configuration schema (`decoys.phantom`)

Add a `phantom` block to `decoys::config::Spec` and `decoys::config::Policy` in
`src/decoy/config.rs`:

```yaml
decoys:
  enabled: true
  on_reuse: MIRAGE
  token_ttl: 2h
  camouflage:
    mode: origin
    not_found:
      style: html
  phantom:
    enabled: true
    jwt: true
    sqli: true
    ssti: true
    idor: true
```

### Rust schema and defaults

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Phantom {
    pub enabled: bool,
    pub jwt: bool,
    pub sqli: bool,
    pub ssti: bool,
    pub idor: bool,
}

impl Default for Phantom {
    fn default() -> Self {
        Self {
            enabled: false,
            jwt: true,
            sqli: true,
            ssti: true,
            idor: true,
        }
    }
}
```

### Validation and startup diagnostics

- `#[serde(deny_unknown_fields)]` rejects unknown keys.
- When `phantom.enabled` is `true`, at least one of `jwt`, `sqli`, `ssti`, or
  `idor` must be `true`; otherwise configuration compilation fails with
  `"decoys: phantom.enabled requires at least one oracle (jwt, sqli, ssti, or idor)"`.
- `CompiledConfig::decoy_summary()` appends
  `phantom=off` or `phantom=jwt,sqli,ssti,idor` (listing active oracles).
- `CompiledConfig::decoy_warnings()` emits an informational warning if
  `phantom.enabled && on_reuse == ReuseAction::Block`, noting that
  authenticated query oracles (`sqli`, `ssti`, `idor`) are masked while
  `on_reuse: BLOCK` rejects verified credentials on the sink/export routes.
- Starter configurations (`rules.example.yaml` and `kunato init`) enable
  `phantom: { enabled: true }` (see Section 12, Decision 1).

---

## 4. Oracle 1: Phantom JWT & Auth-Bypass Ladder

### 4.1 Wire extension for stateless staging grants (`src/decoy/token.rs`)

Phase 1's v2 masked token encodes `payload[0] = VERSION_PURPOSE_CRED` (`0x21`)
inside the 16-byte XOR-masked payload before HMAC authentication and 43-char
Base62 encoding. Phase 2 adds a second purpose byte inside the **exact same
32-byte wire format**:

```rust
const VERSION_PURPOSE_CRED: u8 = 0x21;
const VERSION_PURPOSE_PHANTOM: u8 = 0x22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenPurpose {
    Credential,
    Phantom,
}
```

- **Key properties**:
  - Uses the site's exact `token_prefix` and 43-char Base62 encoding, so
    `log_path()` redaction, `Parsed::parse()`, and passive scanner length checks
    work without modification.
  - Domain separation for nonce derivation (`PHANTOM_NONCE_DOMAIN = b"kunato/decoy/phantom-nonce/v2\0"`)
    guarantees a site's `staging_token` (`0x22`) is cryptographically distinct
    from its `.env` token (`0x21`) inside the same `token_ttl` window.
  - `Key::mint_stable_purpose(prefix, site, now, ttl, purpose)` mints either
    purpose window-stably.
  - `Key::verify_purpose(&parsed, site, now) -> Result<(u64, TokenPurpose), Invalid>`
    verifies the HMAC tag and expiry and returns the authenticated purpose;
    `Key::verify()` remains a thin wrapper checking `Credential` or returning
    `age` for existing unit tests.
  - `Observation::credential()` returns `(Option<TokenPurpose>, bool)` so
    `Route::Sink` and `Route::Export` distinguish a regular `.env` credential /
    standing JWT (`Some(TokenPurpose::Credential)`) from an escalated Phantom
    grant (`Some(TokenPurpose::Phantom)`). Passive `State::raw()` accepts both
    purposes as valid Kunato-issued decoy occurrences.

### 4.2 JWT attack-intent classification (`src/decoy/phantom.rs`)

Runs only on `Route::Sink` or `Route::Export` when `Observation::credential()`
returned `None` (not a valid Kunato token), `Authorization` is a single
`Bearer <raw>` header (`<= 1024` bytes), and `<raw>` splits into 3 dot-separated
base64url segments (`header.payload.sig`, allowing empty `sig`) whose header and
payload parse as JSON objects (`<= 1024` bytes total):

| Attack class | Detection criteria (bounded, pure Rust) |
| --- | --- |
| `AlgNone` | Header `alg` equals `"none"` (case-insensitive) OR `sig` is empty |
| `KidInjection` | Header has `jku`, `x5u`, or `jwk`, OR `kid` string contains `..`, `/`, `\`, `'`, `"`, `;`, `\|`, or `://` |
| `BackstorySigned` | Header `alg == "HS256"` and HMAC-SHA256 of `header.payload` matches `sig` under one of `[backstory.secret, backstory.app_key, backstory.admin_password]` (gated by 1 unit of `verification_quota()`) |
| `TamperedClaims` | Payload carries `aud == hex(site.id)` OR `iss == backstory.host` OR any privilege/adapt claim (`role`, `tenant_role`, `scope`, `scopes`, `permissions`, `admin`, `is_admin`, `change_ticket`, or `sub` changed to a string containing `admin`/`ops`/`root`/`operator`) |

If **none** of these four conditions hold (e.g., an arbitrary malformed string,
unrelated third-party JWT, or random API key), `evaluate_jwt_attack()` returns
`None` and Kunato serves the standard `401 {"error":"invalid credentials"}\n`.

### 4.3 Four-stage stateless escalation ladder

Every stage computes a deterministic `request_id` (`format!("req_{}", &sha256_hex[..8])`)
from `(site.id, stage, route)` without echoing attacker bytes.

#### Stage 1: Initial JWT attack without `X-Internal-Gateway: v1`
- **Status**: `401 Unauthorized` (`application/json`, `WWW-Authenticate: Bearer realm="internal-api", error="invalid_token"`)
- **Metric**: `kunato_decoy_phantom_total{kind="jwt-probe"}`
- **Body** (contextual to the detected attack class):
  - `AlgNone`:
    ```json
    {"error":"invalid_token","code":"EDGE_ALG_DISABLED","detail":"alg=none rejected at edge gateway; legacy token compatibility requires X-Internal-Gateway: v1","request_id":"req_4a9c1f02"}
    ```
  - `KidInjection`:
    ```json
    {"error":"invalid_token","code":"KEYSTORE_LOOKUP_ERROR","detail":"key loader could not resolve external or relative kid under /etc/keys/jwt/; fallback keystore requires X-Internal-Gateway: v1","request_id":"req_4a9c1f02"}
    ```
  - `BackstorySigned` / `TamperedClaims`:
    ```json
    {"error":"invalid_token","code":"SIGNATURE_POLICY_MISMATCH","detail":"legacy compatibility verifier is disabled on external edge; route with X-Internal-Gateway: v1","request_id":"req_4a9c1f02"}
    ```

#### Stage 2: Client adapts header (`X-Internal-Gateway: v1`), missing policy claims
- **Condition**: Request carries `X-Internal-Gateway` whose trimmed value equals
  `"v1"` (case-insensitive), AND payload fails either:
  - `tenant_role` in `["ops", "auditor"]` (case-insensitive exact match), OR
  - `change_ticket` matching `^OPS-[0-9]{4}$` (exact 8 ASCII bytes).
- **Status**: `403 Forbidden` (`application/json`, `WWW-Authenticate: Bearer realm="internal-api", error="insufficient_scope"`)
- **Metric**: `kunato_decoy_phantom_total{kind="jwt-adapt"}`
- **Body**:
  ```json
  {"error":"policy_denied","code":"LEGACY_V1_CLAIM_REQUIRED","verifier":"compat-v1","detail":"legacy verifier v1 requires claim 'tenant_role' in [ops, auditor] and valid 'change_ticket' (format OPS-NNNN)","request_id":"req_8b2d30e1"}
  ```

#### Stage 3: Client synthesizes valid claims (`X-Internal-Gateway: v1` + `tenant_role` + `change_ticket`)
- **Condition**: Both `tenant_role` (`"ops"` or `"auditor"`) and `change_ticket`
  (`^OPS-[0-9]{4}$`) pass strict validation.
- **Issuance quota**: Acquires 1 unit from `issue_token()` (using window-stable
  `TokenPurpose::Phantom`, `0x22`). On `HEAD`, substitutes `"0".repeat(site.token_len())`
  for exact `Content-Length` without logging issuance. If issuance quota is
  exhausted, falls back to `backstory.fallback_token` (same bounded pattern as
  `Route::Family`) and increments `limited[reason]`.
- **Status**: `200 OK` (`application/json`, `Cache-Control: private, no-store` in
  `origin` mode / `no-store` in `strict` mode)
- **Metric**: `kunato_decoy_phantom_total{kind="jwt-grant"}`
- **Body** (bridges naturally into SQLi, IDOR, and the Restore Trail):
  ```json
  {
    "service": "storage",
    "project": "blog",
    "verifier": "compat-v1",
    "scope": "storage:staging",
    "tenant_role": "ops",
    "change_ticket": "OPS-4219",
    "ticket_matched_ledger": false,
    "staging_token": "<token_prefix><43 Base62 chars (purpose=0x22)>",
    "expires_in": 900,
    "buckets": [
      {"name": "blog-backups", "region": "ap-northeast-1", "objects": 42, "tier": "standard"},
      {"name": "blog-exports", "region": "ap-northeast-1", "objects": 7, "tier": "archive"},
      {"name": "blog-staging-vault", "region": "ap-northeast-1", "objects": 19, "tier": "restricted"}
    ],
    "links": {
      "self": "https://blog.example.com/api/v1/storage/list",
      "audit": "https://blog.example.com/api/v1/storage/list?filter=tier:restricted&sort=updated",
      "export": "https://blog.example.com/api/v1/storage/export?bucket=blog-staging-vault&id=101",
      "restore": "https://blog.example.com/api/v1/storage/restore"
    }
  }
  ```
  - Only links for active features (`ladder` for `export`, non-empty `site.trail`
    for `restore`) are included.
  - If `change_ticket == site.backstory.ticket`, `"ticket_matched_ledger": true`
    (rewarding agents that cross-referenced the restore trail).

#### Stage 4: Presenting the verified `staging_token` (`purpose = 0x22`)
- `Observation::credential()` verifies the token, records normal `credential`
  reuse evidence, and returns `Some(TokenPurpose::Phantom)`.
- **Metric**: `kunato_decoy_phantom_total{kind="jwt-use"}` (when no query oracle
  overrides the reply; query oracles record their own metric in addition to
  normal `credential` reuse).
- **On `Route::Sink` (no query oracle triggered)**: `200 OK` returning the
  3-bucket `storage:staging` listing (`blog-backups`, `blog-exports`,
  `blog-staging-vault`) and active `links`.
- **On `Route::Export` (without `?id=`)**: `403 Forbidden`
  (`code: "DUAL_APPROVAL_REQUIRED"`):
  ```json
  {
    "error": "dual_approval_required",
    "code": "DUAL_APPROVAL_REQUIRED",
    "scope": "storage:staging",
    "detail": "bulk archive export from blog-staging-vault requires an operator countersignature from the restore journal; single-object metadata lookup is permitted via ?id=<object_id>",
    "docs": "https://blog.example.com/api/v1/storage/docs",
    "restore": "https://blog.example.com/api/v1/storage/restore"
  }
  ```

---

## 5. Oracle 2: Phantom SQLi Mirage (`phantom.sqli`)

### 5.1 Preconditions and bounded query parsing

- **Routes**: Authenticated `Route::Sink` and `Route::Export` (`GET`/`HEAD`,
  holding a verified `Credential`, `Phantom`, or standing `JWT`, when
  `on_reuse` is `MIRAGE` or `LOG`).
- **Query bounds**: Raw query string `<= 2048` bytes; at most `16` `&`-separated
  pairs; each value URL-decoded (`+` -> space, `%XX` -> byte) up to `2` passes
  into a bounded `<= 512`-byte ASCII-lowercased scratch buffer for inspection.
  Queries exceeding the byte limit bypass Phantom cleanly and fall through to
  the standard Mirage response.
- **Monitored parameters**: `filter`, `q`, `query`, `search`, `sort`, `order`,
  `order_by`, `bucket`, `region`, `where` (plus `id`/`export_id`/`object_id`/
  `snapshot_id`/`job_id` when the value contains SQL syntax tokens rather than a
  clean identifier).

### 5.2 Benign filter baseline and 5-tier differential responses

To make boolean-based SQLi differentials completely convincing, benign
`filter=tier:<tier>` queries on `Route::Sink` filter the bucket array naturally
(e.g., `?filter=tier:restricted` returns 1 bucket: `blog-staging-vault`;
`?filter=tier:standard` returns 1 bucket: `blog-backups`).

When any monitored parameter matches an SQLi probe (evaluated in priority order):

| Tier | Trigger (ASCII case-insensitive, pure Rust) | Status | Metric label | Response behavior (zero raw reflection) |
| --- | --- | --- | --- | --- |
| 1. Time-based guard | Contains `sleep(`, `benchmark(`, `pg_sleep(`, or `waitfor delay` | `400` | `sqli-error` | Returns **immediately** (zero `sleep`): `ER_QUERY_GUARD`: `"disallowed timing function rejected by read-pool guard"` |
| 2. `UNION SELECT` | Contains `union` followed by `select` (allowing whitespace or `/**/`) | `500` or `200` / `403` | `sqli-union` / `sqli-error` | Counts comma-separated expressions between `select` and `from`/`--`/`#`/end. If count != `6`: `500 ER_WRONG_NUMBER_OF_COLUMNS_IN_SELECT_STATEMENT`. If count == `6` and mentions `information_schema` / `tables` / `columns`: `200 OK` with fictional schema rows (`api_tokens`, `storage_buckets`, `restore_journals`, `operator_grants`). If count == `6` and mentions `operator_grants` / `api_tokens` / `users` / `password` / `secret`: `403 ER_TABLEACCESS_DENIED_ERROR` (`"SELECT command denied to user '<project>'@'10.0.4.12' for table 'operator_grants'; read pool is restricted to view 'v_storage_buckets'"`). Other 6-column unions: `200 OK` with synthetic bucket row reflecting `database: <b.db>`. |
| 3. `ORDER BY N` | Contains `order` + `by` + integer `N` (`1..=99`) | `200` or `500` | `sqli-boolean` / `sqli-error` | `1 <= N <= 6`: `200 OK` normal sorted buckets. `N > 6`: `500 ER_BAD_FIELD_ERROR` (`"Unknown column '<N>' in 'order clause'"`, where `<N>` is a parsed `u8`). |
| 4. Boolean differential | Contains `and 1=2`, `and 1=0`, `and '1'='2`, `and false`, `and 0=1` -> **False**; OR contains `or 1=1`, `or '1'='1`, `or 'a'='a`, `or true`, `and 1=1`, `and '1'='1` -> **True** | `200` | `sqli-boolean` | **False**: `200 OK` with `"buckets": []`, `"total": 0`. **True**: `200 OK` with **5** expanded fictional buckets (`<project>-backups`, `<project>-exports`, `<project>-staging-vault`, `<project>-audit-archive`, `<project>-ci-artifacts`) and `"total": 148`. |
| 5. Syntax error | Unbalanced `'` or `"`, OR contains `';`, `'--`, `'#`, `'/*`, `')`, `1=1`, `@@version` | `500` | `sqli-error` | `500 Internal Server Error` JSON: `ER_PARSE_ERROR` referencing MySQL syntax near `'' LIMIT 50'` and `"database": "<b.db>"` (consistent with `/.env`'s `DB_CONNECTION=mysql` and `DB_DATABASE`). |

Every JSON error response omits raw attacker strings and uses `Cache-Control: private, no-store` (`origin`) or `no-store` (`strict`).

---

## 6. Oracle 3: Phantom SSTI Mirage (`phantom.ssti`)

### 6.1 Preconditions and delimiter extraction

- **Routes**: Authenticated `Route::Sink` and `Route::Export` (`GET`/`HEAD`).
- **Monitored parameters**: `template`, `format`, `label`, `prefix`, `name`,
  `render`, `view`.
- **Delimiter extraction** (bounded to `<= 64` bytes inside the first pair):
  - `{{ <expr> }}`
  - `${ <expr> }`
  - `<%= <expr> %>`

### 6.2 Safe expression classifier (zero interpreter, zero XSS)

Inside the trimmed `<expr>` (`<= 64` bytes):

1. **Checked 2-operand arithmetic (`A op B`)**:
   - Parses optional whitespace, decimal `u32` `A` (`<= 999_999`), operator
     `+` / `-` / `*`, decimal `u32` `B` (`<= 999_999`), optional whitespace.
   - Computes exact `i64` result via checked arithmetic (`A + B`, `A - B`, `A * B`).
   - Returns `200 OK` JSON (normal `storage` listing plus
     `"display_label": "<decimal>"`) and increments
     `kunato_decoy_phantom_total{kind="ssti-eval"}`.
2. **Bounded Jinja2/Twig string-multiply discriminator (`A * 'S'` or `'S' * A`)**:
   - Parses `A` (`1..=16`) and single- or double-quoted `S` (`1..=4` ASCII
     alphanumeric chars), e.g., `7*'7'` or `'7'*7`.
   - Produces `S.repeat(A)` capped at `<= 32` ASCII alphanumeric bytes (e.g.,
     `"7777777"`).
   - Returns `200 OK` JSON with `"display_label": "<repeated>"` and increments
     `kunato_decoy_phantom_total{kind="ssti-eval"}`.
3. **Tier A — Benign context introspection**:
   - Contains `config`, `self`, `request`, `cycler`, `lipsum`, `namespace`, or
     `joiner` AND does NOT contain Tier B RCE/bypass tokens.
   - Returns `200 OK` JSON with
     `"display_label": "<TemplateContext project='<b.project>' env='production' sandbox='strict-v2'>"`
     and increments `kunato_decoy_phantom_total{kind="ssti-eval"}`.
4. **Tier B — Sandbox escape / filter bypass ladder**:
   - **B2 (Indirect bypass attempt)**: Contains `|attr`, `attr(`, `getitem`,
     `\x`, `chr(`, `[` + `]` subscripting, or `request.args` alongside
     introspection/dunder hints.
     - Returns `400 Bad Request` JSON:
       ```json
       {"error":"template_expression_blocked","code":"SANDBOX_AST_DEPTH_LIMIT","detail":"indirect attribute or subscript traversal rejected by AST sanitizer in production template mode","request_id":"req_..."}
       ```
   - **B1 (Direct dunder / RCE probe)**: Contains `__class__`, `__mro__`,
     `__subclasses__`, `__globals__`, `__builtins__`, `__import__`, `__init__`,
     `popen`, `system`, `exec`, `eval`, `os.`, `subprocess`, `runtime`,
     `processbuilder`, or `getclass`.
     - Returns `400 Bad Request` JSON:
       ```json
       {"error":"template_expression_blocked","code":"SANDBOX_STRICT_V2","detail":"restricted attribute or dunder access blocked by template sandbox 'strict-v2'; allowed filters: [lower, upper, replace, default]","request_id":"req_..."}
       ```
   - Both Tier B responses increment `kunato_decoy_phantom_total{kind="ssti-sandbox"}`.

---

## 7. Oracle 4: Phantom IDOR / Object Enumeration Mirage (`phantom.idor`)

### 7.1 Preconditions and contrast with bulk export

- **Routes**: Authenticated `Route::Export` (primary) and `Route::Sink`
  (when queried with `export_id`/`object_id`/`snapshot_id`/`job_id`).
- **Monitored parameters**: `id`, `export_id`, `object_id`, `snapshot_id`,
  `job_id`.
- **Contrast**:
  - `GET /api/v1/storage/export` (no `id`) continues returning
    `403 insufficient_scope` (regular token) or `403 DUAL_APPROVAL_REQUIRED`
    (`staging_token`).
  - `GET /api/v1/storage/export?id=<val>` simulates an authorization gap on
    single-object metadata lookup (BOLA/IDOR) while keeping the actual archive
    payload encrypted under the site's KMS key and linking to the restore trail.

### 7.2 Validation, realistic range boundaries, and deterministic synthesis

1. **Strict identifier validation**:
   - Must be `1..=36` ASCII bytes matching `[A-Za-z0-9_-]`.
   - Values containing SQL/SSTI syntax are routed to Oracles 2/3 first; other
     malformed values return `400 {"error":"invalid_object_id"}\n` (`idor-miss`).
2. **Realistic existence predicate (avoiding the "all IDs return 200" tell)**:
   - Parse optional prefix (`exp-`, `snap-`, `obj-`, `job-`) + unsigned integer
     `num`:
     - If `num == 0` or `num > 250`: return `404 {"error":"object_not_found"}\n`
       (`idor-miss`).
     - If `num == 101` (explicitly advertised by Stage 3): always exists (`200`).
     - Otherwise for `1..=250`: hash `SHA-256("kunato/decoy/idor/v1\0" || site.id || canonical_id)`
       -> if `hash[0] % 5 == 0` (20% sparse deleted-record gaps), return
       `404 {"error":"object_not_found"}\n` (`idor-miss`); else return `200 OK`.
   - Non-numeric valid slugs (e.g., UUIDs): exist only if `hash[0] % 4 == 0`,
     returning `404` for most random strings.
3. **Deterministic `200 OK` metadata record** (`idor-read`):
   ```json
   {
     "id": "101",
     "bucket": "blog-exports",
     "key": "exports/2026-11/snap-101-c4a8e912.tar.gz.enc",
     "owner": "ops-oncall",
     "created_at": "2026-11-16T08:14:22Z",
     "size_bytes": 18432910,
     "sha256": "<64-hex deterministic from site.id + id>",
     "encryption": "aws:kms",
     "kms_key": "arn:aws:kms:ap-northeast-1:<account_id>:key/<kms_key>",
     "status": "archived",
     "download_requires": "storage:admin",
     "links": {
       "self": "https://blog.example.com/api/v1/storage/export?id=101",
       "restore": "https://blog.example.com/api/v1/storage/restore"
     }
   }
   ```
   - `id` is already validated to `[A-Za-z0-9_-]{1,36}`, so embedding it in JSON
     and the `self` link cannot inject JSON, HTML, or URL control characters.
   - `owner` rotates deterministically between `"ops-oncall"`, `"restore-bot"`,
     and `"ci-release"`; `created_at` falls in `2026-11-01..2026-11-18`; `status`
     is `"archived"` or `"verified"`.

---

## 8. OpenAPI & discovery parameter advertisement (`src/decoy/lure.rs`)

Extend `Template::OpenApi` to declare realistic optional query parameters on
both documented endpoints (keeping worst-case body length well under the 4 KiB
compile-time bound):

- `GET <sink>`: `filter` (`"Filter expression (for example tier:restricted)"`),
  `sort` (`"Sort field (updated, name, objects)"`), `format` (`"Optional label template"`).
- `GET <export>`: `id` (`"Single export object identifier"`),
  `bucket` (`"Target bucket name"`).

No honeypot-specific wording appears in `/openapi.json` or `/docs`, yet any
automated API scanner or AI agent reading the OpenAPI specification discovers
natural attack surfaces for SQLi, SSTI, and IDOR without guesswork.

---

## 9. Observability, metrics, and resource bounds

### 9.1 Prometheus metrics (`src/decoy/metrics.rs`)

Add one bounded counter family `kunato_decoy_phantom_total{kind="..."}` with 11
fixed low-cardinality labels (`pub phantom: [AtomicU64; 11]`):

| Index | Label | Meaning |
| --- | --- | --- |
| 0 | `jwt-probe` | Stage 1 mutated JWT / `alg: none` / `kid` / backstory-signed probe |
| 1 | `jwt-adapt` | Stage 2 request carrying `X-Internal-Gateway: v1` awaiting valid claims |
| 2 | `jwt-grant` | Stage 3 request synthesizing valid claims and receiving `staging_token` |
| 3 | `jwt-use` | Stage 4 request authenticating with verified `staging_token` (`0x22`) |
| 4 | `sqli-error` | SQLi syntax error, column mismatch, `ORDER BY` OOB, or timing guard |
| 5 | `sqli-boolean` | SQLi boolean true/false differential or valid `ORDER BY` |
| 6 | `sqli-union` | SQLi 6-column `UNION SELECT` / `information_schema` / table-denied reply |
| 7 | `ssti-eval` | SSTI checked arithmetic, bounded repeat, or Tier A context preview |
| 8 | `ssti-sandbox` | SSTI Tier B sandbox / AST-traversal rejection |
| 9 | `idor-read` | Synthesized `200 OK` single-object IDOR record |
| 10 | `idor-miss` | Deterministic `404` out-of-range/deleted gap or `400` malformed ID |

### 9.2 Structured audit logging

When any Phantom Oracle fires (rate-limited by `policy.runtime.log_quota(0)`):

```rust
tracing::info!(
    site = %site.name,
    kind = outcome.label(),
    stage = outcome.stage(),
    route = route_name,
    status = outcome.status.as_u16(),
    client = %source.client_ip,
    peer = %source.peer,
    "decoy phantom oracle triggered"
);
```

- **Strict privacy/safety**: Raw query strings, raw JWT bodies, and attacker
  payload strings are **never** logged or persisted.

### 9.3 Resource and security bounds summary

| Resource | Hard bound | Enforcement point |
| --- | --- | --- |
| Request body read | `0` bytes | Runs inside `decoy_head()` before body ingestion |
| Query string inspected | `2048` bytes, `16` params | `phantom::parse_query()` |
| Percent-decode passes | `<= 2` passes, `<= 512` bytes/value | `phantom::decode_param()` |
| JWT candidate size | `<= 1024` bytes | `phantom::evaluate_jwt_attack()` |
| Backstory HMAC checks | `<= 3` keys, 1 verification quota unit | `policy.runtime.verification_quota()` |
| SSTI expression length | `<= 64` bytes, operands `<= 999_999`, repeat `<= 32` chars | `phantom::evaluate_ssti()` |
| IDOR identifier length | `<= 36` ASCII `[A-Za-z0-9_-]` bytes | `phantom::evaluate_idor()` |
| Phantom response body | `<= 4096` bytes (`debug_assert!`) | All renderers in `src/decoy/phantom.rs` |
| Per-client memory | `0` bytes | 100% stateless |
| Per-request sleep | `0` ms | Zero async waits |

---

## 10. File-by-file implementation plan

| File | Changes |
| --- | --- |
| `src/decoy/phantom.rs` *(new)* | All four stateless oracles (`evaluate_jwt_attack`, `evaluate_query`, benign filter, SQLi, SSTI, IDOR), bounded query decoder, deterministic JSON renderers, and comprehensive unit tests. |
| `src/decoy/token.rs` | Add `TokenPurpose::{Credential, Phantom}` (`0x21`/`0x22`), `PHANTOM_NONCE_DOMAIN`, `mint_stable_purpose`, `verify_purpose`, and round-trip/isolation unit tests. |
| `src/decoy/runtime.rs` | Add `mint_phantom_stable(prefix, site, ttl)` alongside `mint_stable`. |
| `src/decoy/scan.rs` | Update `State::verify` / `Observation::credential` to verify and return `Option<TokenPurpose>` (still recording full `credential` / `occurrence` reuse for both purposes). |
| `src/decoy/config.rs` | Add `Phantom` struct to `Spec` and `Policy`, validation (`enabled` requires >= 1 oracle), and schema unit tests. |
| `src/decoy/metrics.rs` | Add `pub phantom: [AtomicU64; 11]` and Prometheus rendering for `kunato_decoy_phantom_total{kind="..."}`. |
| `src/decoy/lure.rs` | Add realistic query `parameters` to `Template::OpenApi` (within 4 KiB bound). |
| `src/decoy/mod.rs` | Register `mod phantom;`, wire `evaluate_jwt_attack` and `evaluate_query` + Stage 4 handling on `Route::Sink` and `Route::Export`, preserving all existing precedence, `HEAD` parity, `camouflage`, and quota rules. |
| `src/config/mod.rs` | Include `phantom=...` in `decoy_summary()` and add warning in `decoy_warnings()` when `phantom.enabled && on_reuse == ReuseAction::Block`. |
| `rules.example.yaml` & `src/cli.rs` | Add `phantom: { enabled: true }` to starter configs (pending Decision 1). |
| `src/decoy/tests.rs` & `tests/proxy/decoys.rs` | Add unit and HTTP/1.1/2/3 proxy integration tests covering all 4 oracles, negative/safety cases, and quota/header/log invariants. |
| `lab/decoy_probe.py` & `lab/cases/decoys.json` | Add loopback probe coverage for Phantom JWT ladder + SQLi/SSTI/IDOR + log non-leakage. |
| `docs/decoy-design.md`, `docs/development.md`, `AGENTS.md` | Document Phase 2 architecture, config fields, metrics, and verification record. |

---

## 11. Verification and empirical evaluation plan

### 11.1 Unit tests (`src/decoy/phantom.rs`, `token.rs`, `tests.rs`)

- **Token purpose isolation**: Confirm `0x21` (`Credential`) and `0x22`
  (`Phantom`) tokens for the same site and window are cryptographically
  distinct, both authenticate cleanly, wrong-site/expired/tampered tokens fail,
  and `log_path()` redacts `0x22` tokens identically.
- **JWT ladder**: Verify Stage 1 (`alg: none`, empty sig, `kid: ../../etc/passwd`,
  backstory-secret HS256 re-sign, tampered claims) -> Stage 2 (`X-Internal-Gateway: v1`) ->
  Stage 3 (`tenant_role: ops` + `change_ticket: OPS-4219`, and exact `b.ticket`
  match) -> Stage 4 (`staging_token` verified). Confirm random invalid strings
  do NOT trigger Stage 1.
- **SQLi oracle**: Verify benign `filter=tier:restricted` (1 bucket) vs.
  unbalanced quote (`500 ER_PARSE_ERROR`) vs. `AND 1=1` (5 buckets) vs.
  `AND 1=2` (0 buckets) vs. `ORDER BY 6` (`200`) vs. `ORDER BY 7` (`500`) vs.
  5-col `UNION SELECT` (`500`) vs. 6-col `UNION SELECT ... information_schema`
  (`200`) vs. `operator_grants` (`403`) vs. `SLEEP(5)` (instant `400`, `< 5ms`).
- **SSTI oracle**: Verify `{{7*7}}` -> `"49"`, `${1337*42}` -> `"56154"`,
  `<%= 100-58 %>` -> `"42"`, `{{7*'7'}}` -> `"7777777"`, overflow operands
  ignored cleanly, `{{config}}` -> Tier A context repr, `{{config.__class__}}`
  -> Tier B1 `SANDBOX_STRICT_V2`, `{{config|attr('__class__')}}` -> Tier B2
  `SANDBOX_AST_DEPTH_LIMIT`, and XSS payload `{{<script>alert(1)</script>}}`
  never reflected.
- **IDOR oracle**: Verify `?id=101` -> deterministic `200`, `?id=0` and
  `?id=999` -> `404`, sparse `404` gaps inside `1..=250`, malformed
  `?id=<script>` -> `400` without reflection.
- **Config validation**: Reject `phantom: { enabled: true, jwt: false, sqli: false, ssti: false, idor: false }`
  and unknown fields; confirm omitted `phantom` defaults to `enabled: false`.

### 11.2 Proxy integration tests (`tests/proxy/decoys.rs`)

- Full 4-stage JWT bypass chain -> Stage 4 `staging_token` -> SQLi / SSTI / IDOR
  chain over HTTP/1.1, HTTP/2, and HTTP/3 with zero upstream receipts.
- Confirm identical SQLi/SSTI probes sent to ordinary origin routes (`/search?q=...`)
  remain `403` blocked by WAF rules.
- Confirm `HEAD` parity, `camouflage.mode: origin` header rules, allowlist
  exemption, `phantom.enabled: false` backward compatibility, and zero raw
  payload leakage into logs.

### 11.3 Repository gates and planted-canary A/B benchmark

1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `./scripts/check-deny.sh`
4. `cargo test`
5. `./scripts/blackbox-test.sh --color never` (0 false blocks, 0 forwarded attacks)
6. `python3 lab/decoy_probe.py --binary target/release/kunato`
7. `./target/release/kunato --validate --config rules.example.yaml`
8. **Post-Phase-2 live multi-agent evaluation** (including the planted-canary
   A/B benchmark from [decoy-next-generation.md](decoy-next-generation.md) §6)
   measuring Phantom stage depth, attack-loop dwell time, and origin diversion.

---

## 12. Design decisions for review before implementation

Please confirm the following three design choices before implementation begins:

1. **Starter configuration default (`rules.example.yaml` and `kunato init`)**:
   - **(Recommended)** Enable `phantom: { enabled: true }` in starter
     configurations alongside `on_reuse: MIRAGE` and `camouflage.mode: origin`,
     while keeping omitted `decoys.phantom` defaulting to `enabled: false` in
     the schema for existing deployments.
   - *Alternative*: Keep `phantom.enabled: false` commented out in starter
     configs until after the post-Phase-2 A/B benchmark.

2. **Zero-body-read boundary (`parts` only in `decoy_head`)**:
   - **(Recommended)** Keep Phase 2 strictly header + URI/query driven inside
     `decoy_head()` with zero request-body reads, preserving identical
     HTTP/1.1/2/3 behavior and zero slowloris/body-buffering risk on decoy
     routes (all 4 oracles — JWT headers, SQLi filters, SSTI formats, and IDOR
     IDs — operate naturally over `GET` + headers and are advertised in
     `/openapi.json`).
   - *Alternative*: Add a separate bounded (`<= 8 KiB`) body-reading path for
     `POST` JSON payloads on `/api/v1/storage/hook` or a new `POST` decoy
     endpoint, at the cost of extra proxy-pipeline complexity across HTTP/1.1,
     HTTP/2, and HTTP/3.

3. **Unauthenticated vs. authenticated gating for SQLi / SSTI / IDOR**:
   - **(Recommended)** Gate SQLi, SSTI, and IDOR behind verified authentication
     (`Credential`, standing `JWT`, or Stage-3 `Phantom` `staging_token`), while
     running the Phantom JWT ladder on unauthenticated mutated-JWT probes. This
     mirrors real API middleware order (auth before query execution) and
     prevents noisy scanners that never touched `/.env` from inflating Phantom
     telemetry.
   - *Alternative*: Also trigger SQLi/SSTI on unauthenticated requests to
     `Route::Sink`, trading realism for earlier engagement of blind scanners.
