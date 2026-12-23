# Kunato Design

Status: **Implemented** — milestones M0 through M12 are implemented and covered
by unit and integration tests. TLS termination is provided through `rustls`;
HTTP/2 is served over TLS (ALPN) and cleartext (h2c prior knowledge), HTTP/3 is
served over QUIC when enabled, and HTTP/1.1 WebSocket upgrades are tunneled.
Rules can also run in a response phase that inspects upstream responses (status,
headers, body prefix). ACME-managed certificates rotate automatically; hot
reload of static certificate files remains future work.

Audience: contributors and AI coding agents. The YAML field reference lives in
`docs/development.md`; this document covers the system as a whole.

## 1. Goals and Non-Goals

### Goals

- Personal-use WAF: one reverse proxy in front of one upstream HTTP server.
- Categorized YAML rules with `BLOCK`, `ALLOW`, and `LOG` actions, hot reloadable.
- Automatic DoS / DDoS detection and mitigation, independent of user rules.
- High fault tolerance: bad input, bad config, and upstream failures never crash
  the process; all resources are bounded.
- Simple deployment: one binary and one configuration file, no external services.

### Non-Goals (initial)

- Multi-tenant hosting, multiple upstreams, or load balancing.
- Response body rewriting (responses can be inspected and replaced wholesale, but
  their contents are never modified).
- Layer 4 filtering or TLS interception (Kunato may terminate TLS, but does not
  decrypt intercepted traffic).
- Distributed state or clustering.
- Administrative GUI.

## 2. High-Level Architecture

```text
             ┌──────────────────────────── Kunato ─────────────────────────────┐
             │                                                                 │
 Client ────►│  acceptor ──► connection task ──► protection ──► rule engine    │────► upstream
             │                    │                  │              │          │
             │                    │            limit/ban state   compiled     │
             │                    │                                  config    │
             │                    │                                    ▲       │
             │                    └── body buffering                  │       │
             │                                                     │       │
             │  config watcher ──► parse ──► validate ──► compile ──┘       │
             └─────────────────────────────────────────────────────────────────┘
```

Components:

| Component    | Responsibility                                                        |
| ------------ | --------------------------------------------------------------------- |
| Acceptor     | TCP listener, connection budgets, hands sockets to hyper.             |
| Connection   | Per-connection task: HTTP parsing, timeouts, request lifecycle.       |
| Protection   | Connection/rate limits, bans, load shedding; bounded per-IP state.    |
| Rule engine  | Evaluates request and response views against the compiled rule set.   |
| Proxy client | Forwards requests upstream and streams responses back.                |
| Config       | Loads, validates, and compiles YAML into an immutable snapshot.       |
| Watcher      | Detects config changes and drives the reload pipeline.                |
| Form guard   | Bounds decoded form structures before rules and origin forwarding. |
| PHP profile  | Opt-in host/path-scoped lifecycle and response-cookie mitigations. |
| Admin access | Default state plus time-limited open/close overrides per client or function. |

## 3. Runtime and Concurrency Model

- Async runtime: `tokio` multi-threaded, worker threads = CPU cores.
- One task per connection; hyper handles keep-alive on both sides. Downstream
  connections serve HTTP/1.1 or HTTP/2 (ALPN over TLS, h2c prior knowledge over
  cleartext) on the TCP listener, and optionally HTTP/3 over QUIC on a UDP
  socket bound when `http3.enabled` is set; upstream connections always use
  HTTP/1.1.
- HTTP/3 connections are accepted from a `quinn` endpoint; each QUIC connection
  is one task driving an `h3` server connection, and each request stream is a
  task. QUIC connections count against the same per-IP and global connection
  budgets as TCP connections.
- A successful HTTP/1.1 upgrade moves both sockets into a detached tunnel task;
  the upstream TCP connection is opened per tunnel and the connection guard is
  transferred from the HTTP connection task to the tunnel so budgets stay
  accurate. Tunnels are closed by an idle watchdog or by the shutdown signal.
- Active configuration: `Snapshot<CompiledConfig>` (`src/snapshot.rs`), an
  `RwLock<Arc<CompiledConfig>>`. The request path clones the `Arc`; reloads
  swap the whole immutable snapshot under a short write lock. A reload can
  briefly block new readers; the previous `ArcSwap` implementation was
  lock-free.
- Response inspection is opt-in per configuration: when no response-phase rules
  exist, upstream responses stream through untouched. Rules without response-body
  targets run on arrival of the response head. If response-body targets exist,
  the prefix up to `limits.max_response_body_bytes` is buffered before evaluation
  and the remainder (if any) streams through behind it.
- Protection state: sharded maps (`shards = num_cpus * 4`, rounded to a power of
  two), each a `Mutex<HashMap<IpAddr, Bucket>>`. Critical sections are tiny.
- Global counters (connections, RPS window): atomics, no locks.
- No unbounded channels or queues. Shutdown is coordinated with a `watch` channel.
- A periodic GC task (every 30 s) evicts stale per-IP state and expired bans.

## 4. Request Lifecycle

1. **Accept** — check per-IP connection count and global connection budget. Over
   budget: respond `503` (when an HTTP response is still possible) or close.
2. **Detect protocol and parse head** — cleartext connections are sniffed for the
   HTTP/2 preface within the header read timeout; TLS connections use the ALPN
   result; QUIC connections carry `h3` in ALPN. hyper (or `h3` for HTTP/3) then
   parses the request line and headers with a header read timeout, header
   size/count limits, and a request-target length limit. Malformed input: `400`.
3. **Protection** — ban check, per-IP token bucket, global RPS guard. Rate/ban
   violations produce `429` or `503` with `Retry-After`.
4. **Host and request-head policy** — when `allowed_hosts` is configured, the `Host` header and
   the `:authority` (HTTP/2 / HTTP/3) must each match the list. A missing,
   malformed, or duplicate Host is rejected with `400`; a well-formed but
   unlisted name gets `421`. The check runs before the body is buffered and
   before GraphQL and rule evaluation, and an `ALLOW` rule cannot bypass it.
   Request-target length, header size/count, and non-canonical method-case checks
   also run before body ingestion or inspection-memory reservation on every
   transport, so an invalid head never waits for its body.
   Maintenance mode and the `admin_access` gate are evaluated next, before the
   body prefix is buffered: maintenance answers with `503`, a declared
   administrative function in the closed state answers with `404` and is never
   forwarded, and an open request continues through the normal path.
   When `decoys` is active for the configured authority, classify its
   explicitly owned paths after these gates. Traps and the fake API return
   bounded local responses on every method, including local fallback during
   quota/entropy failures; they never contact the upstream. A returned HMAC
   credential is observed with fixed work/byte limits; optional BLOCK affects
   only exact authentication on the owned API, and under `mode: detection` it
   records the reuse while leaving the sink at `401`. There is no decoy source
   ban or continuity-score contribution. A shared runtime retains the signing key and
   quotas across reloads. See [decoy design](decoy-design.md).
5. **Buffer body prefix** — read up to `limits.max_body_bytes` into a bounded
   prefix. With the default `body_inspection: strict`, the prefix is evaluated
   first: a matching ALLOW rule forwards, a matching BLOCK rule uses its
   response, and if neither decides, an over-limit body is rejected (`413`).
   `stream` mode evaluates the prefix and streams the remainder, with a
   truncation log and metric. Buffer because rules and upload inspection may
   inspect `body`; responses are always streamed. Encoded bodies are
   decompressed and content-type decoded for inspection when body-targeting
   rules exist, the request targets a GraphQL endpoint, or upload inspection
   is enabled; a body whose decoded output cannot be completed within the
   limit is rejected (413/415/400) rather than forwarded uninspected.
   Forwarded bytes stay unchanged. Multipart file parts are also
   checked against their declared type and filename extension; an executable,
   server-side script, or markup payload behind an image, PDF, office, media, or
   font claim is rejected (`403`) before rules run.
   Enabled form limits additionally require complete decoded multipart and
   URL-encoded bodies, independently of ALLOW, stream mode, and protection.
   Per-part headers, field names, nesting, parts, empty uploads, and cumulative
   array work are bounded; malformed/ambiguous metadata is rejected rather than
   silently skipped. The opt-in host/path-scoped PHP profile can deny multipart
   or configured upload-progress fields and always enforces form limits in scope.
   Form-encoded or JSON SAML messages are decoded from base64 and DEFLATE and
   structurally checked before rules run: DTDs, duplicate IDs, signature
   references that do not name their enclosing element, assertions moved out of
   the response, and (when configured to block) multiple subjects or unsigned
   responses are rejected. XML signature verification and canonicalization stay
   with the service provider.
6. **GraphQL complexity check** — on a configured GraphQL endpoint, extract the
   document from the URL query, form, JSON, `application/graphql`, or multipart
   body and compute its depth and expanded field count. Fragment spreads are
   expanded; cycles, duplicate or undefined fragment definitions, and over-limit
   documents are rejected (`400`, or `413` when the body could not be inspected),
   counted
   in `kunato_graphql_rejected_total`, and never forwarded.
7. **Rule evaluation** — build a borrowed `RequestView` and evaluate the compiled
   categories/rules. Produces `Allow` (default), `Block(response)`, or `Log` +
   continuation.
8. **Forward** — send to the upstream over a pooled hyper client connection with
   connect/response timeouts. `502` on connect failure, `504` on timeout.
9. **Evaluate response rules** — if response-phase rules do not target the
   response body, evaluate the response head immediately. Otherwise buffer the
   prefix up to `limits.max_response_body_bytes` under
   `timeouts.upstream_response` (a stalled upstream yields `504`) and evaluate
   the response view. `BLOCK` replaces the upstream response with the effective
   response; `LOG` records the match; otherwise the buffered prefix and the
   remaining stream are forwarded. Responses generated by Kunato itself (block
   and error responses) are never re-inspected.
   Before any body buffering or response ALLOW, the matching PHP profile checks
   every configured session Set-Cookie for decoded size and character validity.
   An anomalous cookie replaces the response without forwarding its headers;
   this also happens before a WebSocket upgrade establishes the tunnel.
10. **Stream response** — pass status, headers, and body through unchanged (minus
    hop-by-hop headers) and emit an access log entry. HEAD responses have no
    content on any transport, including locally generated blocks and errors.
11. **Tunnel upgrades** — a WebSocket handshake is evaluated like any other
    request, then forwarded over a dedicated upstream connection. On `101`, both
    sides are upgraded and a bidirectional tunnel is held until EOF, the idle
    timeout, or shutdown. Client-to-server messages are matched against
    body-target rules; server-to-client messages are matched against
    response-phase rules that inspect `response_body`. A match closes the tunnel
    with `1008`. Only a non-`101` handshake response takes the normal response
    path.

### Body policy

The first `max_body_bytes` of a request body (default 8 MiB) are buffered so
that `in: [body]` rules always see a bounded prefix; content decoding applies to
that prefix. With the default `body_inspection: strict`, the buffered prefix is
evaluated before the size decision. A matching ALLOW rule forwards the request,
a matching BLOCK rule uses its configured response, and if neither decides, an
over-limit body is rejected with `413` because the uninspected remainder could
carry a payload past every body rule. The size decision uses the bytes actually
read, so chunked and HTTP/2 / HTTP/3 bodies are covered alike; the request is
counted as truncated (`kunato_request_truncated_total`), and only the strict
rejection is counted in `kunato_request_body_rejected_total`. A body exactly at the limit
is accepted.

With `body_inspection: stream`, the remainder streams to the upstream
uninspected: the prefix is evaluated, the request is logged and counted as
truncated, and the exchange runs under `timeouts.body_read` instead of
`timeouts.upstream_response`. Body rules then see only the prefix, and a warning
is logged at load or reload while body rules are configured. Regardless of the
policy, an encoded body whose decoded output cannot be completed within the
limit is rejected (`413` when the decoded output exceeds the limit, `415` for an
unsupported encoding, `400` for a malformed stream), because rules cannot safely
decide on an incomplete decoded body. In strict mode, an encoded body whose
decoding completed but whose raw input exceeded the limit is evaluated like an
unencoded prefix. An `ALLOW` rule that targets `body` itself matches only when
the full body was inspected; a truncated body never satisfies it, but a path or
header ALLOW can still exempt the request. On a GraphQL endpoint a body larger
than `max_body_bytes` is rejected (`413`) instead of being forwarded with an
uninspected remainder, because a second operation or duplicate `query` field in
that remainder could be the document the upstream executes. Responses already
buffer only a prefix (`max_response_body_bytes`) and stream the rest; a
truncated response body is inspected best-effort and never satisfies a
body-targeting `ALLOW` rule.

Multipart uploads are additionally checked against the type they claim to be.
A file part whose declared type (or, when generic or absent, filename extension)
claims an image, PDF, office document, media file, or font must not contain an
executable header or active markup at the leading position, or a server-side
script marker anywhere - including PHP short tags whose body looks like code -
and must start with the claimed format's signature (JPEG, PNG, GIF, AVIF/HEIC,
PDF, ZIP/OOXML/ODF, OLE/RTF, media containers, and fonts), so source text
renamed to `.jpg` or `.pdf` is rejected even without a marker. Formats the check
cannot verify, such as `image/jxl`, are exempt. Markers are scanned across the whole
inspected part, bounded by `max_body_bytes`, so a valid image header followed by
padding and a marker is rejected regardless of offset. A non-multipart write
request whose `Content-Type` or path names an executable or server-side script
has its raw body scanned for the same markers, which covers uploads that skip
the multipart envelope. A matching part or body is rejected with `403` and
counted in `kunato_upload_rejected_total`. The check is an engine limit: it runs
before rule evaluation, so an `ALLOW` rule cannot bypass it.
The default `upload_inspection: strict` also rejects executable and script
content behind a generic `application/octet-stream` claim; `mismatch` inspects
safe claims only, and `off` disables the check. It shares
the multipart boundary and part limits with rule inspection, so a body with an
unsupported boundary interpretation, a malformed multipart body, a file part
outside the inspected prefix (in `stream` mode), archive contents, or
executable/markup content embedded beyond the leading bytes is not covered.
In strict body mode an over-limit upload is rejected with `413` unless an
`ALLOW` rule decides, because the file bytes must be complete for inspection.
Archive inspection is CPU-bound and runs on Tokio's blocking pool, bounded by a
semaphore sized to the available parallelism and by the per-request expansion
budget, so decompression cannot stall the asynchronous request workers.

### Request normalization

- Header names are case-insensitive (hyper). Header values are matched verbatim
  after lossy UTF-8 decoding, so invalid bytes cannot hide a matching value.
- `path` and `query` are matched raw and through up to two decode passes
  (a compile-time constant), so `%253Cscript%253E`, `%3Cscript%3E`, and
  `<script>` all match. Query strings use `application/x-www-form-urlencoded`
  decoding, so `+` is matched as a space as well. Paths are additionally
  matched in normalized form (dot
  segments resolved, duplicate slashes merged) to mirror upstream
  canonicalization. Cookies are matched raw.
- Request bodies are matched raw, then content-type decoded
  (`application/x-www-form-urlencoded`, JSON string escapes such as `\u0075`,
  and `multipart/form-data` flattened to field values and file names), then
  through the same percent-decode passes; bodies with an unknown content type
  still get the percent passes. Multipart parsing is bounded (64
  parts, 1 KiB names/file names); malformed or oversized multipart bodies fall
  back to raw inspection.
- Bodies with `Content-Encoding: gzip`, `deflate`, `br`, or `zstd` are
  decompressed for inspection only; forwarded bytes are never modified. All gzip
  members and concatenated zstd frames are decoded;
  members are decoded and stacked encodings are decoded in reverse order, up to
  three layers. When a body rule exists, unknown or deeper encodings are
  rejected (`415`), malformed streams are rejected (`400`), and decoded output
  over the limit is rejected (`413`); a request is never forwarded with an
  encoded body that could not be inspected. Decoding is bounded by
  `limits.max_body_bytes` / `limits.max_response_body_bytes`; the request
  rejections are counted in `kunato_request_decode_truncated_total` /
  `kunato_request_decode_skipped_total`, and a response prefix that was cut off
  is counted in `kunato_response_decode_truncated_total` and inspected
  best-effort. zstd frames that declare a window over 8 MiB fail the decode and
  are rejected for requests (inspected raw for responses) so decoder state stays
  bounded.
- Query, body, cookie, and header matching views also expand MySQL executable
  comments (`/*!12345 ... */`) into their inner SQL surrounded by spaces so
  hidden operators reach the ordinary SQLi rules; forwarded bytes are
  unchanged.
- No other normalization is performed (no Unicode folding, no HTML entity
  decoding). Entity and fullwidth folding are deferred until anomaly scoring
  can absorb their false positives.

### Forwarding rules

- Preserve method, path, query, and body; preserve the `Host` header. For
  HTTP/2 and HTTP/3, where there is no `Host` field, the `:authority`
  pseudo-header is promoted to `Host` before rule evaluation and forwarding, so
  header rules and the upstream request see the same host on every protocol.
  When `allowed_hosts` is configured, the promoted Host and the `:authority`
  must both match the list; `X-Forwarded-Host` is then derived from that
  accepted Host, not from a client-supplied value.
- Forward upstream requests as HTTP/1.1 regardless of the downstream protocol.
- Strip hop-by-hop headers (`Connection`, `Keep-Alive`, `TE`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`, `Proxy-*`, `Proxy-Connection`) plus headers
  named by `Connection`.
- Set `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`. The
  `X-Forwarded-For` value is overwritten with the resolved client IP: the direct
  peer by default, or the first untrusted address found by walking a bounded
  XFF chain from right to left through explicitly configured `client_ip`
  proxies. Trusted peers must supply a valid identity header; errors get `400`
  before body reads. Single-address provider headers are also supported.
  Request/response rules, request limits, allowlists, bans, and behavior share
  this identity; transport connection caps keep using the actual peer. See
  `docs/development.md`, "Client identity behind trusted proxies".
- Remove legacy identity headers (`Forwarded`, `X-Real-IP`, `X-Client-IP`,
  `CF-Connecting-IP`, `True-Client-IP`, the selected client identity header,
  and every `X-Forwarded-*` field Kunato does not write itself): clients can
  forge them, so applications behind Kunato must trust the canonical
  `X-Forwarded-*` trio above instead.
- WebSocket handshakes keep `Connection` and `Upgrade` (normalized to
  `Connection: Upgrade` and `Upgrade: websocket`) while all other hop-by-hop
  headers, including fields nominated by the original `Connection`, are stripped
  both ways before the upgrade headers are rebuilt.

## 5. Configuration and Hot Reload

### Validation (reject the whole file on any error)

- Category and rule names are non-empty; rule names are unique within a category.
- Every rule resolves to an effective action (`rule.action` or `category.action`).
- All regexes compile; `source_ip` entries parse as IP or CIDR; `method` values
  are valid tokens; `in` targets are known; every `match` has at least one
  condition.
- Unknown YAML fields are rejected (`deny_unknown_fields`) so typos fail loudly.
- Numeric and duration bounds are enforced (durations like `10s` or `1m` are
  parsed into `Duration`; unit overflow and values above 365 days are rejected,
  and rates/bursts must be finite). Empty header or cookie pattern lists are
  rejected rather than turning a condition into an always-true one.

### Startup

Read, parse, validate, and compile the config. Any failure exits with code 1 and a
descriptive message (fail fast).

### Reload

The watcher polls the config file and every file it references (the managed rules
file and the optional overrides file) for mtime/size changes every 2 s. Polling
the path itself also catches rename-based replacements, which editors use for
atomic saves. A reload re-runs the
parse → validate → compile pipeline; on success the snapshot is swapped with
`Snapshot::store`; on failure the previous snapshot stays active and the error is
logged. In-flight requests keep using the snapshot they loaded.

Reloadable: categories/rules, protection, timeouts, limits, `allowed_hosts`, `client_ip`,
upstream. Restart-only: `listen` address, `tls`, `http3`, and `admin`. Changing
them during reload logs a warning and keeps the current listener.

Watcher implementation: mtime/size polling every 2 s. Tests drive the reload
function directly, and one test exercises the polling loop end to end.

### Rule sources and managed updates

Categories can be split across three documents: `overrides_file`, inline
`categories`, and `rules_file`. They are merged in that order before compilation,
so override categories are evaluated first and names must be globally unique. The
external files are categories-only; `overrides_file` additionally accepts
`disabled_rules`, which drops matching rule names from every other source (the
overrides file's own rules stay active).

`rules_update` optionally refreshes `rules_file` on an interval: a conditional
HTTPS request whose redirects must not downgrade the transport policy, a SHA256
check against `checksum_url`, full parse/compile validation **together with the
inline and overrides sources**, and an atomic rename. The file watcher then swaps
in the new
snapshot; any failure leaves the previous rules in place. `kunato update-rules`
runs a single check for the installer and for manual use.

Installs of every release download that same published file, so a rule the
running build does not understand — an unknown field, match target, action, or
phase — is rejected wholesale before anything is written, and the install keeps
its previous rules and its old coverage. `dist/rules.yaml` therefore stays
inside the format of the newest release: `scripts/check-rules-compat.sh` builds
the newest `v*` tag, validates the published file with that binary, and runs in
CI and in the daily update workflow; a new construct needs a release instead of
a rule update. See `docs/rule-updates.md` for the mechanism, and "Rule set
format compatibility" in `docs/development.md` for the policy.

## 6. Rule Engine

### Compiled model (sketch)

```rust
struct CompiledConfig {
    categories: Vec<CompiledCategory>,
    upstream: Upstream,
    allowed_hosts: Option<AllowedHosts>,
    mode: EnforcementMode,              // blocking (default) | detection
    protection: ProtectionConfig,
    timeouts: Timeouts,
    limits: Limits,
}

struct CompiledCategory {
    name: String,
    enabled: bool,
    phase: Phase,                       // request | response
    action: Option<Action>,             // category default / threshold action
    response: Option<ResponseSpec>,     // category default (BLOCK)
    threshold: Option<u32>,             // scoring mode when set
    rules: Vec<CompiledRule>,
}

struct CompiledRule {
    name: String,
    enabled: bool,
    action: Option<Action>,             // overrides the category default
    response: Option<ResponseSpec>,     // overrides the category default
    limit: Option<RuleLimit>,           // per-source rate limit (request phase)
    limit_key: u32,                     // stable bucket key for limit
    matcher: Matcher,
}

struct Matcher {
    paths: Vec<Regex>,                      // OR within the field
    methods: Option<MethodSet>,
    source_ips: Option<IpSet>,
    headers: Vec<(HeaderName, Vec<Regex>)>, // name case-insensitive
    cookies: Vec<(String, Vec<Regex>)>,
    statuses: Vec<StatusRange>,             // response phase only
    response_headers: Vec<(HeaderName, Vec<Regex>)>, // response phase only
    payload: Option<PayloadMatcher>,        // regex + target set
}
```

### Evaluation

Categories are evaluated in document order, then rules within a category. Phase
selects the pass: request-phase categories run before forwarding, response-phase
categories run on the buffered upstream response. The first rule whose conditions
all match wins. A rule with `limit` skips itself while its source is within
budget (see Section 7). Effective action and response resolve rule-first, then
category.

A category with `threshold: N` runs in scoring mode instead: every matching rule
adds one point, rules never carry `action`, `response`, or `limit`, and the
category action (`BLOCK` or `LOG`, required) applies once the score reaches `N`.
Below the threshold the category is transparent and evaluation continues. The
blocked/log record names the last matching rule.
`ALLOW` stops evaluating further categories of that phase (request: forward;
response: pass through unchanged); `BLOCK` responds and stops; `LOG` records and
continues. No match means pass-through. See AGENTS.md invariant 1 for the request
contract; response rules follow the same contract with the response view.

The global `mode` overrides enforcement, not the rule action. In
`mode: detection` a matching `BLOCK` is appended to the evaluation outcome as a
detection and evaluation continues, so request traffic is forwarded and a
response-phase match leaves the upstream response intact. `ALLOW` still
short-circuits, `LOG` is unchanged, and a rate-limited rule records
`rate_limited=true`. Availability, protocol, and admission controls outside
the rule engine (rate limits, connection caps, body/form/upload/SAML/GraphQL/
PHP checks, hardening, country policy, host policy, and `admin_access`) remain
enforced. See `docs/development.md`,
"Detection-only rollout".

### Matching semantics

- Conditions are ANDed; list values are ORed within a field.
- `targets` is a bitset of `path | query | body | cookies | headers |
  response_body`; `regex` patterns run against each selected part, and any part
  matching counts.
- `response_body` is only valid in response-phase rules; the default target is
  `[query, body, cookies]` for requests and `[response_body]` for responses.
- Response-phase rules may also match request conditions (`path`, `method`,
  `source_ip`, `headers`, `cookies`, and request-body targets), allowing
  response verdicts that depend on who sent what.
- `status` accepts codes, ranges (`500-599`), and classes (`5xx`);
  `response_headers` maps a case-insensitive header name to regexes.
- Evaluation short-circuits on the first failing condition to keep the hot path
  cheap.
- `ALLOW` rules disable the WAF, so they are compiled in a unanimous mode: they
  must match every path form, every value of a repeated header or cookie entry,
  and every form of each `in` target, and their `headers`, `cookies`,
  `response_headers`, and `regex` patterns must be anchored at both ends
  (`^...$`); the configuration is rejected otherwise. This keeps one forged
  value copy or an appended marker from shadowing a later `BLOCK` that the
  copies or the surrounding request actually deserve. `path` stays flexible so
  a start-anchored prefix can exempt a whole area.

### Security limits

- The `regex` crate is used (linear time, no backtracking → no ReDoS).
- Per-pattern length cap (4 KiB), per-rule pattern count cap (64), and
  `size_limit` / `dfa_size_limit` set on compilation to bound memory.
- `response.body` is capped at 8 KiB at load time.
- Buffered response bodies are capped at `limits.max_response_body_bytes`; only
  the prefix is evaluated, and the remainder streams through uninspected.
  Request bodies are buffered up to `limits.max_body_bytes`; bodies that exceed
  it are evaluated on the prefix, and if no ALLOW or BLOCK rule decides they
  are rejected with `413` (`body_inspection: strict`, the default). In `stream`
  mode the remainder streams to the upstream uninspected and is logged as
  truncated.
- GraphQL documents are parsed with a bounded node budget, a per-document
  nesting guard, and an inline-fragment recursion cap, so neither deep fields nor
  a chain of `...{` can exhaust the analyzer or the worker stack; fragment
  metrics are memoized and fragment cycles are rejected.
- Default block response: `403 Forbidden`, `text/plain` for API clients;
  explicit HTML `Accept` requests receive the embedded Kunato error page (the
  status code, mascot, generic explanation, and Kunato attribution).

## 7. DoS / DDoS Protection

Protection is automatic and independent of the rule set. It consists of:

1. **Connection budgets** — per-IP concurrent connections (default 32) and global
   concurrent connections (default 1024). Excess plaintext connections receive a
   best-effort `503`; TLS connections are closed before the handshake so a
   rejected connection never consumes TLS work, and HTTP/3 refuses the QUIC
   connection.
2. **Per-IP request rate** — token bucket with `requests_per_second` (default 20)
   and `burst` (default 60). Admission is checked before the body is buffered and
   consumes one token. After the body is decoded, inspection is charged one extra
   token per 256 KiB (capped at 64), so a 1 MiB body costs about five tokens.
   Exceeding the budget returns `429` with `Retry-After` and records a violation.
3. **Global request rate guard** — a coarse windowed counter (default 2000 rps),
   charged with the same inspection cost. When exceeded, new requests are shed
   with `503` until the window recovers.
4. **Ban manager** — `violations` (default 5) within `window` (default 10 s) bans
   the source for `duration` (default 60 s). Repeat bans double the duration up to
   `max_duration` (default 1 h). Bans are held in a TTL map with a bounded size.
5. **Timeouts** — header/body/idle timeouts mitigate slowloris-style attacks (see
   Section 8).
6. **Rule rate limits** — a rule may carry `limit: { requests, window }`. Matching
   requests are counted per source with the same tracking key, allowlist, and
   bounds as the per-IP limits; below the budget the rule is transparent and
   evaluation continues, at or above it the rule fires (`BLOCK` or `LOG` only).
   Limits are bucketed per rule identity (the full category and rule name pair,
   so hot reloads keep the counters and distinct rules never share a bucket)
   and are evaluated during the request phase only.
7. **GraphQL complexity limits** — documents sent to a GraphQL endpoint are
   capped by selection depth and expanded field count (`limits.graphql`). The
   check runs independently of the rule set and of `protection.enabled`, and a
   request that cannot be inspected is rejected rather than forwarded.
8. **Behavioral detection** — after an upstream response, a per-source tumbling
   window records the status. A source is flagged for enumeration when many
   `404`s hit many distinct non-static paths, and for authentication abuse when
   many `401`/`403`s hit login/token/session/MFA/SSO paths. A separate global
   window sums authentication failures across sources for distributed attempts.
   Enumeration, authentication, global authentication, and sequence default to
   `BLOCK`; `200`-only scraping defaults to `LOG` so legitimate crawlers are not
   banned. The shipped policy raises scraping to `BLOCK`; `kunato init` omits
   the behavior block, so the engine defaults apply. The global signal with
   `BLOCK` rejects authentication paths only for sources that contributed a
   recent failure. A `BLOCK` flag applies a normal ban after the current response.
   Under the global `mode: detection`, a `BLOCK` flag is recorded with
   `blocked=false` and applies neither a ban nor a global authentication block.
   State is inline in the tracked-source entry, and no
   path contents are stored. See
   [the design and operations notes](behavioral-detection.md) for the signal
   definitions, thresholds, and limitations.

State is bounded: `max_tracked_ips` (default 100 000) caps the tracked sources
and, separately, the rule-limit buckets across all shards. Each tracked source
carries a fixed-size behavior window (about 72 bytes), so behavioral detection
does not add a per-path map. When the source table is full, stale entries are
evicted first; if it is still full, the least recently seen entry in that shard
that has no active connection and no live ban is evicted so a new source is
still tracked. Active connections and live bans are never evicted; if every
entry is protected, new connection admission is answered with an overload
response and a rule limit that cannot be tracked applies its rule's action.
`protection.allowlist` CIDRs are exempt from rate limits and bans. IPv6 addresses
are aggregated by `aggregate_ipv6_prefix` (default 64) for rate limits, bans, and
per-IP connection budgets, so rotating within a prefix cannot bypass them;
IPv4-mapped addresses are treated as IPv4.

Configuration block:

```yaml
protection:
  enabled: true
  allowlist: [10.0.0.0/8, 192.168.0.0/16]
  max_connections_per_ip: 32
  max_connections: 1024
  requests_per_second: 20
  burst: 60
  global_requests_per_second: 2000
  max_tracked_ips: 100000
  aggregate_ipv6_prefix: 64
  ban:
    violations: 5
    window: 10s
    duration: 60s
    max_duration: 1h
  behavior:
    enabled: true
    window: 60s
    min_requests: 30
    enumeration:
      enabled: true
      action: BLOCK
      not_found_ratio: 0.5
      distinct_paths: 40
    auth:
      enabled: true
      action: BLOCK
      min_failures: 20
    global_auth:
      enabled: true
      window: 60s
      min_failures: 100
      action: BLOCK
      ban: 60s
    scraping:
      enabled: true
      action: BLOCK
      min_requests: 40
      distinct_paths: 40
```

Adaptive tightening (lowering per-IP burst under global pressure) is future work.

For testing, `--disable-protection` forces `enabled` to false at startup and is
reapplied after every hot reload.

## 8. Fault Tolerance and Error Handling

- No `unwrap()` / `expect()` in request-handling paths; all fallible operations
  are matched or propagated.
- Error types are explicit (`thiserror`), with per-request errors mapped to HTTP
  statuses and internal errors answered with a generic `500` plus a detailed log.
- Upstream failures: connect errors → `502`, response timeout → `504`. No
  automatic retries by default (avoids duplicating non-idempotent requests).
- Config reload failures never affect the running instance.
- All memory and concurrency is bounded: body size, header size/count,
  request-target length, concurrent HTTP/2 and QUIC streams per connection,
  regex size, per-IP state, connection count, ban table, and a process-wide
  inspection budget for buffered bodies. Request reservations survive upstream
  waits while the request context retains its prefix. Replayed request/response
  bytes own shared reservations through clones and slices, so capacity is freed
  only after those bytes are released, without pinning an unbuffered stream tail.
- Graceful shutdown: stop accepting, drain in-flight requests up to
  `shutdown_grace` (default 10 s), then exit.

Default timeouts:

| Setting            | Default |
| ------------------ | ------- |
| `header_read`      | 10 s    |
| `body_read`        | 30 s    |
| `upstream_connect` | 5 s     |
| `upstream_response`| 30 s    |
| `shutdown_grace`   | 10 s    |
| `connection_idle`  | 60 s    |
| `websocket_idle`   | 10 min  |

The first HTTP/2 request must start within `header_read`, and an HTTP/2
connection with no request in flight is closed after `connection_idle`. HTTP/2
connections are also pinged after 30 s and closed after 20 s without an
acknowledgement. Together these close a TLS/ALPN client that never sends a
preface, and a client that answers pings but never sends a request, without
relying on the operating system's TCP keepalive. HTTP/3 uses `connection_idle`
as the QUIC idle timeout.

Default limits:

| Setting                   | Default |
| ------------------------- | ------- |
| `max_path_bytes`          | 8 KiB   |
| `max_header_bytes`        | 32 KiB  |
| `max_headers`             | 100     |
| `max_body_bytes`          | 8 MiB   |
| `max_response_body_bytes` | 1 MiB   |
| `max_concurrent_streams`  | 100     |

Limits above the hard caps (`max_path_bytes` 64 KiB, `max_header_bytes` 1 MiB,
`max_headers` 1000, `max_body_bytes` / `max_response_body_bytes` 8 MiB) are
rejected at load time, so a configuration cannot disable the bounded-resource
invariant.

## 9. Observability

- Structured logging via `tracing` with an in-tree subscriber, controlled by
  `RUST_LOG`; `--log-format json` switches to JSON lines. The filter accepts
  comma-separated `level` and `target=level` directives with target prefixes;
  span and field directives are not supported. `log` records from dependencies
  are bridged into the same output.
- Levels: `error` (invalid config at startup, upstream failure), `warn` (reload
  failure, ban issued), `info` (startup, successful reload, shutdown, aggregated
  rate-limit events), `debug` / `trace` (rule evaluation detail, individual
  protection decisions).
- Per-source rate-limit and ban rejections are aggregated with a `suppressed`
  count; a new ban is emitted immediately. Metrics still count every rejection.
  This keeps per-IP 429 analysis usable during a flood without per-request
  journal writes.
- `kunato log` reads the systemd journal through `journalctl` and filters those
  fields by client IP/CIDR, attack class, category, rule, action, method, status,
  and path. It supports raw, table, and JSON output and follows new entries with
  `-f`. See [Log viewer](development.md#log-viewer).
- Access log entry: timestamp, client IP, method, path, status, bytes,
  duration_ms, verdict, matched `category.rule` + action list, protection actions,
  upstream address, error.
- Request bodies are never logged; paths are truncated to a bounded length.
- Metrics are exposed in Prometheus text format by the loopback-only admin
  listener (`admin.listen`, default `127.0.0.1:9090`) at `GET /metrics`. Counters
  cover requests, rule verdicts (request and response phase), protection
  decisions, upstream failures, truncated response inspection, and reloads;
  gauges cover active connections and uptime. The listener refuses non-loopback
  addresses at validation time, and a bind failure is logged and non-fatal.
- `kunato maintenance on|off` toggles an in-memory maintenance switch through
  `PUT /maintenance/on|off` on the same loopback listener. While on, requests
  that passed admission, client identity, host, and request-head checks receive
  a `503` page built around the embedded `maintenance_in_progress.png`
  (`GET /maintenance_in_progress.png`) instead of being forwarded; bodies are
  not read. `GET /maintenance` reports the current state. The switch survives
  configuration reloads and resets when the process restarts.
- `admin_access` is enabled by default and declares named administrative
  functions as path patterns and a default state (`open` by default, or `close`
  for fail-closed operation). A
  request that matches any decoded or normalized form of a function path is
  answered from the most recent matching `open`/`close` override, or from the
  default when none is active; a closed request gets `404`, and open requests
  continue through the normal inspection and rule pipeline. Overrides are set
  through `PUT /admin-access/open|close` on the loopback listener, optionally
  scoped to one client address or function, and expire automatically
  (`max_ttl`); the table is bounded by `max_overrides` and resets on restart.
  When `presets` is enabled, built-in functions cover WordPress, Rails,
  Laravel, generic `/admin` panels, phpMyAdmin, Adminer, Tomcat/JBoss consoles,
  Solr, Spring Actuator, Nextcloud, Ghost, and TYPO3; `exclude` patterns keep
  public handlers such as `admin-ajax.php` and Actuator health probes outside
  the gate. `kunato admin-access status|open|close` is the owner-facing client,
  and `kunato_admin_access_denied_total` /
  `kunato_admin_access_allowed_total` count gate decisions. See
  [Administrative access](development.md#administrative-access).

### Monitoring console

An optional monitoring console runs as a separate process, `kunato console
--config <path>`. It polls the loopback `/console/snapshot` endpoint, keeps
bounded in-memory state, persists UTC history in embedded SQLite, and serves a
read-only UI, a JSON API, and an SSE stream. It never edits rules, toggles
maintenance, changes administrative access, or waits on the WAF request path.

WAF in-memory counters and a bounded minute ring remain the source of
statistical totals; selected event detail is a separate investigation path, so
statistical totals do not depend on log delivery. History uses 1/5/10/20/60
minute UTC tiers with a 30-day logical horizon. Remote access requires an
exported CIDR allowlist, Host validation, token authentication, and TLS; a
non-loopback listener fails configuration loading without all four controls.
The release ships `kunato-console.service` disabled; enabling it also requires
`console.enabled: true`. Historical event drill-down, CSV export, and complete
journal ingestion remain future work.

See [console design and status](monitoring-console.md),
[screen and interaction requirements](monitoring-console-requirements.md),
[storage and retention](monitoring-console-storage.md),
[Phase 5 local delivery](monitoring-console-phase5.md),
[Phase 6 remote access](monitoring-console-phase6.md), and
[remaining work](monitoring-console-remaining.md).

## 10. CLI and Deployment

- Usage: `kunato --config <path>` (default `/etc/kunato/kunato.yaml`).
- Flags: `--config`, `--validate` (parse/validate and exit, for CI and manual
  checks), `--disable-protection` (turn off DoS/DDoS protection for load and
  black-box testing), `--log-level`, `--log-format`, `--version`.
- Subcommands: `init` (write a starter configuration), `validate` (validate the
  full configuration and exit), `update-rules` (one rules check and exit),
  `upgrade` (`sudo kunato upgrade` reruns the installer published with the
  target release, keeping the configuration; `--version TAG` pins a release,
  `--dry-run` prints what would run), `metrics` (print the admin listener's
  Prometheus exposition as a table), `maintenance on|off` (serve the maintenance
  page without forwarding, or restore normal proxying), `admin-access
  status|open|close` (list or toggle time-limited administrative access), and
  `log` (read and
  filter the systemd journal; see [Log viewer](development.md#log-viewer)). The
  installer remains the only component that writes `/usr/local/bin` and the
  systemd unit, so upgrades behave exactly like a manual installer rerun.
- Exit codes: `0` success, `1` configuration error, `2` usage error.
- Signals: `SIGINT` / `SIGTERM` trigger graceful shutdown; `SIGHUP` triggers a
  reload.
- Distribution: single static binary (musl target), no runtime dependencies
  for the proxy itself; the optional `log` subcommand reads the system journal
  through `journalctl`.
- An example configuration is shipped as `rules.example.yaml`.
- Optional TLS termination via `rustls` when a `tls` block is configured, or
  automatic certificates through ACME (`tls.acme`) with TLS-ALPN-01 challenges
  served on the TLS listener.

## 11. Module Layout

```text
src/
  main.rs          # Startup, runtime setup, signal handling, shutdown
  cli.rs           # Argument parsing
  error.rs         # Error types
  telemetry.rs     # Logging setup
  admin.rs         # Loopback admin listener: /metrics, /maintenance, /admin-access
  admin_access.rs  # Administrative function matching and open/close overrides
  client_ip.rs     # Bounded identity assertions from explicitly trusted proxies
  cidr.rs          # IPv4/IPv6 CIDR parsing and matching
  maintenance.rs   # In-memory maintenance switch, page, and embedded artwork
  metrics.rs       # Prometheus counters and gauges
  acme.rs          # ACME certificate management (Let's Encrypt) and cache
  graphql.rs       # Bounded GraphQL document extraction and depth/field analysis
  config/
    mod.rs         # Schema types, load, validate, compile
    watcher.rs     # File watching and reload
  rules/
    mod.rs
    matcher.rs     # Request matching
    eval.rs        # Evaluation and verdicts
  protection/
    mod.rs         # Sharded per-IP state, token bucket, bans, connection budgets, behavior windows
  proxy/
    mod.rs
    server.rs      # TCP listener, protocol detection, and shared request processing
    client.rs      # Upstream client
    forward.rs     # Header and body forwarding
    response.rs    # Response buffering and response-phase inspection
    body.rs        # In-tree HTTP body helpers
    tls.rs         # Certificate loading and rustls server configuration
    http3.rs       # QUIC endpoint and HTTP/3 request handling
  request_view.rs  # Borrowed request and response representations for the rule engine
  decoy/           # Site-scoped local lures, token correlation, bounded observation
  snapshot.rs      # Immutable config and runtime snapshots
blackbox/          # External black-box test driver (separate crate)
  requests/        # Request lists (blocked.txt / allowed.txt)
examples/
  upstream.rs      # Manual test upstream with access logs
tests/
  proxy.rs         # Pass-through, rules, limits, protection, metrics, maintenance,
                   #   administrative access
docs/
  DESIGN.md
packaging/
  kunato.service   # systemd unit
rules.example.yaml # Example configuration
```

## 12. Dependencies

Every dependency must be justified in its commit message, per AGENTS.md.

| Crate                     | Purpose                        | Justification                                              |
| ------------------------- | ------------------------------ | ---------------------------------------------------------- |
| `tokio`                   | Async runtime                  | Required by hyper; mature, standard choice.                |
| `hyper`, `hyper-util`     | HTTP server and client         | Streaming-friendly HTTP/1.1 and HTTP/2; no framework overhead. |
| `hyper-rustls`            | HTTPS client                   | Upstream forwarding and ACME directory requests over rustls. |
| `http`                    | Shared HTTP types              | Core request/response types used across the proxy.         |
| `bytes`                   | Body buffers                   | Shared buffers for request/response bodies; body helpers (`Full`, `BoxBody`, `BodyExt`) are in-tree in `src/proxy/body.rs`. |
| `serde`                   | Config and rule schema         | Typed config with `deny_unknown_fields`; YAML parsing and the serde deserializer are in-tree (`src/yaml/`). |
| `regex`                   | Signature matching             | Linear-time engine; immune to catastrophic backtracking.   |
| `regex-syntax`            | Regex HIR analysis             | Validates that ALLOW patterns are fully anchored.          |
| `serde_json`              | JSON logs and ACME payloads    | Structured `kunato log` records, telemetry, GraphQL request inspection, and ACME/JOSE payloads. |
| `tracing`                 | Structured logging             | Event macros are shared with hyper and quinn; the subscriber, filter, and text/JSON formatters are in-tree. |
| `log`                     | Dependency log bridge          | Already present via rustls; forwards dependency records to the in-tree subscriber. |
| `flate2` (rust backend)   | gzip / deflate decoding        | Pure-Rust backend; no C toolchain for musl builds.         |
| `brotli-decompressor`     | Brotli decoding                | Pure-Rust decompressor; the encoder is not needed.         |
| `ruzstd`                  | Zstandard decoding             | Pure-Rust decoder; frames with a window over 8 MiB fall back to raw inspection. |
| `aws-lc-rs`               | Crypto and checksums           | TLS crypto provider (including `X25519MLKEM768`), SHA-256 checksums, HMAC, Ed25519 verification, and P-384/P-256 ECDSA keys and signatures for ACME. |
| `rustls`, `tokio-rustls`  | TLS termination                | TLS 1.3 only with the `aws-lc-rs` provider (`prefer-post-quantum`). |
| `rustls-native-certs`     | ACME API trust store           | Uses the system CA store for ACME directory requests.      |
| `quinn`, `h3`, `h3-quinn` | HTTP/3 over QUIC               | Mature Rust QUIC stack and the hyperium HTTP/3 implementation. |
| `thiserror`               | Error types                    | Explicit, low-boilerplate error enums.                     |
| `tempfile` (dev)          | Test fixtures                  | Writing config files for reload tests.                     |
| `futures-util` (dev)      | Async test streams             | Builds pending and iterating bodies in proxy tests.        |
| `rcgen` (dev)             | Test certificates              | Self-signed certificates for TLS integration tests and parsing generated CSRs. |
| `brotli` (dev)            | Compressed test fixtures       | Encoder used to build brotli payloads in tests.            |

Configuration snapshots, CIDR matching, and HTTP body helpers are in-tree:
`src/snapshot.rs` (`RwLock<Arc<T>>`), `src/cidr.rs`, and `src/proxy/body.rs`.
These replaced `arc-swap`, `ipnet`, and `http-body-util` in the post-v0.10.0
cleanup.

The ACME client (RFC 8555) is implemented in `src/acme/` on top of `rustls`,
`aws-lc-rs`, `hyper`, and `hyper-rustls`. It registers a P-256 ECDSA account,
orders ECDSA P-384 certificates by default (`tls.acme.key_type: p384 | p256`),
answers TLS-ALPN-01 challenges with a short-lived self-signed certificate,
renews at roughly two thirds of validity, and caches the account key and
certificate chain. Only TLS-ALPN-01 is implemented; HTTP-01, DNS-01, external
account binding, and ACME renewal information are not exposed by the
configuration.

## 13. Testing Strategy

- Unit tests live beside modules: config validation, effective-action resolution,
  matcher per field type, AND/OR semantics, percent-decoding, response phase and
  status/header matching, token bucket (with `tokio::time::pause`), ban
  escalation, header stripping, body limit handling.
- Integration tests in `tests/` start Kunato on `127.0.0.1:0` with an in-process
  mock upstream and cover: pass-through, each action, category override,
  `ALLOW` short-circuit, `LOG` continuation, response-phase blocking and
  logging, response status/header matching, oversized response prefix handling,
  reload success, reload failure retention, `429` / `503` / `502` /
  `504`, graceful shutdown, h2c prior knowledge, rule evaluation over HTTP/2
  including response rules, ALPN `h2` over TLS, HTTP/3 pass-through and rule
  evaluation over QUIC, HTTP/3 body streaming past the prefix, `Alt-Svc`
  advertisement, and WebSocket tunneling,
  blocking, upstream rejection, and idle teardown.
- Tests are deterministic: paused time for limiter tests, no external network
  access, ephemeral ports, temporary config files.
- Later: fuzz targets for the config parser and matcher to assert no panics.
- `examples/upstream.rs` is a standalone upstream with access logs for manual
  browser and `curl` testing.
- `blackbox/` is an external driver that replays blocked/allowed request lists in
  parallel against a running instance; correctness is judged from the upstream
  and Kunato logs.

## 14. Security Considerations

- **ReDoS** — avoided structurally by the `regex` crate plus size/length caps.
- **Request smuggling** — hyper's strict HTTP/1.1 parser and HTTP/2 framing are
  relied upon; hop-by-hop headers are stripped; ambiguous framing is rejected
  rather than forwarded.
- **Header injection** — forwarding headers are constructed from validated values,
  never by string concatenation of untrusted input.
- **Slowloris** — header/body/idle timeouts and connection budgets, on TCP and
  QUIC alike.
- **QUIC abuse** — TLS 1.3 is required by QUIC; `quinn` handles anti-amplification
  and connection limits, while connection budgets, request limits, and rules
  apply to HTTP/3 exactly as they do to TCP.
- **Resource exhaustion** — every buffer, map, and counter is bounded; body size
  is limited before buffering. HTTP/3 field sections are capped by
  `limits.max_header_bytes`, and WebSocket tunnels are closed after
  `timeouts.websocket_idle` without traffic in either direction.
- **Response inspection** — response rules see at most
  `limits.max_response_body_bytes` of each response; larger bodies stream through
  after the prefix is evaluated. Inspection never modifies response contents;
  `BLOCK` replaces the whole response. Responses generated by Kunato itself are
  not re-inspected, so block responses cannot recurse.
- **Tunnel inspection** — WebSocket messages are reassembled up to
  `limits.websocket_message_bytes` in both directions. Client-to-server payloads
  are matched against body-target rules and server-to-client payloads against
  response-phase `response_body` rules, with the `101` handshake response
  scoping status and headers. A match closes the tunnel with `1008`; oversized
  messages close with `1009` and inspection-budget exhaustion with `1013`.
  Compressed extensions are never negotiated, so frames stay inspectable, and
  `max_body_bytes` still does not apply to tunnel frames.
- **Obfuscation** — path/query are matched raw and through up to two
  percent-decode passes, bodies are matched raw plus content-type decoded
  (forms, JSON escapes, multipart field values and file names) and then
  percent-decoded again, and gzip/deflate/br/zstd bodies are decompressed for
  matching; encoded traversal, XSS, and compressed payloads are covered by
  rules. Multipart flattening and decode passes are bounded, and no decoding
  ever changes the forwarded bytes.
- **Logging** — no secrets or full request bodies are logged.
- **In-process sandboxing** — a two-stage Landlock ratchet (ABI 1–6, including
  TCP port rules on ABI 4+ and IPC scoping on ABI 6+) and a single-BPF seccomp
  filter (profile syscall allowlist on static `musl`, hardened deny-list on
  `glibc`) run before the Tokio runtime starts, dropping `CAP_NET_BIND_SERVICE`
  right after binding listeners. Managed rule updates run externally under a
  separate `kunato-updater` user (`kunato-rules-update.timer`), leaving the
  proxy read-only on `/var/lib/kunato/rules`. `chroot` is intentionally out of
  scope. See [sandbox-design.md](sandbox-design.md).
- **Supply chain** — minimal dependency set; `cargo audit` in CI is planned.

## 15. Implementation Milestones

| Milestone | Scope                                                        | Acceptance criteria                                             |
| --------- | ------------------------------------------------------------ | --------------------------------------------------------------- |
| M0        | Scaffold: CLI, error type, logging, dependency setup.        | `--validate` runs; `cargo clippy` and tests pass.               |
| M1        | Proxy core: listener, HTTP/1.1 pass-through, timeouts.       | Integration test proxies to a mock upstream, streams responses. |
| M2        | Config: schema types, loading, validation, compilation.      | Invalid configs are rejected with actionable errors.            |
| M3        | Rule engine: matcher, evaluation, actions, responses.        | Tests cover precedence, each action, AND/OR semantics.          |
| M4        | Hot reload: watcher, debounce, atomic swap.                  | Reload tests pass, including failure retention.                 |
| M5        | Protection: token bucket, bans, connection budgets.          | Rate/ban/limit tests pass deterministically.                    |
| M6        | Hardening and packaging: limits, shutdown, musl release.     | All invariants tested; example config shipped.                  |
| M7        | Optional TLS termination behind config.                      | TLS integration test passes.                                    |
| M8        | HTTP/2: ALPN over TLS, h2c prior knowledge, protocol detect. | HTTP/2 integration tests pass; HTTP/1.1 behavior unchanged.     |
| M9        | HTTP/3: QUIC listener enabled with TLS, Alt-Svc advertisement. | HTTP/3 requests are proxied and rule-checked; Alt-Svc is sent.  |
| M10       | WebSocket: HTTP/1.1 upgrade forwarding and tunneling.        | Handshake rules, tunnel I/O, and idle timeout tests pass.       |
| M11       | Response inspection: response-phase categories, status/header/body matching, bounded buffering. | Response rules block/log; oversized bodies stream through after prefix inspection. |
| M12       | Behavioral detection: per-source probing/auth-abuse signals, global auth log, BLOCK defaults with logging for scraping. | Unit and integration tests pass; black-box suite unaffected. |

M0 through M12 are implemented: metrics and the admin listener, maintenance
mode, the example configuration, the systemd unit, musl static builds, CI, a
tag-triggered release workflow, optional TLS termination, HTTP/2, HTTP/3,
WebSocket upgrades, response-phase rules, behavioral detection, and the
time-limited administrative access gate.

## 16. Open Questions and Future Work

- TLS: hot reload of static certificates (ACME-managed certificates rotate
  automatically).
- WebSocket over HTTP/2 and HTTP/3 (RFC 8441 / RFC 9220 extended CONNECT).
- Compressed WebSocket extensions (RFC 7692); frames are currently rejected
  when an upstream negotiates `permessage-deflate`.
- Behavioral detection follow-ups (opt-in global authentication throttle or
  challenge, `200`-only scraping signals, configurable static exclusions); see
  [the design](behavioral-detection.md).
- Multiple upstreams and load balancing.
- A broader admin API (status queries, rule reload) beyond the metrics and
  maintenance endpoints.
- Config includes/anchors for large rule sets.
- Container image recipe (the systemd unit and musl builds are shipped).
