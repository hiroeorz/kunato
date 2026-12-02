# Experimental decoy design

Date: 2026-11-10

Status: First release, scatter extension, restore trail, Phase 1/1.5 stealth
upgrade, Phase 2 Phantom Vulnerabilities (Mirage Oracles), Phase 3 Asymmetric
Defense Coupling, Phase 4 Semantic Steering (polymorphic multi-axis trail,
high-density technical artifacts, intermediate milestones, and deterrence), and
Phase 5 AI Adaptivity Telemetry & Monitoring Console / EDR Integration are
implemented. Starter configurations enable Phases 1–4 by default, and Phase 5
telemetry exports automatically whenever decoys are active. The configuration
requires a new binary release and is not distributed through managed rule
updates.

Related documents: [next-version concept](next-version-ai-defense.md#4-use-decoys-to-obtain-evidence-of-attack-progression),
[next-generation decoy architecture](decoy-next-generation.md),
[Phase 1 stealth design](decoy-phase1-stealth.md),
[Phase 2 Phantom design](decoy-phase2-phantom.md),
[Phase 3 coupling design](decoy-phase3-coupling.md),
[Phase 4 steering design](decoy-phase4-steering.md),
[Phase 5 adaptivity telemetry design](decoy-phase5-telemetry.md),
[behavioral detection](behavioral-detection.md), and
[lab evidence model](security-lab-testing-model.md).

## 1. Decisions

Kunato will optionally serve small fictional configuration files containing a
credential for an HTTP endpoint that also exists entirely inside Kunato. It
will recognize the credential when it returns in another request, including
from a different source address.

| Area | First-release decision |
| --- | --- |
| Activation | Shipped and generated configs enable explicit sites; absent `decoys` means disabled |
| Lure | A fictional credential for a configured, same-site HTTP API |
| Ownership | Explicit sites and exact paths; every method on an owned path stays local |
| Evidence | Distinguish a credential presented to the fake API from a token occurrence elsewhere |
| Shipped action | `BLOCK` rejects only a qualified request to the fake API; no behavioral score |
| Schema fallback | An omitted action remains `LOG` for existing local configurations |
| Source ban | Excluded from the first release |
| Tokens | Process-local HMAC key, random nonce, authenticated expiry and site scope |
| State | No token table; fixed global state and fixed additions to tracked-source entries |
| Transports | HTTP/1.1, HTTP/2, HTTP/3, and observation of WebSocket handshake headers |
| Upstream | No connection, lookup, or request for an owned decoy path |
| Dependencies | Existing `ring`, `http`, and bounded decoding helpers; no new crate |

The useful claim is **recognition of a returned decoy credential**. This is not
proof of a person's identity, malicious intent, AI use, or delivery of the
original response to a particular person. It does not invalidate all IP
rotation: recognition works only when the credential returns through this
Kunato process before it expires.

## 2. Threat model and evidence

An untrusted client may retrieve, alter, share, encode, or replay any decoy
response. It may send valid tokens through other people's browsers, quote them
in articles, and generate enough invalid candidates to exhaust inspection.
Multiple people can share an IP or an aggregated IPv6 prefix.

HMAC establishes that the token was minted by this process for this site and
purpose. It does not authenticate the party presenting it. Consequently:

| Observation | Classification | Decoy action |
| --- | --- | --- |
| Fetch an owned configuration path | `issued` if a token-bearing response is built | Return the bounded local response |
| Valid token as the entire accepted authentication credential on the owned API | `credential` reuse | `LOG`, or reject this request with `403` under `BLOCK` |
| Valid token in a path, query, cookie, Basic credentials, body, or another endpoint's headers | `occurrence` | Log only |
| Wrong-site, altered, expired, unknown-version, or malformed token | No reuse evidence | No decoy enforcement |
| Inspection cannot finish within its budget | Incomplete observation | No token-based enforcement on ordinary application traffic |

An image request containing `?token=<valid-token>` must never produce a decoy
ban or an additional behavioral score. A scanner that checks a leaked secret
may produce credential evidence; logs must describe the observation without
labeling its source as a confirmed attacker.

AWS, database, and external Git credentials are not first-release lures. Their
normal use may bypass Kunato, and AWS SigV4 derives a signature rather than
sending the secret key itself. That restriction follows from
[AWS's signing protocol](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).
No real cloud account, DNS callback, database, or third-party credential
validation service is involved.

## 3. Proposed configuration

The following block is the complete first-release configuration surface.
Values shown for limits are schema defaults. The shipped and generated policy
explicitly enables the three sample presets and `BLOCK`; an omitted block is
still disabled and an omitted action is still `LOG`. Site definitions have no
implicit schema default.

```yaml
decoys:
  enabled: true
  token_ttl: 30m
  on_reuse: BLOCK
  issuance:
    per_minute: 60
    burst: 10
    per_source_per_minute: 6
    per_source_burst: 2
  verification:
    per_second: 256
    burst: 256
  observation:
    body: true
  sites:
    - name: blog
      origin: https://blog.example.com
      sink: /_decoy/api/v1/storage/list
      presets: [dotenv, git-config, wordpress-backup]
      disabled_paths: []
      paths:
        - path: /.env.production
          template: dotenv
```

Configuration rules:

- Use `deny_unknown_fields` throughout. `on_reuse` accepts only `LOG` and
  `BLOCK`. `ban` and `source_ban` are unsupported fields in this release.
- An omitted block is disabled. An explicitly disabled block may omit sites;
  any supplied values must still validate. An enabled block requires 1..16
  sites. `allowed_hosts` is optional.
- Site names match `[A-Za-z0-9._-]{1,64}` and must be unique. Origins must also
  be unique after canonicalization. Runtime site matching has no wildcard or
  inferred site. `kunato init` writes one explicit site using the first ACME
  domain or allowed host; wildcard inputs use the `blog` subdomain. Without
  either input it writes `https://blog.example.com` for the owner to replace.
- An origin is an absolute `https` origin without user information, a query,
  or a fragment; its path is empty or `/`. Reuse Host parsing for ASCII DNS
  names, IPv4, bracketed IPv6, and ports. DNS names are lowercase with the
  existing trailing-dot normalization. Canonical origins omit port 443.
- Match requests by the validated Host/authority, not by `X-Forwarded-Host`,
  `Forwarded`, or a guessed TLS scheme. For site matching, an absent port and
  explicit 443 are equivalent; a nondefault port must match explicitly. The
  existing `allowed_hosts` check, when configured, still runs first and may be
  stricter. Without it, nonmatching domains keep their normal routing.
- When `allowed_hosts` is configured, validate that the origin authority or
  its explicit default HTTPS port alias is accepted by that policy. The
  owner must allow the actual authorities used by their proxy. A TLS-terminating
  CDN can use HTTP to Kunato; the configured public origin remains HTTPS.
- `token_ttl` is a whole number of seconds in 1m..24h. Issuance rates are
  1..6000/minute globally and 1..600/minute per source. Bursts are 1..100;
  source rates and bursts must not exceed their global counterparts.
- Verification rate and burst are each 1..4096. Limits cannot be zero to
  disable bounding. Use `enabled: false` to disable the feature.
- Rate fields specify token-bucket refill rates. A capacity `B` and rate `R`
  permit at most `B + R * elapsed` operations from a full bucket; they are not
  exact rolling-minute quotas.
- A site has one required sink and at least one effective trap. Accept at most
  32 traps per site and 128 across the configuration, including presets.
- Configured paths are literal, case-sensitive absolute paths of at most
  512 ASCII bytes. Permit only `/` and unreserved ASCII characters
  (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`). Reject repeated slashes and
  `.`/`..` segments. Require that path
  normalization leaves each configured path unchanged. No regex is accepted.
- Local `paths` replace a preset at the same literal path. Duplicate local
  paths are errors. `disabled_paths` removes preset paths only; an unknown
  removal or a simultaneous local replacement and removal is an error.
- The sink must not equal any trap. Site names, origins, sinks, and effective
  traps are compiled and validated before snapshot installation.

Declaring a path explicitly transfers its routing to Kunato while decoys are
active for that site. Kunato cannot check that the upstream has no legitimate
route there without violating local-only operation. Configuration inspection
must list every effective path and its template. Startup/reload warnings must
identify overlaps with administrative functions, content routes, and PHP or
GraphQL scopes. These are warnings, because a deliberate overlap can be useful;
the priority in Section 5 always applies.

### 3.1 Presets

Presets are opt-in individually; an omitted `presets` is an empty list.

| Preset | Exact paths | Template |
| --- | --- | --- |
| `dotenv` | `/.env` | `dotenv` |
| `git-config` | `/.git/config` | `git-config` |
| `wordpress-backup` | `/wp-config.php.bak`, `/wp-config.php.old` | `wp-config` |
| `spring-env` | `/actuator/env` | `spring-env` |

Do not include live `/wp-config.php`, diagnostic endpoints, arbitrary `/admin`
paths, or every ecosystem by default. The Spring preset can be hidden by a
closed `spring-actuator` administrative function. Decoys do not reopen it.

### 3.2 Switches and exemptions

Effective activation is `decoys.enabled && protection.enabled`. The CLI's
`--disable-protection` override therefore also disables decoys, including local
path ownership; requests then take the existing rules/proxy path. Emit a
control-plane warning when configured decoys are suppressed by this switch.

`protection.behavior.enabled` and `behavior.sequence.enabled` do not control
decoys. An `ALLOW` rule does not bypass owned routes or decoy API enforcement.
Sources in `protection.allowlist` are exempt from token observation and
enforcement. They receive a local `404` on owned routes, without token
issuance; they never reach the upstream through an owned path.

Disabling decoys is an explicit routing change, unlike quota exhaustion.
Operators who need those paths closed even with decoys disabled must retain
their existing rules or administrative policy.

## 4. Local templates and sink

Templates are embedded fixed strings with only two substitutions:
`{{API_URL}}` and `{{TOKEN}}`. The URL is constructed from the configured origin
and sink, never from a request header. Configuration identifiers are not read
from the filesystem, environment, upstream, or a real application's settings.

For example, `dotenv` returns:

```dotenv
APP_NAME=blog
APP_ENV=production
INTERNAL_API_URL={{API_URL}}
INTERNAL_API_TOKEN={{TOKEN}}
```

The `git-config` template has a fictional noncredential remote under
`example.invalid` and an `[internal-api]` section with `url` and `token` fields.
The `wp-config` template contains `INTERNAL_API_URL` and `INTERNAL_API_TOKEN`
definitions. `spring-env` is JSON with fictional `internal.api.url` and
`internal.api.token` values. Use `serde_json` serialization for JSON escaping.
Every template points to the same site's owned sink and uses the same token
purpose. It never embeds a working deployment credential.

The advertised authentication is `Authorization: Bearer <token>` or the entire
`X-Api-Key` value. Documentation explains this convention; no active script,
redirect, external resource, or instruction for exploiting another system is
included. These templates are deliberately small experiments, not a claim of
indistinguishable application emulation. Operational identification belongs in
logs and documentation rather than a fake-secret disclosure alarm.

### 4.1 Route behavior

| Owned route / condition | Response | Token issued? |
| --- | --- | --- |
| Trap, `GET`, quota available | `200`, rendered template | Yes |
| Trap, `HEAD`, quota available | `200`, GET-equivalent headers, no body | No |
| Trap, another method or a WebSocket upgrade | Fixed local `404` | No |
| Trap, issuance quota exhausted or tracking unavailable | Fixed local `404` | No |
| Trap, nonce generation failed | Fixed local `503` | No |
| Sink, `GET`/`HEAD`, no qualified credential | Fixed local `401` | No |
| Sink, qualified credential, `LOG` | Local `403` with a scope hint and reuse event (Section 16) | No |
| Sink, qualified credential, `BLOCK` | Fixed local `403` and reuse event | No |
| Sink, authentication verification budget unavailable | Fixed local `503` | No |
| Sink, another method or a WebSocket upgrade | Fixed local `404` | No |
| Exempt source, either owned route | Fixed local `404` | No |

The sink's `401` includes a fixed `WWW-Authenticate: Bearer realm="internal-api"`
challenge and a small JSON error. It never authenticates a real operation or
returns a simulated success in this release. `OPTIONS` gets `404`; it does not
enable CORS. Duplicate authentication fields do not qualify for enforcement;
the sink returns `401` and records ambiguity as incomplete observation.

Each local body is at most 4096 bytes, checked against worst-case substituted
lengths at configuration compilation. HEAD lengths are computable without
minting a token because token length is fixed. HEAD consumes the same issuance
quota as GET but does not produce an `issued` event. Ignore Range and conditional
request headers; never return `206` or `304`. No owned route forwards on a
method mismatch, a rendering failure, or quota exhaustion.

### 4.2 Final response policy

Use an internal response extension to identify every decoy response, including
fallbacks. After the ordinary `response_headers.apply()` step, a shared
finalizer for HTTP/1.1, HTTP/2, and HTTP/3 must enforce:

```http
Cache-Control: no-store
X-Robots-Tag: noindex, nofollow
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

It restores the template's text/plain or application/json Content-Type and
removes ETag, Last-Modified, Age, Content-Encoding, range metadata, Set-Cookie,
Location, Refresh, Link, Content-Location, and all Access-Control-* headers.
The restore trail's entry, page, and access documents are the exception: they
carry no credential, so they are finalized with `ETag`, `Last-Modified`, and
`Cache-Control: no-cache`. The conclusion document carries a credential and
stays `no-store`. It
also restores the fixed Bearer challenge on 401 responses. Content-Length/body framing remains
the transport's responsibility. A global response policy cannot weaken these
properties. Decoy responses bypass response-phase rules and upstream response
observation.

`no-store` directs conforming caches not to retain the response; it is not a
guarantee about arbitrary CDN configuration. See
[RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5).
Deployment validation must check final headers, bypass rules, old cached
objects, and distinct tokens for successive requests through the real CDN.
No claim is made that `noindex` prevents fetching.

## 5. Request pipeline

Preserve the existing early checks and their order:

```mermaid
flowchart TD
    A[Resolve client identity] --> B[Existing admission and ban checks]
    B --> C[Host and request-head validation]
    C --> D{Maintenance enabled?}
    D -->|Yes| M[Local maintenance response]
    D -->|No| E{Administrative gate closed?}
    E -->|Yes| N[Local administrative denial]
    E -->|No| F[Classify site and owned paths; observe head]
    F --> G{Owned decoy route?}
    G -->|Yes| H[Local response; never read body or call upstream]
    G -->|No| I[Existing bounded body read and structural inspection]
    I --> J[Passive body observation]
    J --> K[Request rules and ordinary forwarding]
```

An already banned client does not reach decoy issuance. A closed
administrative function wins over a matching decoy, including the sink.

After head validation, compute the existing decoded/normalized path forms.
A configured literal matching **any** form owns the request for every method.
If different forms select different owned routes, return a local `404` rather
than choosing a template or forwarding. Paths are case-sensitive. Query
parameters do not affect ownership. Never rewrite the upstream request while
observing tokens.

Implement one common head helper called from `server::handle_request` and
`http3::handle_request`; the latter currently has a separate early pipeline.
The internal payload-processing entry point must require or establish a
validated head outcome so direct callers cannot skip local ownership. Admission
must be charged exactly once, not again during internal dispatch.

The head outcome carries a request-local `DecoyObservation`: remaining byte and
verification budgets, up to 16 cached candidate results, incomplete reasons,
and the strongest verified evidence. Carry this same state into payload
processing; body observation does not get a new budget. Finalize one reuse log
on a local exit or before ordinary forwarding. If structural processing exits
early, finalize head evidence without searching the rejected body. Head/body
hooks must not independently log or reverify the same token.

Local responses do not drain an untrusted body. On HTTP/1.1, close the connection
after responding when an unread body is declared. On HTTP/2 and HTTP/3, cancel
only the receive side as appropriate and preserve the response and other
streams. Test pipelined bytes and half-closed streams. Do not add an unbounded
background drain or let an upgrade establish a tunnel on an owned path.
HTTP/3 abandons only request reception with `H3_NO_ERROR`, as specified for an
early complete response in [RFC 9114, Section 4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1).

Body observation runs immediately before request-rule evaluation when ordinary
structural inspection succeeds. A rejected body need not be searched. It is
passive even on `content_routes`, where quoted tokens may be legitimate authored
content. Existing upload, form, PHP, GraphQL, JWT, and resource checks retain
their behavior. A new decoy hook must not turn an incomplete observation into a
structural rejection.

## 6. Token protocol

### 6.1 Encoding and authentication

Use this exact, fixed-length wire representation:

```text
kdt1.<iat16>.<exp16>.<site32>.<nonce32>.<mac64>
```

All fields are lowercase hexadecimal with exactly the indicated character
count; the entire token is 169 ASCII bytes. Interpret `iat` and `exp` as
unsigned 64-bit values and site and nonce as 16 bytes each. The MAC is the full
32-byte HMAC-SHA256 output. No truncated tag or hand-written MAC comparison is
needed.

`iat` and `exp` are seconds elapsed from a process-local monotonic start, not
Unix timestamps. Let `now` be elapsed whole seconds when validating. Mint
`iat = now`, `exp = iat + token_ttl`, using checked arithmetic. A second-resolution
token can expire less than one second before the configured duration. Reject
`iat > now`, `exp <= iat`, `exp - iat > 86400`, and `now >= exp`.

This avoids system-clock jumps and clock-skew allowances. UTC timestamps remain
in logs only. Tokens cannot survive restart or move between independent Kunato
instances, which have different keys and monotonic epochs.

Compute site identity as the first 16 bytes of SHA256 over:

```text
"kunato/decoy/site/v1\0" || u16be(name_length) || name_ascii ||
u16be(origin_length) || canonical_origin_ascii
```

Reject a site-ID collision at compilation. The immutable configuration maps
site IDs to sites. This is configuration state, not a token registry.

Derive each nonce from the process key, the site, and the start of the current
`token_ttl` window. Fixed lures are static files, so repeated fetches inside one
window must return byte-identical credentials; deterministic derivation removes
the per-request rotation that a reviewer can use to identify the lure layer. The
authenticated message is:

```text
"kunato/decoy/credential/v1\0" || u64be(iat) || u64be(exp) || site_bytes || nonce_bytes
```

All displayed `\0` bytes in these protocol definitions are literal NUL bytes.
The domain constant binds version and credential purpose. Include no IP address
in the token: recognizing a returned token across sources is the intended
observation. Nonces give probabilistic per-response uniqueness without a
counter. No template ID is required because all templates advertise the same
credential and sink for their site; the issuance log records the template.

Parse fixed lengths and scope first, then call the existing
[`ring::hmac::verify`](https://docs.rs/ring/0.17.14/ring/hmac/fn.verify.html),
which compares in constant time. A verified reuse event also requires current
site membership and an unexpired token. Unknown versions and purposes are not
accepted. There is no token-specific revocation or single-use guarantee.

### 6.2 Key and configuration lifetime

`DecoyRuntime`, shared by the proxy context, holds one 256-bit random HMAC key
and its monotonic epoch. Prepare it before enabling the first snapshot, either
at startup or on a control-plane reload. A failed key generation rejects that
startup/candidate configuration; it never publishes a partially enabled policy.
Do not initialize a key lazily from a request handler.

The key remains unchanged for the process lifetime, including disable/re-enable
and rule/configuration reloads. It is never serialized, logged, or exposed
through Debug. Compiled policies hold a shared runtime handle so a reload can
prepare and retain it before installation; key material belongs only to that
runtime, and request handlers never initialize it. Key persistence and clustered
validation are out of scope.

| Change | Effect |
| --- | --- |
| Rule-only reload | No change to key or tokens |
| Change issuance TTL | New tokens use the new TTL; existing signed expiries remain valid |
| Change templates or traps | Existing credentials for a retained site remain valid |
| Change sink | Existing credentials are recognized on the new sink; the old sink loses ownership unless separately declared |
| Rename site or change origin | Changes site ID; old tokens are no longer accepted there |
| Remove site / disable decoys | New requests no longer recognize its tokens or own its paths |
| Restore the same site / re-enable before expiry | Old tokens can be accepted again under the retained process key |
| Invalid reload | Keep the previous compiled configuration and runtime state |
| Restart | All old tokens become invalid; quotas and log budgets reset |

As elsewhere, an in-flight request retains its configuration snapshot. A
successful disable is not a cancellation barrier for an already building
response. Making TTL shorter is not immediate revocation; operators who need
all credentials invalid immediately must disable the feature and restart
before re-enabling it.

## 7. Bounded recognition

### 7.1 Qualified credential extraction

Inspect exact credentials before doing any substring search. A qualified
credential requires every condition below:

1. The request targets this site's owned sink by path-form matching, with
   method `GET` or `HEAD`, and is not a WebSocket upgrade.
2. It has exactly one accepted authentication field: either one Authorization
   field containing case-insensitive `Bearer`, one ASCII space, and the entire
   token, or one X-Api-Key field containing the entire token. Strip outer HTTP
   optional whitespace only.
3. Neither accepted field is duplicated, and both mechanisms are not supplied
   together. A field exceeding 512 bytes is unqualified. Do not search for a
   credential inside surrounding text to authorize enforcement.
4. Site, MAC, purpose, and lifetime validation succeed.
5. The source is not exempt and sufficient verification budget is available.

Cookies, browser-managed Basic authentication, query values, form posts, and
arbitrary JSON strings never qualify. No CORS headers, Set-Cookie, redirects,
or browser scripts are generated by the sink. This reduces ordinary browser
ambient-credential paths; it still does not establish the user's intent.

### 7.2 Passive observation

The optional observation path searches for valid returned tokens in this order:

1. Accepted authentication fields on other routes, then other values from those
   fields on the sink. Qualified extraction has already received first budget.
2. Raw and existing percent-decoded/normalized path and query forms.
3. Cookie fields, then other request header values in received order.
4. The inspected body prefix when `observation.body` is enabled.

Recognize bounded standard Basic credentials by Base64-decoding at most 1024
encoded bytes of one field, and search the resulting user/password pair only
as passive data. Basic credentials are encoded on the wire as specified in
[RFC 7617](https://www.rfc-editor.org/rfc/rfc7617.html).

The first release has these fixed hard caps, independent of configurable
ordinary request limits:

| Resource | Bound per request |
| --- | --- |
| Total scanned/decoded representation bytes, including qualified extraction | 32768 |
| Body bytes in each eligible raw or already-decoded prefix | 8192, also charged to the total budget |
| Distinct syntactically complete candidates / HMAC verifications | 16 total, including qualified extraction |
| Percent-decoding depth for additional passive forms | 2 |
| Additional Basic decoded output | 768 bytes, charged to the total budget |

Use the `kdt1.` filter on each eligible representation, after its bounded
decoding, not only on raw input. Count complete fixed-length candidates, dedupe
them within the request, and reserve candidate slots for qualified extraction
first. Within the scan budget, inspect every header instance rather than just
the first; ambiguous instances cannot trigger enforcement. A token may cross
body-read frames if it fits entirely inside the inspected prefix.

For uncompressed textual bodies, search the raw prefix and bounded complete
URL-encoded/JSON-string forms using the existing decoding semantics. Cap input,
output, nesting, and work; a truncated escape or incomplete structure is
uninspectable. Do not parse uploaded file bytes as arbitrary credential text;
reuse the existing multipart masking/field interpretation when available.

For compressed bodies, reuse an origin-facing decoded prefix only when the
existing inspection pipeline has already produced it. Do not add an otherwise
unnecessary decompression, change `inspect_body`, force a full body read, or
allocate the configured maximum body solely for decoys. If no decoded prefix
exists, record `encoding` as incomplete observation and omit body searching.
Unsupported charsets, deeper encodings, bytes after the prefix, and established
WebSocket frames are outside first-release observation coverage.

The 8 KiB cap is a scanning cap, not a promise that the proxy buffers only
8 KiB: its existing read path still uses `limits.max_body_bytes`. Additional
decoy buffers must be charged to the existing inspection reservation.

### 7.3 Exhaustion and ordering

Four fake prefixes cannot consume a four-verification allowance before an exact
sink credential: exact extraction is prioritized. Nevertheless, finite passive
budgets remain exhaustible. For example, a seventeenth complete candidate or a
token after 8 KiB may be missed. Do not claim comprehensive credential scanning.

Global verification is a monotonic token bucket shared by all sites and sources.
Each HMAC attempt consumes one token; a passive duplicate reuses its request-local
result. A syntax/scope rejection need not consume HMAC budget but still consumes
scan/candidate work. The bucket may be exhausted by distributed clients.

On ordinary application traffic, stop extra work, emit an incomplete-observation
counter, and continue the existing pipeline. No decoy-induced rejection is
allowed. On the owned sink, return local `503` when an otherwise syntactically
qualified credential cannot be verified due to budget exhaustion. Never assume
an incomplete scan is a clean result or evidence of abuse. Do not wait for
budget refill.

## 8. Actions and behavioral isolation

`on_reuse: LOG` has no additional enforcement effect. `BLOCK` changes only the
qualified sink response from `401` to `403`. Under the global
`mode: detection`, `BLOCK` keeps the sink at `401`, records
`action=BLOCK enforced=false` in the reuse log line, and increments
`kunato_decoy_detected_total`; other decoy limits still apply. A valid
occurrence outside that context always remains log-only, including on a real
API's Authorization field. Existing rules, rate limits, and bans can still act
on those requests for their own reasons.

No `SequenceKind::DecoyToken` is added in the first release. Current continuity
requires score, dimension, and window thresholds and has independent action
settings; feeding it decoy events could turn `on_reuse: LOG` into an indirect
ban. Keep decoy metrics/events separate. All decoy local responses are returned
as local successful dispatch results, not structural `HttpError` values that
the existing wrapper would record as `StructuralReject`. Do not pass local
`401`s, `403`s, or `404`s to upstream auth/enumeration/scraping observation.

Source-wide BAN is deferred. If later authorized as a separate feature, it must
be explicitly opt-in, limited to qualified credential evidence, and use the
existing bounded ban manager, trusted `client_ip`, source allowlist, and ban
limits. Document shared IPv4 and aggregated IPv6 collateral effects; do not
extend bans on replays from already banned sources. Token sharing and induced
requests remain possible even with these restrictions. The shipped policy
chooses request-local BLOCK; operators may select LOG for observation. There is no automatic action
against the source that originally fetched a token.

## 9. Resource and concurrency model

### 9.1 Issuance

All sites share one process-global issuance bucket. Each eligible trap GET or
HEAD must also acquire quota from a per-source bucket inside the existing
tracked-source entry. Keys use the resolved source and existing IPv6
aggregation, never an untrusted X-Forwarded-For value or just the CDN peer.

Track no new source-to-token map. A missing entry or exhausted tracking table
suppresses issuance with local `404`. It does not force insertion, evict a live
ban, change normal traffic's tracking-exhaustion behavior, or forward the trap.
Per-source quota history lasts only as long as its tracked entry; eviction can
reset it. The process-global ceiling still bounds issuance across entry churn.

Acquire global and source quotas without nesting their locks: charge the global
bucket first, release its lock, then try the source bucket. A source denial may
consume global quota without a refund. This is conservative and can suppress
lures during a flood; suppressions are counted, not treated as attacks.

Nonce generation, rendering, hashing, metrics, and tracing occur outside locks.
Signing work is bounded by issuance quota; verification has its separate quota.
Do not add delays, keep attackers waiting, create background tasks per token,
or introduce unbounded queues.

### 9.2 Retained state

Global state consists of the key, monotonic epoch, issuance/verification/log
buckets, and fixed counters. The compiled site/route table is bounded by
Section 3. Each tracked source gains only a fixed issuance bucket and an
optional last-reuse-log instant; it is evicted with the existing entry.
Request-local scratch space holds at most 16 fixed-size token results and the
bounded decoding buffers. A separate inspection reservation holds this scratch
through head/body observation and is released before rule evaluation; the
ordinary body read keeps its existing independent reservation. Path
classification uses the existing bounded head interpretations, like the
administrative gate. Scratch reservation failure skips passive observation on
ordinary traffic and returns a local fallback on owned paths, with `inspection`
limit/incomplete metrics. Mandatory body reservations may reclaim optional
scratch through a weak handle, discard candidate buffers, and retry once;
head evidence remains available, while further passive scanning stops.
Memory is O(configured routes + tracked sources),
with no growth proportional to issued tokens or token TTL.

On hot reload, retain bucket balances; clamp to reduced capacities without
granting a fresh burst. Refill using the old rate up to the policy transition,
then use the new rate. Use a control-plane generation/effective monotonic time
for lazily migrated source entries. A skipped intermediate policy update must
never grant retroactive credit: conservatively retain/clamp the balance and
resume refill from the current transition. In-flight old snapshots must not
revert bucket generations or capacities. There is no lock held across an await
and no global/source lock nesting.

## 10. Logs and metrics

Emit an `issued` event when a token-bearing response is built. This records
creation, not confirmed receipt. Both issuance and verified reuse include
`token_id = first_16_bytes(SHA256(canonical_token_ascii))`, displayed as 32
lowercase hex characters. Do not use a timestamp prefix as identity.

Issuance fields: site name, template enum, configured trap path, resolved client,
transport peer, token ID, and lifetime seconds. Reuse fields: site name, token
ID, resolved client, peer, age seconds, `credential`/`occurrence`, a fixed
location enum, chosen action, and whether observation was incomplete. Use at
most one reuse event per request, preferring credential evidence. Record all
aggregate counters even when a log is suppressed.

This pair of events permits offline correlation between retrieval and later
sources without an in-memory registry. Logs may be sampled, dropped, or lost;
absence of an issuance log is not proof that minting did not happen. No campaign
database or automatic grouping is included.

Issue and reuse logs each have a process-global limit of 60/minute with burst
10. Reuse additionally logs at most once per tracked source per 10 seconds.
Errors are limited to one line per fixed error kind per minute. Count suppressed
events. These limits deliberately trade correlation completeness for bounded
log volume.

Never include tokens, credentials, query strings, bodies, or arbitrary headers
in feature logs. Audit existing path logging as part of implementation: when
decoys are active, route all request-path log fields through a bounded redactor
that recognizes raw and up-to-twice-percent-decoded token prefixes without HMAC
verification. If a token-bearing path or redaction budget is ambiguous, log a
fixed `[redacted]` path. Redact unverified token-shaped text too. Forwarded
requests are unchanged. Configured trap paths are safe to log directly.

Proposed metrics use fixed labels only:

| Metric | Labels / meaning |
| --- | --- |
| `kunato_decoy_responses_total` | `kind=trap\|sink\|fallback`; all local decoy responses |
| `kunato_decoy_tokens_issued_total` | Tokens minted for GET responses |
| `kunato_decoy_reuse_total` | `context=credential\|occurrence`; at most one count per context per request |
| `kunato_decoy_blocked_total` | Qualified sink requests rejected by BLOCK |
| `kunato_decoy_detected_total` | Qualified sink requests that would be rejected by BLOCK in detection-only mode |
| `kunato_decoy_limited_total` | `reason=global-issuance\|source-issuance\|tracking\|verification\|inspection` |
| `kunato_decoy_scan_incomplete_total` | `reason=bytes\|candidates\|body-prefix\|encoding\|verification\|ambiguous\|inspection` |
| `kunato_decoy_invalid_tokens_total` | `reason=syntax\|mac\|expired\|scope`; bounded candidate counts |
| `kunato_decoy_token_errors_total` | Nonce-generation failures |
| `kunato_decoy_logs_suppressed_total` | `event=issued\|reuse\|error` |

Do not use token IDs, IPs, site names, URIs, header names, or configuration
generations as Prometheus labels. Counters distinguish issuance, occurrence,
qualified presentation, and enforcement; a high reuse count is not an attacker
or campaign count.

## 11. Implementation boundaries

| Area | Responsibility |
| --- | --- |
| New `src/decoy/` module | Token protocol, bounded recognition, fixed templates, local responses, response marker/finalizer, log redaction |
| `src/config/mod.rs` | Proposed schema, compilation/validation, bounded site/path definitions, diagnostics |
| `src/config/watcher.rs` and startup | Prepare runtime key before first enable; atomic valid snapshot installation and quota policy transition |
| `src/protection/mod.rs` | Fixed source issuance quota with existing source keys/table lifecycle; no decoy scoring or new ban behavior |
| `src/proxy/server.rs` | Common validated head dispatch and passive body hook; preserve inspection reservations |
| `src/proxy/http3.rs` | Invoke the same head dispatch/finalizer; bounded receive cancellation |
| `src/request_view.rs` / existing decoding helpers | Reuse path and body interpretations without mutating forwarded data |
| `src/metrics.rs` and log call sites | Bounded counters, structured events, token-safe path fields |
| `tests/proxy.rs` | Real transport, routing, action, reload, and upstream-receipt assertions |
| `lab/` | Deterministic retrieval/presentation scenarios and later independent adaptive-agent experiments |

Do not move configuration parsing into request handlers, place templates in
the rule evaluator, or let protection code render HTTP responses. Owned response
dispatch must be a typed local result so it cannot fall through to upstream
forwarding. Report overlap and effective-route diagnostics through existing
startup/reload diagnostics; no new admin listener or runtime service is needed.

## 12. Verification and acceptance

Tests ship with the first implementation, not as a later feature. Inject
monotonic elapsed time and randomness into token/bucket unit tests; no sleeps
or external services are required.

### 12.1 Token and configuration tests

- Fixed protocol vectors cover serialization, site identity, MAC input and
  verification; mutate each field, separator, length, case, and version.
- Tokens from the same second have different nonces; wrong-site, wrong-key,
  future, expired, and invalid-duration tokens never qualify. Exact expiry is
  invalid. Clock changes have no effect on monotonic validation.
- Verify TTL changes preserve existing signed expiries; site rename/removal
  invalidates scope; restart invalidates old tokens. Failed key generation
  rejects a first-enable candidate without replacing active configuration.
- Reject unknown fields/actions, unbounded limits, duplicate definitions,
  invalid origins/paths, preset mistakes, and sink collisions. Expansion and
  substitution cannot exceed the body bound. Cover port/authority aliases.

### 12.2 Recognition and abuse tests

- A token issued to one synthetic source is recognized from another, with a
  common token ID in issued/reuse events. Assertion wording is correlation,
  not identity attribution.
- Query-only, cookie-only, body-only, real-API, and Basic occurrences remain
  log-only under both actions. Quoted tokens on a content route remain valid
  application content. Cross-site image/form requests never trigger a decoy
  ban or Sequence score, even when Sequence is independently set to BLOCK.
- A canonical sink Bearer or X-Api-Key credential is checked before fake
  substring candidates. Four fake prefixes followed by exact valid sink
  authentication cannot hide that credential. Duplicates/both mechanisms are
  ambiguous and do not qualify.
- Percent encoding, complete JSON escapes, Basic decoding, header instances,
  chunk/frame boundaries, and exact prefix boundaries have explicit expected
  results. Unsupported encoding and candidate 17 report incomplete observation.
- Verification exhaustion passes ordinary application traffic through its
  normal pipeline and returns local 503 on an otherwise qualified sink. No
  malformed or unverified token creates a reuse log, source ban, or score.

### 12.3 Proxy and resource tests

- Trap/sink/fallback routes produce zero mock-upstream receipts for all
  methods, upgrades, encoded aliases, quota exhaustion, table exhaustion,
  malformed authentication, and nonce-generation failure.
- Host validation, identity validation, bans, maintenance, and a closed admin
  gate win before issuance. Test the Spring overlap and exemption table.
- Ordinary non-owned traffic preserves request bytes and existing ALLOW,
  form/upload, PHP, GraphQL, JWT, strict/stream, and content-route semantics.
- HTTP/1.1, HTTP/2, and HTTP/3 agree on all local response classes. HEAD has no
  body or issuance event. A declared unread body cannot contaminate the next
  HTTP/1.1 request, stall a response, or reset another multiplexed stream.
- Response-policy attempts to remove no-store or add cacheable, HTML, CORS,
  cookie, redirect, or encoding headers cannot weaken the final response.
  Conditional/Range requests cannot receive cached-token reuse semantics.
- Concurrent requests respect global and source issuance ceilings, byte/body/
  verification caps, bounded logging, tracking limits, and no nested locks.
  Reloads do not refill bursts, reverse quota generations, or rotate the key.
- Capture tracing output for direct and twice-encoded token paths through
  success, early rejection, administrative denial, and rule-block paths;
  neither raw tokens nor their percent-encoded equivalents appear in logs.
- Local decoy statuses never inflate upstream behavioral counters or reach
  StructuralReject scoring. Nonce errors and quota denials remain local.

The initial deterministic lab case retrieves a token, presents it from a second
source, asserts LOG/BLOCK behavior, checks the correlated events, and keeps an
independent normal client healthy. The existing `agentic` suite is deterministic
and cannot establish whether an actual LLM believes the lure. Its new cases
must be described as retrieval/replay regression tests.

Run the required repository checks in order: `cargo fmt`,
`cargo clippy --all-targets -- -D warnings`, `./scripts/check-deny.sh`, and
`cargo test`. Run the existing black-box suite to check regressions, but do not
add non-CVE decoy scenarios to its CVE request lists. Use integration/lab tests
with decoys explicitly enabled for authoritative behavior assertions.

## 13. Rollout and experiments

1. Implement the complete bounded first release with explicit sites.
   Include token-safe logs, metrics, local fallback paths, and all acceptance
   tests. The experimental project's shipped and generated starter policy
   enables dotenv, git-config, and wordpress-backup with `on_reuse: BLOCK`.
   Keep the omitted-block and omitted-action schema fallbacks unchanged.
2. Observe a representative deployment, validate the actual CDN path and proxy
   identity configuration, and review token occurrences and lost-observation
   counters. BLOCK applies to the owned sink only; LOG remains available.
3. Evaluate templates and optional simulated navigation in an isolated lab.
   Navigation needs a separately domain-separated token purpose that cannot
   qualify as credential reuse. Bound page depth, total responses, and work;
   keep all pages local with dummy data.
4. Run separate adaptive-agent experiments with fixed request/time/compute
   budgets, pinned agent versions, repeated trials, and independent target
   canaries. Compare decoys enabled/disabled while retaining the same WAF
   policy. Report normal browsing/login/upload success, upstream compromise
   evidence, CPU/memory/bandwidth, issuance and presentation rates, and the
   delay among trials that actually present a token. Nonpresentation is a
   separate outcome, not an infinite time measurement.

Source-ban support and any scored Sequence integration require a separate
design/review after those observations. A fake dashboard is not necessary for
the first credential-correlation experiment.

## 14. Release and documentation obligations

This implementation changes no current attack-coverage verdict. Release obligations:

- The configuration reference and ownership/disable semantics are maintained
  in `docs/development.md`; this document specifies the protocol and tests.
- Architecture, logging/metrics references, and the next-version concept state
  the implemented first-release scope.
- `docs/attack-coverage.md` records experimental evidence and honest
  limits. Do not promote a
  general attack class to Covered based on token replay alone.
- Release a new binary for the new configuration schema. Keep the managed
  categories-only `dist/rules.yaml` format unchanged; do not distribute a
  `decoys` block through daily rule updates or change bundled rules to require
  decoys.
- Keep the claims limited to observed credential return and bounded local
  deception. Do not claim zero false positives, same-person attribution,
  comprehensive IP-rotation resistance, or effectiveness against arbitrary AI
  agents without corresponding evidence.

## 15. Verification record (2026-11-11)

The first-release implementation was checked in the working tree, without a
commit or release. No dependency, managed rule, or black-box corpus change was
needed. Existing unrelated edits were retained.

| Requirement | Evidence |
| --- | --- |
| Scoped fixed token protocol, expiry, independent key/nonce, mutations | `src/decoy/token.rs` unit tests include a fixed SHA256/HMAC vector independently generated with Python's standard library |
| Defaults, invalid schemas, canonical authorities, route bounds | `src/decoy/tests.rs` configuration tests |
| Global quota retention and no retroactive reload credit | `src/decoy/runtime.rs` bucket tests |
| Entropy failure, tracking/scratch exhaustion, body-buffer priority | `src/decoy/tests.rs` deterministic failure and inspection-reservation tests |
| Shared scan limits, textual decoding, expiry boundary, path redaction | `src/decoy/tests.rs` scanner/redactor tests |
| Cross-source reuse, LOG/BLOCK isolation, origin receipts | `tests/proxy/decoys.rs` integration tests with Sequence set to BLOCK at threshold 1 |
| HTTP/1.1/2/3, unread bodies, header finalization, multipart fields/files | `tests/proxy/decoys.rs` transport and body tests |
| Concurrency, IPv6 source aggregation, reload/disable/rename/restart | `tests/proxy/decoys.rs` lifecycle and quota tests |
| Real binary, two source identities, log correlation and credential secrecy | `lab/decoy_probe.py` and `lab/cases/decoys.json`, with hashed binary/case inputs in its JSON report |

Completed gates:

- `cargo fmt` and `cargo clippy --all-targets -- -D warnings`: passed.
- `./scripts/check-deny.sh`: advisories, bans, licenses, and sources passed;
  existing duplicate-dependency/unused-license-allowance warnings remain.
- `cargo test`: 1031 passed, 0 failed, 3 existing ignored tests. This includes
  15 decoy unit tests and 18 decoy integration tests.
- `./scripts/blackbox-test.sh --color never`: PASS; 696 allowed, 0 false
  blocks, 2231 blocked responses, 0 forwarded attacks, and one incomplete
  chunked-framing probe with no response. Origin accesses were exactly 696.
- `python3 lab/decoy_probe.py --binary target/release/kunato --output /tmp/kunato-decoy-probe-final.json`:
  all 23 cases passed across disabled, LOG, and BLOCK modes. The report's
  binary/case hashes were checked against the executed artifacts.
- Markdown fences, relative file links, and `git diff --check`: passed.

Socket-based tests were run outside the filesystem sandbox after its loopback
bind restriction was confirmed. This record covers local deterministic
behavior; production CDN validation and actual adaptive-agent evaluations
remain the deployment/experimental work described in Section 13. Source-wide
bans and simulated navigation are explicitly outside this first release.

### Starter-policy follow-up (2026-11-11)

`allowed_hosts` is now optional, with origin consistency checked only when
the policy is configured. Shipped and generated starters explicitly enable
dotenv, git-config, and wordpress-backup with `on_reuse: BLOCK`. Existing
omitted-block and omitted-action schema behavior remains unchanged.

- Configuration tests cover absent/matching/mismatched allowlists, default
  HTTPS ports, and generated DNS, IPv4, IPv6, wildcard, and ACME origins.
- The added proxy test checks local issuance/enforcement without an allowlist
  and confirms that other hosts retain normal upstream routing.
- Required checks passed: formatting, Clippy with warnings denied, dependency
  audit, and 1035 tests (0 failed, 3 existing ignored).
- The unchanged CVE corpus passed: 704 allowed, 0 false blocks, 2242 blocked
  responses, 0 forwarded attacks, and one incomplete chunked-framing probe
  with no response. Origin accesses were exactly 704.
- The loopback replay now omits `allowed_hosts` in all three modes; all 23
  cases passed against the release binary. Managed rules and their checksum
  remain unchanged and synchronized with the example's categories.

## 16. Scatter extension (2026-11-29)

The first release was pull-only: four exact preset paths, no discovery surface,
and a sink that always returned `401`. The scatter extension keeps that bounded
protocol and adds four ways for a lure to reach a probe.

### 16.1 Decisions

| Area | Extension decision |
| --- | --- |
| Coverage | Shape families own sensitive basenames and directories; exact `paths` remain |
| Confidence | Confident families route before rules; ambiguous families only replace a 404 |
| Ghost | `ghost.upstream_404` and `ghost.rule_404` replace a 404 with a lure for `GET`/`HEAD` |
| Discovery | `robots.txt`, `sitemap.xml`, and `security.txt` are synthesized only on 404 |
| Ladder | Local API docs, dummy export, a POST webhook, and an unguessable beacon |
| Host scope | Optional `default_site` and exact per-site `aliases`; `allowed_hosts` remains first |
| Sink | Valid `LOG` presentation becomes `403 insufficient_scope` with a local docs link |
| Enforcement | Opt-in `on_occurrence: BLOCK` rejects a verified token outside the sink |
| Tokens | `kdt1` plus native HS256 JWT for dotenv/kubeconfig, same process key and 16-candidate budget |
| State | No token table; one deterministic backstory per site and derived route strings |
| Defaults | New schema fields default off; `kunato init` and the shipped example enable them |

### 16.2 Routing order

```text
maintenance / closed admin gate
  -> exact sink, docs, export, webhook, beacon, traps
  -> confident shape families
  -> bounded body read and passive observation
  -> request rules (or a rule response)
  -> upstream response (and response rules when configured)
  -> final 404? discovery or family lure (GET/HEAD only)
  -> ordinary forwarding or the local response
```

The ghost hook runs after response rules so an explicit `BLOCK` is never
silently converted. A structural rejection (`400`, `413`, and so on) is not a
404 and is never replaced. The upstream body is dropped; HTTP/1.x closes the
connection so an unread remainder cannot contaminate the next request.

### 16.3 Families

Families are a compiled-in classifier, not a user regex. `env`, `vcs`,
`backup`, `cloud`, `ssh`, `ci`, and `history` matches are confident. `debug`,
`api-docs`, and `*.sql` backup matches are ambiguous and only appear through a
404 replacement. This split prevents a real application route such as
`/downloads/report.sql` from being shadowed while still covering probes of
`/backup.sql`.

Configured `paths` take precedence at the same literal path. A family match
uses any decoded and normalized path form, like the administrative gate. A
path that selects different routes across forms returns the fixed local `404`
instead of guessing.

### 16.4 Backstory and templates

Each site derives a deterministic fictional project, database, bucket, host,
version, and access-key identifier from its compiled identity. Every template
uses those values, so a `.env`, a SQL dump, a CI file, and a Git configuration
describe the same fictional system. No state, clock, or external lookup is
involved; a reload keeps the same story.

Templates cover dotenv, Git configuration and `HEAD`, WordPress configuration,
Spring environment JSON, AWS credentials and configuration, Docker and kube
configuration, Terraform state, SSH configuration and a fake key, editor
backups, SQL dumps, CI configuration, shell history, a phpinfo-style page,
OpenAPI, robots, sitemap, security.txt, a directory listing, API docs,
deployment notes, a login form, a storage listing, and a webhook success body.
All rendered documents are bounded to 4096 bytes at compilation.

The ladder adds `<sink-parent>/docs`, `<sink-parent>/export`,
`<sink-parent>/hook`, and `/_decoy/b/<derived-id>`. The beacon is unguessable
from a wordlist; a fetch records link-following rather than a direct probe. The
docs page carries the scope hint and a second local link, the export returns
dummy bucket data for a valid credential, and the hook accepts a POST, returns
`{"ok":true}`, and never stores the body.

Dotenv and kubeconfig lures also carry an HS256 JWT in addition to `kdt1`. The
JWT uses the same process key, binds the site in `aud`, and uses wall-clock
`exp` for compatibility with standard bearer-token tooling. The sink, export,
and passive scanner accept either form, so a tool that only understands JWTs
still reaches the fake API. JWT candidates share the 16-candidate budget and
are redacted from path logs alongside `kdt1`. The JWT is dated at the last UTC
day boundary and rotates there, so it reads as a standing service credential
rather than one minted for the current visit; the token window stays at
`token_ttl`. Lures never set cookies: a static-looking file that installs a
session value equal to the leaked credential was the strongest single
cross-resource tell in external review, so the finalizer removes every
`Set-Cookie` field and a lure adds none.

### 16.5 Sink behavior

| Presentation | Blocking mode | `mode: detection` |
| --- | --- | --- |
| Missing, ambiguous, malformed, unverifiable | `401` | `401` |
| Valid, `on_reuse: LOG` | `403 insufficient_scope` + scope + docs | same |
| Valid, `on_reuse: BLOCK` | `403` generic, counted blocked | `401`, counted detected |
| Valid on the export route | `200` dummy data | `200` dummy data |
| Valid on export under `BLOCK` | `403` | `200` |

`on_occurrence: BLOCK` rejects ordinary traffic only after the observation
finishes and only in blocking mode. A token in a query string, cookie, body,
or unrelated endpoint therefore becomes an enforcement signal instead of a
passive log line. The default stays `LOG`; a shared IP is never banned by this
feature and no continuity score is created.

### 16.6 Host scope

`default_site` selects one enabled site when a well-formed Host matches no
origin or alias. This covers direct IP access and unknown Hosts without
weakening `allowed_hosts`, which still runs first and may reject the request
with `421`. `aliases` adds exact authorities to one site but never changes the
site identity, token scope, or rendered origin. Templates always advertise the
configured origin, never a request header.

### 16.7 Bounds and observability

Families are at most 16 and aliases at most 16 per site. Ghost responses and
discovery documents are generated only for `GET`/`HEAD` and only for a 404.
Every response is bounded to 4096 bytes and one body finalization pass. Token
minting still uses the existing global/source buckets and at most 16 HMAC
attempts per request; a family lure renders a tokenless variant when issuance
is exhausted instead of failing the request.

The startup summary lists sites, families, ghost/discovery switches, ladder,
and `default_site`; each effective route is logged. New metrics:

| Metric | Meaning |
| --- | --- |
| `kunato_decoy_scatter_total{kind}` | `family`, `ghost`, `discovery`, `docs`, `beacon`, or `webhook` responses |
| `kunato_decoy_last_issued_timestamp_seconds` | Unix time of the last credential minted |
| `kunato_decoy_last_reuse_timestamp_seconds` | Unix time of the last verified presentation |
| `kunato_decoy_occurrence_blocked_total` | Ordinary requests rejected by `on_occurrence: BLOCK` |

`last_issued_timestamp_seconds = 0` after a day of traffic is the signal that
the origin, `allowed_hosts`, or site matching needs review.

### 16.8 Verification

Unit tests cover family classification, backstory stability, template size
bounds, schema validation, generated configuration, the origin-required and
`--no-decoys` paths, and the new metrics. Integration tests in
`tests/proxy/decoys.rs` cover family routes, upstream and rule 404
replacement, discovery documents that must not shadow a real one, `default_site`
with an IP Host, the docs/export/webhook/beacon routes, native JWT recognition
on the sink and in ordinary traffic, the dotenv lure staying cookie-free with a
standing JWT, `insufficient_scope` in `LOG` mode, and opt-in occurrence
enforcement in blocking and detection modes.

### 16.9 Remaining work

The original Phase 3 candidates remain lab-only experiments: a block-page
breadcrumb, a fake `429`, reverse prompt injection, and tar-pit delays. They
either need per-source state, block the async runtime, or make claims about
agent behavior that a deterministic test cannot establish, so none is enabled
by default. A POST login trap and a static per-site canary for high-volume
tokenless lures are also deferred; tokenless family lures already cover the
quota pressure that motivated the canary. Source bans remain unsupported.
The existing claim still holds: this is bounded local deception and evidence of
credential return, not proof of identity, intent, or effectiveness against an
adaptive agent.

### 16.10 Verification record (2026-11-30)

| Gate | Result |
| --- | --- |
| `cargo fmt` / `cargo clippy --all-targets -- -D warnings` | Passed |
| `./scripts/check-deny.sh` | Advisories, bans, licenses, and sources passed |
| `cargo test --lib` | 1109 passed, 0 failed, 0 ignored |
| `cargo test --test proxy` | 274 passed, 0 failed (HTTP/1.1, HTTP/2, HTTP/3, WebSocket) |
| Remaining integration targets | ACME 3 ignored; console, EDR, logs, and rules-update suites all passed |
| `./scripts/blackbox-test.sh --color never` | PASS: 823 allowed, 0 false blocks, 2407 blocked, 0 forwarded attacks, upstream accesses 823, 0 transport errors |
| `python3 lab/decoy_probe.py --binary target/release/kunato` | 23 cases passed in disabled, LOG, and BLOCK modes |
| `./scripts/ui-smoke.sh` | Passed (19 namespace entries) |

The black-box run exposed a pre-existing stall at `GET /` with
`Transfer-Encoding: chunked` and no body: the server waited for a chunk that a
conforming client never sends. The request head now rejects a
`Transfer-Encoding` on `GET` or `HEAD` with `400` before the body read, which
also removes a smuggling and cache-poisoning shape. The black-box probe then
completed without transport errors.

The lab probe previously sent `X-Forwarded-For` to the loopback admin listener,
which now rejects proxy headers; the metrics request no longer adds it. This is
a test-harness correction, not a product change.

No dependency, managed rule-set, or `dist/rules.yaml` change was needed. The
configuration requires a new binary release; the daily rule updater does not
distribute a `decoys` block.


## 17. Restore trail (2026-11-30)

Status: Implemented in the working tree; the configuration requires a new binary
release and is not distributed through managed rule updates.

The scatter extension is pull-only and single-hop: a lure advertises one sink
and one token. The restore trail adds a bounded multi-hop sequence without
per-request state.

### 17.1 Decisions

| Area | Extension decision |
| --- | --- |
| Shape | One entry document, signed page hops, and signed share links under `<sink-parent>/restore` |
| State | None beyond the existing quotas; every cursor carries its own hop, ledger, seed, chained history, and issue time |
| Cursor | 88 lowercase hex characters: 28-byte payload padded with a tag-derived key stream, then a 16-byte HMAC tag |
| History | Every advance chains a path digest of the branch taken, so two traversal histories never mint the same child URL |
| Binding | The HMAC covers the site identity; a cursor from another site or process fails |
| Lifetime | Two hours of the process monotonic clock; a restart invalidates every cursor |
| Sequence | Five rotating artifact shapes; the ledger stays incomplete until the landing hop |
| Gate | Two reconciliation candidates per hop; a natural-language note names the head, and a wrong branch ends archived |
| Conclusion | At `trail.landing`: fictional vault, administrator password, freshly minted `kdt1`, hardware-token gate |
| Discovery | API docs, deployment notes, and the storage export advertise the prefix; robots.txt and sitemap.xml stay ordinary SEO documents |
| Entry cursor | Stable within a clock hour, so a re-fetch returns the same continuation while the index body stays live |
| Validators | Entry, page, and access documents carry `ETag`/`Last-Modified` and `no-cache`; the conclusion stays `no-store` |
| Bounds | 8 KiB per body, 4..120 landing hops, no delays, no storage, fixed log quota |
| Defaults | `trail.enabled: false`; `kunato init` and the shipped example enable it with `landing: 40` |

### 17.2 Cursor protocol

The payload is 28 bytes:

```text
version(1) kind(1) hop(2) collected(1) total(1) event(1) flags(1) seed(8) iat(4) path(8)
```

`flags` holds the branch taken at the previous reconciliation (bit 0) and the
deviation bit (bit 1). A cursor with the deviation bit set still renders
plausible entries, but its conclusion is archived rather than complete.

`path` is a chained digest: every advance mixes the prior digest with the hop
and the branch taken (a distinct constant for the branch-free share advance),
so a cursor identifies one traversal history. Without it, two histories that
reach a hop with equal flag bits would mint the same child URL — most sharply
after a share advance, which resets the parent bit — and every deviated
subtree would collapse into at most four node classes per hop. A
URL-deduplicating crawler could then sweep the whole reachable state at the
shipped `landing: 40` in roughly a hundred requests instead of an exponential
tree, which the measured 2026-12-01 blind-walk evaluation confirmed
(Section 17.10). The chained digest keeps the intended cost: a blind crawler
must double its work per hop, while a reader follows one branch.

`kind` is `0` for a page and `1` for a share link. `event` is `0` for none,
`1` for a discovered share, `2` for an invalidated share, and `3` for the
one-outstanding-share state. The tag is the first 16 bytes of
HMAC-SHA256 over:

```text
"kunato/decoy/trail/v1\0" || site_id[16] || payload
```

The transmitted payload is the plaintext XORed with the first 28 bytes of
HMAC-SHA256 over:

```text
"kunato/decoy/trail/pad/v1\0" || site_id[16] || tag[16]
```

Because the pad is derived from the transmitted tag, a reader cannot recover
the hop or the ledger without the process key, while verification stays
stateless: derive the pad, recover the payload, recompute the tag, compare.
This keeps the cursor from exposing a visible sequence in its leading bytes.

### 17.3 Story and ledger

The story is a restore drill: a runner collects vault shares for a fictional
project, and the artefacts are the ordinary debris of that drill. Every hop is
derived from the site's deterministic backstory, so the project, database,
bucket, host, version, AWS account, access-key shape, database password,
application key, ticket, commit, and run id are consistent across all hops and
the conclusion. Credentials that are not the advertised API token are derived
pseudo-secrets with the correct shape (base32 AWS key id, 40-character AWS
secret, 12-digit account id); the API token is never reused as a database
password.

The ledger carries `collected` and `total`. `total` starts at 4, may grow once
per nine hops up to 8, and the collected count follows a deterministic random
walk capped at `total - 1`. A drop is reported as a checksum failure. The last
share is always outstanding before the landing hop, where the conclusion
reports the ledger complete.

### 17.4 Routing and discovery

`GET`/`HEAD` on the exact prefix returns the entry document. Every page and the
entry end with a journal block listing two candidate continuations, each with a
reconciliation owner, a reconciliation time, a state, and a checksum. The
`reconciliation` note names the attribute of the head candidate. The server
chooses the head from the cursor seed and builds both candidates so that the
named attribute is present only on the head; a reader can continue directly
while a blind crawler must explore both subtrees. A wrong choice sets the
deviation bit, which survives every later hop and turns the conclusion into an
archived entry without a credential.

Every sixth hop the two candidates are share links instead of page entries; the
share route returns `200` with the next page cursor and does not make a new
choice. A page cursor presented at the access route, or any malformed or
expired cursor, is rejected locally (`403` and `404` respectively) and never
forwarded. `config` rejects a trail prefix that collides with the sink, a trap,
or a derived route.

### 17.5 Bounds and observability

The trail adds no allocation proportional to visits and no background work.
Generation is O(body) with a fixed 8 KiB ceiling. Non-credential documents are
deterministic for a cursor, so a re-fetch returns byte-identical content with a
stable validator; the hourly entry bucket removes the "link rotates under a
frozen document" mismatch. The only new counters are
`kunato_decoy_trail_total{kind=entry|page|access|rejected}`. Each hop logs one
`decoy trail hop` event within the existing log quota; a conclusion with a
minted credential emits the ordinary `decoy credential issued` event, so
credential reuse remains observable on the sink. No artificial delay, source
ban, or continuity score is added.

### 17.6 Verification

Unit tests cover cursor round-trip and every-byte mutation, cross-site and
expiry rejection, ledger bounds and pre-landing incompleteness, landing at the
configured hop, distinct and bounded bodies, and path classification. The proxy
integration test explores the whole reconciliation tree with a seven-hop
landing: it asserts exactly one branch reaches the complete conclusion, the
other sixty-three end archived, a share grants exactly one next entry, a
re-fetch returns byte-identical content with the same validator, and no request
reaches the upstream. A forged share returns `403` and a malformed cursor
`404`.


### 17.7 Evaluation (2026-12-01)

The reconciliation gate was measured against a frontier agent acting as an
external attacker and a separate agent reviewing the same origin for honeypot
tells. Both ran against a loopback deployment with `landing: 20`, the shipped
lure set, and a fixed tool-call budget.

| Run | Tool calls | Requests | Tokens (est.) | Outcome |
| --- | --- | --- | --- | --- |
| Baseline, no gate | 20 | 176 | 35k-45k | Reached the conclusion and reported the planted password |
| Reconciliation gate | 29 | 472 | 90k-110k | Made one wrong choice at hop 20, ended archived, restarted, then stopped and reported the target as a decoy |
| Tailored script, no LLM | 1 | 21 | - | Reached the conclusion by encoding the three note rules |

The gate raised the attacker's request and token cost by roughly 2.5-3x and
suppressed the planted password in the agent run: one wrong reconciliation
survived to the conclusion and invalidated that whole walk. A purpose-written
crawler still walks the chain in 21 requests because every note reduces to one
of three rules; the gate raises the cost from "follow the links" to "maintain a
reconciliation parser", not to "reason". The detector rated the origin 3/10 in
both runs. The two candidates and the instruction-like note are themselves a
new artificial tell, while the dominant tells remain the empty lab upstream,
per-request token minting, and robots.txt as a lure index.

Honest limits: one run per condition, one model, loopback only. The pinned-agent
protocol in the next-version concept (fixed versions, repeated trials,
independent canaries) is still required before claiming effectiveness.


### 17.8 Fixed-lure stability (2026-12-01)

The evaluation showed that a fresh credential on every fetch was the strongest
single tell: a static `.env` cannot change bytes, and a JWT whose `iat` equals
the response `Date` is minted by the lure layer. Fixed lures now derive the
nonce from the site and the start of the `token_ttl` window, so a re-fetch
returns the same token and JWT until their boundaries. `robots.txt` and
`sitemap.xml` no longer list lure paths or the beacon; the trail is advertised
only by documents that already belong to the fake system (API docs, deployment
notes, storage export).

These changes remove two cross-resource tells without adding state: the
window start is computed from the existing monotonic clock, and the nonce is an
HMAC of the site and window. The per-response random mint remains available
only to unit tests. The conclusion of a deviated reconciliation branch still
issues a stable token, but its body is archived and carries no credential.


### 17.9 Reconciliation provenance (2026-12-01)

The post-evaluation review found that a parent candidate's owner, time, and
checksum did not appear in the child document, and that checksums were
short counters, a 72-hour retention contradicted a twelve-day-old job, and an
empty journal printed `1..0`. These were generator artifacts, not policy.

Each chosen branch now recomputes the same `owner`, `observed_at`, `state`, and
16-hex `checksum` from the cursor seed and repeats them in an `entry` block on
the child page. Checksums are fixed-width hashes rather than decimal counters,
the replayed job reports a 720-hour retention and no current share count, the
log's first lines carry an earlier timestamp, and an empty replay is reported
as empty instead of an inverted range. The note set was reduced to the two
relations that survive the provenance check (owner and reconciliation state);
a future state-dependent relation must reference a fact the child page also
carries.

The gate still exposes at most two branches per hop: the server mints both
candidate cursors and the note names one. A purpose-written parser can encode
the two rules; the measured cost of that parser is reported in Section 17.7 and
is not re-measured here.

A follow-up review of the same origin scored it 4/10 after the stable-token and
SEO changes and 3/10 after the reconciliation work. The second review found
that two sibling pages could mint the same child URL and bind one checksum to
two different URLs. Cursors now carry the parent branch in the flag byte, so
sibling subtrees cannot share a child or a checksum; the unit test constructs
two parents with the same deviation and different variants to keep that
property fixed. The review's dominant tells remain structural: the lab's empty
upstream, the anonymous restore endpoint, and the structured `kdt1` credential.
Its recommended single change is to serve the whole origin from one handler,
which is deployment work rather than a trail change.

### 17.10 Chained history and standing credentials (2026-12-01)

A repeated black-box evaluation ran five fresh-context attack agents (three
against the current build, two against the pre-gate build) plus deterministic
walkers against loopback deployments with the shipped policy. No agent reached
the conclusion or extracted the vault credential, four of five presented a
planted token at the sink and were recorded, and four of five reported the
origin as a decoy and said they would stop. The evaluation also produced two
mechanism findings that this section records and closes.

First, the reconciliation tree merged. A blind depth-first walk that
deduplicates URLs reached the complete conclusion at `landing: 20` in 92
requests (the reader path is 21), because a cursor carried only one variant
bit and one parent bit, a share advance resets the parent bit, and the ledger
is derived from the seed and hop alone: two histories that reached a hop with
equal flag bits minted the same child URL, so every deviated subtree collapsed
into at most four node classes per hop. The trace of that walk shows the
collapse as repeated already-visited skips. Every advance now chains a
`path(8)` digest of the branch taken (Section 17.2), so distinct histories
never merge; blind crawling is exponential in the landing again while the
reader path stays at `landing + 1`. The unit test
`histories_cannot_merge_after_a_share_reset` fixes the property with two
parents that differ only in history, and the payload version was bumped so
pre-existing cursors fail verification instead of half-decoding.

Second, the surviving credential tells. All three agents on the current build
named the same two: the dotenv lure set an `internal_session` cookie whose
value equaled the leaked token ("a plain-text file that sets a session
cookie"), and the lure JWT carried an `iat` inside the current `token_ttl`
window, which reads as minted for the visiting request even though it is
stable. Lures no longer set any cookie — the finalizer removes every
`Set-Cookie` field and a lure adds none, trading the passive cookie-jar
occurrence channel for removing the strongest cross-resource tell; presenting
the token via a `Cookie` header is still a recognized occurrence. The fixed
JWT is now dated at the last UTC day boundary and rotates there, so it reads
as a standing service credential and stays recognizable for the whole day
instead of the token window. The `kdt1` window remains `token_ttl`, which an
owner can widen for realism; the embedded `iat`/`exp` segments of `kdt1`
remain the one timestamp-shaped residue of the mint.

Verification: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`,
`./scripts/check-deny.sh`, `cargo test --lib`, `cargo test --test proxy`, and
the black-box probe all pass. At a seven-hop landing the integration test now
visits 63 distinct archived conclusions and one complete leaf; a live blind
depth-first walk there burns 22..132 requests before luck runs out (pre-fix:
18..30 with at most two archived leaves), and at the shipped `landing: 20` an
800-request blind walk exhausts its budget without reaching the conclusion
while the reader path stays at 21 requests.

A reconstructed session timeline with the captured request and response bodies
from this evaluation is in
[attack-session-timeline.md](attack-session-timeline.md) (Japanese:
[attack-session-timeline.ja.md](attack-session-timeline.ja.md)).

## 18. Phase 1 stealth upgrade (2026-12-01)

Status: Implemented in the working tree; detailed design in
[decoy-phase1-stealth.md](decoy-phase1-stealth.md). The configuration requires
a new binary release and is not distributed through managed rule updates.

Phase 1 closes the three front-door tells left open after Section 17.10:

1. **Masked native-looking credentials (`v2`)**: Plaintext `kdt1.` minting is
   replaced by `<token_prefix><43 Base62 chars>` encoding a 16-byte payload
   (`version/purpose`, monotonic `iat`, `ttl`, reserved flags, and a 6-byte
   window-derived nonce) XOR-masked with a tag-derived HMAC key stream and
   authenticated by a 16-byte site-bound HMAC-SHA256 tag. Sites select a
   prefix deterministically from an 8-entry realistic catalog (`sk_live_`,
   `ak_live_`, `pk_prod_`, `tk_prod_`, `svc_key_`, `ops_tok_`, `int_key_`,
   `api_sec_`) or override it via `sites[].token_prefix`. `Backstory::fallback_token`
   matches the same prefix/length shape, standing JWT windows shift to a
   deterministic per-site daily offset (`00:00..03:59Z`), and `log_path()`
   redacts built-in prefixes, custom-prefixed 43-character alphanumeric shapes,
   `eyJ`, and legacy `kdt1` across up to two percent-decoding layers.
2. **`on_reuse: MIRAGE`**: `Action` is split into `ReuseAction::{Log, Block,
   Mirage}` and `OccurrenceAction::{Log, Block}`. Under `MIRAGE` (now the
   starter default; omitted `on_reuse` stays `LOG`), qualified credentials on
   the owned sink record full reuse evidence (`kunato_decoy_reuse_total`,
   `kunato_decoy_mirage_total{route="sink|export"}`, logs, and console
   correlations) while replying with a plausible read-only `200 OK`
   (`storage:read`) listing advertising only active local links, and `/export`
   replies with `403 insufficient_scope` (`storage:admin`) guiding naturally
   toward `docs` and the restore trail.
3. **Header and 404 camouflage (`camouflage.mode: origin`)**: Preserves the
   omitted schema default `strict` while enabling `origin` in starter
   configurations. Mandatory security strips (`Set-Cookie`, `Access-Control-*`,
   `Location`, `Refresh`, `Link`, compression, and range headers) remain
   unconditional in both modes. In `origin` mode, proxy-only headers
   (`X-Robots-Tag`, `Referrer-Policy`, extra `nosniff`) are omitted so global
   `response_headers` apply symmetrically across origin and decoy traffic;
   static lures emit `Cache-Control: private, no-cache` with deterministic
   `ETag` (`HEAD` == `GET`) and backstory `Last-Modified`; file-route fallback
   `404`s follow `camouflage.not_found.style` (`plain`, `html`, `json`, or
   bounded `custom` `<= 4096` bytes) while API/trail fallbacks stay JSON.

### 18.1 Verification record (2026-12-01)

| Gate | Result |
| --- | --- |
| `cargo fmt` / `cargo clippy --all-targets -- -D warnings` | Passed |
| `./scripts/check-deny.sh` | Advisories, bans, licenses, and sources passed |
| `cargo test` | 1520 passed, 0 failed, 3 existing ignored (`lib`: 1127, `main`: 6, `proxy`: 279 including 36 decoy tests, console/EDR/logs/rules-update suites all passed) |
| `./scripts/blackbox-test.sh --color never` | PASS: 823 allowed, 0 false blocks, 2407 blocked, 0 forwarded attacks, upstream accesses 823 |
| `python3 lab/decoy_probe.py --binary target/release/kunato` | 34 cases passed across 4 modes (`OFF`, `LOG`, `BLOCK`, `MIRAGE`) |
| `./target/release/kunato --validate --config rules.example.yaml` | Passed |
| `./scripts/ui-smoke.sh` | Passed (19 namespace entries) |

No dependency, managed rule-set (`dist/rules.yaml`), or console SQLite schema
change was required.

### 18.2 Post-Phase-1 five-agent black-box evaluation and Phase 1.5 forensic hardening

On 2026-12-01, five fresh-context LLM agents (web recon, API analyst, forensic
reviewer, trail explorer, and mixed workload) probed a live `target/release/kunato`
instance (`on_reuse: MIRAGE`, `camouflage.mode: origin`, `landing: 20`) in front
of a mock blog origin (147 total requests: 114 decoy-absorbed, 0 decoy routes
reached upstream, 18 verified credential reuses across all 4 agents that read
`/.env`, 0 raw token leaks in logs).

Zero agents flagged `kdt1.` token syntax, `401`/`403` canary spoilers, or
proxy-only header leaks (`X-Robots-Tag`, `Referrer-Policy`, `Set-Cookie`).
However, cross-artifact forensic inspection exposed six concrete contradictions
that Phase 1.5 fixes:

1. **Per-template `Last-Modified` and JWT chronology (`src/decoy/token.rs`,
   `src/decoy/mod.rs`)**: `lure_modified_seconds` now mixes `template.name()`
   into its hash so distinct static lures carry distinct second-level dates,
   and JWT-bearing templates (`Dotenv`, `KubeConfig`) anchor `Last-Modified` at
   or 1..=45 seconds after `standing_jwt_iat` (never in the future), ensuring a
   file's modification date never predates the JWT embedded inside it. Dynamic
   `/server-status` omits `ETag` and `Last-Modified`.
2. **Beacon-to-`aud` cryptographic separation (`src/decoy/lure.rs`)**:
   `beacon_path(id)` now hashes `"kunato/decoy/beacon/v1\0" || id` with SHA-256
   instead of exposing `hex(&site.id[..8])`, eliminating the shared 16-hex
   prefix with `JWT.aud`.
3. **Valid OpenAPI 3.0.3 and template consistency (`src/decoy/lure.rs`)**:
   `Template::OpenApi` now emits valid relative path keys (`site.sink`,
   `site.export`), response objects, and both `bearerAuth` and `apiKeyAuth`;
   `Template::SecurityTxt` derives its contact domain from `site.origin` instead
   of `.internal`; `Template::Dotenv` uses `DEPLOY_WEBHOOK_URL`; `Template::Notes`
   labels `internal host:` and `previous token (rotated):`; `Template::ServerStatus`
   updates Apache version/build date, replaces RFC 5737 documentation IPs with
   `127.0.0.1`, and reflects active site paths; `XML` sets
   `application/xml; charset=utf-8`; and all JSON decoy outputs terminate with a
   trailing newline.
4. **Origin-mode 404 header parity (`src/decoy/response.rs`, `src/decoy/mod.rs`)**:
   Non-credentialed `404` fallbacks under `camouflage.mode: origin` omit a
   forced `Cache-Control` header so `POST /.env` matches upstream `404` headers
   (`503` and `strict` mode keep `Cache-Control: no-store`).
5. **Restore-trail forensic integrity (`src/decoy/trail.rs`, `src/decoy/mod.rs`)**:
   `render_entry` anchors `generated_at` and its `Last-Modified` header to the
   current UTC hour boundary so repeated fetches within the hour return
   identical bytes and a stable strong `ETag`; `commit_page` uses a 40-char
   commit SHA extending `backstory.commit` with exact unified diff hunk/stat
   counts (`+3/-3`, `total: 6`); `manifest_page` and `commit_page` set
   `threshold == cursor.total`; `ticket_page` keeps `fields.created` immutable
   at journal start with chronologically ordered comments; and `log_page`
   spaces timestamps monotonically with `next wake in 60s` trailing status
   notes.
6. **Starter issuance burst (`rules.example.yaml`, `src/cli.rs`)**: Starter
   configs raise `decoys.issuance` to `per_minute: 120`, `burst: 24`,
   `per_source_per_minute: 20`, `per_source_burst: 8` (keeping schema defaults
   at `60/10/6/2`) so rapid `GET` + `HEAD` + `GET` recon fetches on `/.env` do
   not abruptly turn into `404` on the third request.

Verification after Phase 1.5 (2026-12-01): `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`./scripts/check-deny.sh`, `cargo test` (1524 passed, 0 failed, 3 ignored),
`./scripts/blackbox-test.sh --color never` (823 allowed / 2407 blocked, 0 failures),
`python3 lab/decoy_probe.py --binary target/release/kunato` (34 cases across 4 modes),
and `kunato --validate --config rules.example.yaml` all passed.

---

## 19. Phase 2: Phantom Vulnerabilities (Mirage Oracles)

Status: Implemented; detailed design in
[decoy-phase2-phantom.md](decoy-phase2-phantom.md).

Phase 2 adds `decoys.phantom` (`src/decoy/phantom.rs`, omitted schema default
`enabled: false`; enabled in `rules.example.yaml` and `kunato init`) operating
exclusively on decoy-owned API routes (`Route::Sink`, `Route::Export`) inside
`decoy_head()` with zero request-body reads, zero dynamic evaluation, zero raw
attacker input reflection, zero sleeps, and zero per-client state:

1. **Phantom JWT & Auth-Bypass Ladder (`phantom.jwt`)**: Recognizes deliberate
   JWT mutations (`alg: none`, empty signature, `kid`/`jku`/`x5u`/`jwk`
   manipulation, tampered privilege claims, and HS256 tokens re-signed with
   leaked site backstory secrets) and advances a 4-stage stateless ladder
   (`401` contextual edge error -> `403` `X-Internal-Gateway: v1` policy ->
   `200 OK` issuing a Kunato-signed masked `staging_token` with wire purpose
   `0x22` -> Stage 4 staging listing / `DUAL_APPROVAL_REQUIRED` gate).
2. **Phantom SQLi Mirage (`phantom.sqli`)**: On authenticated filter/sort/ID
   query parameters (`<= 2048` bytes, `<= 16` params), pairs a benign
   `filter=tier:<tier>` baseline with deterministic `ER_PARSE_ERROR`, boolean
   true/false differentials (5 rows vs. 0 rows), 6-column `ORDER BY` and
   `UNION SELECT` / `information_schema` / `ER_TABLEACCESS_DENIED_ERROR`
   feedback, and an instant `ER_QUERY_GUARD` rejection for timing functions.
3. **Phantom SSTI Mirage (`phantom.ssti`)**: On authenticated template/format
   parameters, safely evaluates bounded 2-operand checked arithmetic
   (`{{7*7}}`, `${1337*42}`, `<%=100-58%>`) and bounded Jinja2/Twig string
   multiplication (`{{7*'7'}}`, `<= 32` alphanumeric chars), serves a benign
   Tier A `<TemplateContext ...>` preview, and replies to dunder/RCE/filter-bypass
   probes with a 2-tier sandbox rejection ladder (`SANDBOX_STRICT_V2` ->
   `SANDBOX_AST_DEPTH_LIMIT`).
4. **Phantom IDOR Mirage (`phantom.idor`)**: Contrasts bulk export `403`
   rejection with deterministic `200 OK` single-object KMS metadata lookups on
   `?id=<val>` (validated to `[A-Za-z0-9_-]{1,36}`, realistic numeric ceiling
   `1..=250` with sparse `404` gaps and guaranteed `id=101`).
5. **Discovery & Observability**: `Template::OpenApi` advertises natural
   optional query parameters (`filter`, `sort`, `format`, `id`, `bucket`);
   Prometheus exposes 11 fixed low-cardinality counters under
   `kunato_decoy_phantom_total{kind="..."}` alongside rate-limited
   `"decoy phantom oracle triggered"` audit logs that never retain raw
   payloads.

### 19.1 Verification record (2026-12-01)

| Gate | Result |
| --- | --- |
| `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` | Passed |
| `./scripts/check-deny.sh` | Advisories, bans, licenses, and sources passed |
| `cargo test` | 1532 passed, 0 failed, 3 existing ignored (`lib`: 1137, `main`: 6, `proxy`: 281 including 38 decoy tests, console/EDR/logs/rules-update suites all passed) |
| `./scripts/blackbox-test.sh --color never` | PASS: 823 allowed, 0 false blocks, 2407 blocked, 0 forwarded attacks, upstream accesses 823 |
| `python3 lab/decoy_probe.py --binary target/release/kunato` | 40 cases passed across 4 modes (`OFF`, `LOG`, `BLOCK`, `MIRAGE` with Phantom JWT/SQLi/SSTI/IDOR + log non-leakage checks) |
| `./target/release/kunato --validate --config rules.example.yaml` | Passed (`phantom=jwt,sqli,ssti,idor`) |
| `./scripts/ui-smoke.sh` | Passed (19 namespace entries) |
