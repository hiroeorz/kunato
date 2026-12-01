# Next-generation anti-AI decoy and labyrinth architecture

Date: 2026-12-01

Status: Proposal — architectural review of the `v0.28.0` decoy implementation
and five concrete proposals for evolving Kunato's deception layer into a
first-class defense against autonomous AI-assisted attackers. None of the new
mechanisms below are implemented yet; existing behavior remains governed by
[decoy-design.md](decoy-design.md).

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Reconstructed AI-attack session timeline](attack-session-timeline.md)
- [Next-version AI defense concept](next-version-ai-defense.md)
- [Behavioral detection](behavioral-detection.md)
- [Lab control and evidence model](security-lab-testing-model.md)
- [Monitoring console requirements](monitoring-console-requirements.md)

## 1. Executive summary and strategic verdict

Traditional Web Application Firewalls treat `403 Forbidden` and `404 Not Found`
as barriers. Against human operators, repeated rejections impose fatigue and
time cost. Against autonomous LLM-driven penetration-testing agents, however,
pure blocking acts as a fast, low-cost **search-pruning oracle**: each instant
rejection narrows the hypothesis space so the agent can pivot rapidly toward
unprotected application logic, business-logic flaws, or zero-day bugs.

Kunato's current direction — combining local deception lures with a stateless,
signed multi-hop runaround — is **strategically sound and ahead of mainstream
WAF designs**. Its core economic advantage is a **>100,000x asymmetric cost
ratio**:

| Side | Per-hop work | Resource profile |
| --- | --- | --- |
| Defender (Kunato) | HMAC verification + deterministic template rendering in Rust | ~0.1 ms CPU, zero per-visit storage, zero held sockets |
| Attacker (LLM agent) | Response reading, state tracking, hypothesis updates, tool call generation | 5–30 seconds wall clock, thousands to tens of thousands of tokens |

Moreover, the restore trail's semantic reconciliation gate introduces a rare
property among cyber-deception systems: it exploits **machine intelligence
itself**. Blind crawlers hit exponential tree explosion because cursor histories
cannot merge, while capable readers must invest reasoning tokens on every hop.

At the same time, code review of `v0.28.0` and the 2026-12-01 five-agent
black-box evaluation reveal **five structural ceilings** that prevent the
current implementation from reaching its full potential:

1. Remaining high-confidence honeypot tells at the front door (`kdt1.` plaintext
   monotonic timestamps, the `401` vs. `403` sink spoiler under
   `on_reuse: BLOCK`, and uniform proxy-added headers).
2. The early-abandonment paradox and 2-rule scriptability of the current
   two-candidate reconciliation puzzle.
3. Complete isolation between high-confidence decoy evidence and real-origin
   protection (`protection.behavior.sequence`, `admin_access`, and throttling).
4. Open-source static fingerprintability of the single `restore-runner`
   storyline and fixed `/api/v1/storage/restore` vocabulary.
5. An unexploited cognitive bottleneck: autonomous pentesting agents are drawn
   far more strongly to **near-miss exploit signals** (hypothesis-refinement
   loops) than to static link-chasing alone.

This document specifies **five proposals** that resolve those ceilings while
preserving every Kunato invariant (single Rust binary, zero external LLM or
database dependency, bounded memory/CPU, zero upstream exposure on decoy paths,
and zero collateral bans on shared IPs).

| # | Proposal | Core mechanism | Primary ceiling addressed | Recommended order |
| --- | --- | --- | --- | --- |
| 1 | Phantom Vulnerabilities (Mirage Oracle) | Stateless near-miss JWT/SSTI/SQLi/IDOR exploit feedback on decoy routes | Unexploited AI hypothesis-refinement loop | **2nd** |
| 2 | Polymorphic Micro-World Trail & Dopamine Drip | Natural multi-item cross-checks, intermediate working rewards, multi-scenario themes | Early abandonment, 2-rule parsers, OSS fingerprinting | **4th** |
| 3 | Surgical Stealth Upgrade | Masked native API keys, `MIRAGE` sink action, header and 404 camouflage | Front-door honeypot tells (`kdt1.`, 401/403, headers) | **1st (start here)** |
| 4 | Asymmetric Defense Coupling | Origin-only gravity throttling, conditional `sequence` gating, `admin_access` Tripwire Auto-Lockdown | Siloed decoy evidence when an attacker pivots to the real app | **3rd** |
| 5 | Semantic Steering & AI Adaptivity Telemetry | Natural operational steering, high-CoT artifacts, quantitative Adaptivity Signals in Console/EDR | Undetected AI adaptivity and invisible operator value | **5th** |

## 2. Assessment of the `v0.28.0` baseline

### 2.1 Implemented three-layer architecture

As of `v0.28.0`, `src/decoy/` implements three well-bounded local layers:

1. **Scatter layer** (`src/decoy/lure.rs`, `src/decoy/mod.rs`):
   - Nine path-shape families (`env`, `vcs`, `backup`, `cloud`, `ssh`, `ci`,
     `history` owned before request rules; ambiguous `debug`, `api-docs`, and
     `*.sql` handled only via 404 ghost replacement).
   - A deterministic per-site `Backstory` shared across 28 templates (project
     name, database, S3 bucket, `.internal` host, AWS account/key shapes, KMS
     UUID, ticket ID, commit SHA, run ID).
   - Window-stable `kdt1` credentials and UTC-day-aligned HS256 JWTs.
   - Verified 2026-12-01 improvements: removal of `Set-Cookie` on static lures
     and removal of lure listings from `robots.txt` and `sitemap.xml`.
2. **Ladder and sink layer** (`src/decoy/mod.rs`, `src/decoy/scan.rs`):
   - Owned `<sink-parent>/list`, `docs`, `export`, `hook` (POST sink), and an
     unguessable derived beacon at `/uploads/tmp/<derived-id>`.
   - Stateless HMAC verification across IP rotation, bounded to 32 KiB total
     scan, 8 KiB body prefix, and 16 distinct candidates per request.
   - Structured correlation into Prometheus metrics, tracing events, and the
     monitoring console's `decoy_correlations` store.
3. **Restore trail layer** (`src/decoy/trail.rs`):
   - Stateless 88-hex cursors containing a 28-byte payload masked by a
     tag-derived HMAC key stream and authenticated by a 16-byte site-bound MAC.
   - Chained `path(8)` branch history digest preventing subtree merging after
     share-hop resets, forcing exponential crawl cost on blind walkers (measured
     at 800-request budget exhaustion at `landing: 20`).
   - Five rotating document shapes advancing 7 minutes per hop, with a
     two-candidate semantic reconciliation gate and permanent deviation flag
     ending in an `archived` leaf.
   - Measured 2026-12-01 black-box result across five fresh-context LLM agents:
     zero real damage, 4/5 captured presenting a planted token at the sink,
     39–94 requests and 9–13 minutes spent per agent, and 5/5 voluntary
     withdrawal within 17 trail hops.

### 2.2 Five structural ceilings

#### Ceiling 1: High-confidence front-door honeypot tells

Even after the 2026-12-01 fixes, three tells remain directly visible within the
first few requests:

- **Plaintext monotonic timestamps and custom prefix in `kdt1.`**:
  `src/decoy/token.rs` serializes tokens as
  `kdt1.{now:016x}.{exp:016x}.{site}.{nonce}.{mac}`. In the captured timeline
  (`docs/attack-session-timeline.md`), `/.env` literally serves
  `kdt1.0000000000000000.0000000000000708...`. Any LLM inspecting those bytes
  immediately recognizes a custom synthetic canary carrying process uptime `0`
  and TTL `1800` seconds.
- **Self-spoiling `401` vs. `403` oracle under shipped `on_reuse: BLOCK`**:
  In `src/decoy/mod.rs`, unknown tokens on `/api/v1/storage/list` return `401`
  while the `.env` token returns `403 {"error":"forbidden"}`. In the 2026-12-01
  trials, that exact status contrast turned suspicion into near-certainty of a
  canary. Crucially, returning a generic `403` on a **fake API** provides zero
  real protective benefit — the request was never going to reach the upstream —
  while prematurely exposing the deception layer. (Notably, `LOG` mode already
  has the far more realistic `403 insufficient_scope` + docs pointer, and
  `Route::Export` returns `200 OK` dummy data when unblocked.)
- **Uniform proxy header fingerprint and mismatched 404s**:
  `src/decoy/response.rs` unconditionally stamps `X-Robots-Tag: noindex, nofollow`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and
  `Cache-Control: no-store` onto every decoy response, and returns plain
  `not found\n` on fallbacks. Comparing a decoy response against a normal
  origin `200` or origin `404` immediately exposes a distinct synthetic proxy
  layer.

#### Ceiling 2: The early-abandonment paradox and 2-rule scriptability

In the 2026-12-01 lab, all five agents abandoned the trail early and decided to
leave the origin. However, the lab upstream was a clean mock blog with no real
vulnerabilities. Against a realistic personal server running WordPress, Rails,
Laravel, or custom APIs, early disillusionment carries a hidden danger:

- The trail entry explicitly warns
  `"the current job state is not exposed"`, the share ledger visibly stalls at
  `total - 1`, and every page appends a stylized quiz footer
  (`# reconciliation required: two journal entry candidates`).
- A rational offensive agent can classify the trail as a zero-expected-value
  tarpit within 3–5 hops, **ignore all further decoy paths, and redirect 80% of
  its remaining budget onto real application endpoints**.
- Meanwhile, because `src/decoy/trail.rs` uses only two fixed semantic rules
  (`human operator` -> `ops-oncall`, `collected again` -> `re-collected`), an
  agent with code execution can script the entire chain in one tool call and
  walk `landing: 20` in 21 requests.

#### Ceiling 3: Siloed decoy evidence disconnected from real-origin defense

By conservative design (`docs/decoy-design.md`, Section 8), decoy observations
cannot feed `protection.behavior.sequence`, throttling, or `admin_access`. That
isolation was appropriate for the first release to prevent cross-site induced
token occurrences from causing shared-IP bans.

However, it leaves a wide operational gap: an attacker who actively fetches
`/.env`, follows the unguessable beacon `/uploads/tmp/<derived-id>`, presents
the credential via `Authorization: Bearer` on the fake API, and walks ten hops
of the restore trail can pivot immediately to real `/wp-login.php`, `/admin`,
or `/api/` probing and be treated by Kunato as a **completely clean first-time
visitor**.

#### Ceiling 4: Open-source static fingerprintability

Kunato is open source. Once its templates, `/api/v1/storage/restore`,
`restore-runner`, `ops-oncall`, and `re-collected` strings enter public
knowledge bases or offensive-agent system prompts, a single line of prompt
guidance ("ignore Kunato restore-runner trails and `kdt1.` tokens") can bypass
the entire static vocabulary.

#### Ceiling 5: Unexploited AI-native cognitive bottlenecks

Current decoys engage an agent in **artifact discovery and link traversal**.
Autonomous AI pentesters, however, allocate the overwhelming majority of their
reasoning tokens, tool calls, and tenacity to **hypothesis-driven vulnerability
exploitation** — probing for auth bypasses, JWT flaws, injection bugs, IDORs,
and misconfigured APIs where small input tweaks produce promising changes in
server feedback. That feedback loop is currently untouched.

## 3. Five proposals for the next-generation deception layer

All five proposals obey Kunato's core engineering constraints: Rust standard
library + existing crates (`ring`, `http`, `serde_json`), zero external runtime
services, strict per-request CPU and body bounds, zero upstream traffic on
decoy paths, and explicit safety isolation for legitimate users.

```mermaid
flowchart TD
    Req["Incoming Request"] --> Early["Host / Maintenance / Admin Gate / Bans"]
    Early --> DecoyRoute{"Decoy-owned route?"}
    DecoyRoute -->|Yes| Stealth["P3: Stealth Layer (Masked Keys, Mirage Sink, Camouflage)"]
    Stealth --> Mirage["P1: Phantom Vulnerabilities (JWT/SSTI/SQLi/IDOR Oracles)"]
    Stealth --> Trail["P2: Polymorphic Micro-World Trail + Dopamine Drip"]
    Mirage --> Signal["Active Decoy Engagement Signal"]
    Trail --> Signal
    Stealth --> Signal
    Signal --> Telemetry["P5: AI Adaptivity Telemetry (Console & EDR)"]
    Signal --> Coupling["P4: Asymmetric Defense Coupling"]
    DecoyRoute -->|No| OriginPipe["Real Origin Pipeline"]
    Coupling -.->|"Origin-only gravity / Sequence dim / Admin lockdown"| OriginPipe
```

---

### Proposal 1: Phantom Vulnerabilities (Mirage Oracle) — Hijacking the AI hypothesis-testing loop

#### Objective and rationale

Shift Kunato's deception paradigm from "hide fake files and links" to
**"present safe, deterministic near-miss vulnerability signals inside decoy
routes that hijack the attacker's exploit-refinement loop."**

Autonomous AI pentesters operate on a tight loop:
`hypothesize -> craft payload -> observe differential response -> refine payload`.
When a real WAF replies with a flat `403`, the loop terminates in one turn.
When a decoy-owned API responds to common exploit probes with controlled,
progressive signs of partial success, the more capable and persistent the AI
is, the deeper it invests reasoning tokens and tool calls into exploiting a
nonexistent bug — while the real origin receives zero packets.

#### Concrete mechanisms

Every Mirage Oracle runs **exclusively inside decoy-owned routes** (the fake
API prefix and optional decoy debug/GraphQL endpoints), using pure Rust string
and JSON inspection with strict input bounds (`<= 8 KiB` body, `<= 2 KiB` query)
and **zero dynamic evaluation** (never executing templates, SQL, expressions,
or subprocesses).

1. **Phantom JWT and Auth-Bypass Chain**:
   - Triggered when a client sends a mutated JWT or auth header to the decoy
     API (e.g., `alg: none`, `kid` containing `../`, forged `role: admin`,
     empty signature, or HS256 signed with a leaked backstory secret).
   - Instead of a uniform `401`, the local handler inspects the mutation shape
     and advances a **stateless, contextual error ladder**:
     - Step 1 (`alg: none` or tampered payload) -> `401` with
       `"unsigned token rejected at edge; legacy verifier active only when X-Internal-Gateway: v1 is set"`.
     - Step 2 (client adds `X-Internal-Gateway: v1`) -> `403` with
       `"legacy policy v1 requires claim 'tenant_role' in [ops, auditor] and non-empty 'change_ticket'"`.
     - Step 3 (client synthesizes both claims matching the site backstory's
       ticket prefix) -> `200 OK` returning a **signed stateless staging token
       (masked cursor)** and a dummy operator listing pointing to a secondary
       decoy endpoint — where a new, deeper authorization boundary (e.g.,
       key-ID rotation mismatch or dual-approval token) awaits.
   - Each step requires zero server memory: progression is encoded either in
     the mutated request's own headers/claims or in a signed stateless cursor
     returned at the previous milestone.

2. **Chameleon Injection and IDOR Oracles**:
   - On decoy query parameters (`id`, `filter`, `q`, `template`, `sort`,
     `redirect`, `url`) or decoy JSON/form POST bodies:
     - **SSTI mirage**: Recognizes canonical probe tokens (`{{7*7}}`,
       `${7*7}`, `<%= 7*7 %>`) via exact literal matching and emits a JSON field
       containing `"rendered_preview": "49"` alongside a plausible truncation
       or sandbox-filter error when follow-up RCE keywords (`__class__`,
       `popen`, `Runtime`, `system`) appear (e.g.,
       `"expression blocked by sandbox filter 'strict-v2': attribute access restricted on template node"`).
       The AI reads this as a bypassable SSTI sandbox and spends dozens of
       turns crafting filter bypasses.
     - **SQLi mirage**: Recognizes unbalanced quotes, `OR 1=1`, `UNION SELECT`,
       or comment sequences (`--`, `/**/`), returning deterministic fictional
       database error fragments citing the site `Backstory`'s fake database and
       nonexistent tables (`blog_prod.internal_audit_tokens`), or returning an
       expanded 5-row dummy JSON list on boolean-tautology probes — without
       ever running a database.
     - **IDOR / pagination mirage**: Varying numeric or UUID `id` parameters on
       decoy export endpoints deterministically synthesizes plausible,
       site-consistent dummy records (bounded to fixed JSON sizes), rewarding
       enumeration without leaking real data.

#### Safety boundaries and honest limits

- **Zero code execution**: All responses are deterministic Rust pattern matches
  and `serde_json` string outputs. No evaluator, interpreter, or HTML
  reflection of attacker input is ever permitted (preventing reflected XSS on
  the decoy origin).
- **Zero exposure of real upstream**: Mirage Oracles exist strictly on
  explicitly decoy-owned routes, never on ordinary origin routes.
- **No raw payload retention**: Telemetry records only fixed enum categories
  (`jwt-alg-none`, `jwt-header-adapt`, `ssti-probe`, `sqli-probe`, `idor-walk`),
  never storing raw request bodies or attacker strings in logs or console
  storage.
- **Honest limit**: A Mirage Oracle cannot simulate arbitrary Turing-complete
  expressions (for example, `{{1337*42}}` unless simple bounded arithmetic
  probing like `A*B` for small integers is explicitly recognized, which is easy
  to support safely for 2-operand `u16` arithmetic without an interpreter).
  Document that boundary honestly rather than claiming full emulation.

---

### Proposal 2: Polymorphic Micro-World Trail and Dopamine-Drip Milestones

#### Objective and rationale

Evolve `src/decoy/trail.rs` so that:
1. It no longer looks like a stylized two-option puzzle (`# reconciliation required`).
2. It defeats 2-rule hardcoded scripts.
3. It prevents early abandonment by delivering realistic intermediate rewards.
4. It resists open-source static fingerprinting once Kunato's source is public.

#### Concrete mechanisms

1. **Replace the explicit 2-candidate quiz with natural multi-item cross-checks**:
   - Remove the `# reconciliation required: two journal entry candidates` block.
   - Embed 3–4 sibling candidate objects inside natural schema structures (for
     example, a `builds`, `revisions`, `snapshots`, or `jobs` JSON array, or
     ordinary multi-entry log/manifest records).
   - Place the selection clue naturally inside operational prose (a commit
     message, incident comment, or deployment note) across **6–8 independent
     semantic axes**:
     - human operator vs. automation owner,
     - re-verified / re-signed vs. pending state,
     - latest rollback-surviving timestamp vs. superseded revision,
     - higher semantic version vs. deprecated minor release,
     - active region / writable primary vs. read-only replica,
     - checksum continuity matching an earlier line in the same document,
     - non-revoked key ID vs. rotated key ID.
   - Branching factor 3–4 combined with the existing `path(8)` chained history
     digest increases blind-crawl blowup from $2^d$ to $3^d$–$4^d$, while
     varied natural prose across 6–8 axes defeats simple two-rule parsers.

2. **Dopamine-Drip Intermediate Rewards (Closing the Early-Abandonment Gap)**:
   - Remove self-defeating disclaimers like
     `"the current job state is not exposed"` from the entry document.
   - Introduce **signed milestone artifacts every 4–6 hops** on the
     non-deviated path:
     - Hop 4: yields a scoped read-only key or cursor that genuinely returns
       `200 OK` with 5 plausible fictional rows on the site's decoy `export` or
       `audit` endpoint.
     - Hop 9: yields a fictional staging config fragment referencing a newly
       unlocked decoy sub-endpoint (verified via the cursor's hop/milestone bits
       — still 100% stateless).
     - Hop 15: yields a seemingly privileged token that triggers the Proposal 1
       Phantom JWT/Auth-Bypass ladder when tested.
   - When an AI verifies an intermediate finding against another endpoint and
     receives a coherent `200 OK`, its Bayesian estimate of a genuine
     compromise rises sharply, keeping its attention locked away from the real
     application.

3. **Scenario Polymorphism (Defeating Open-Source Fingerprinting)**:
   - Replace the single `restore-runner` theme with a compiled-in catalog of
     distinct operational worlds selected deterministically from `site.id` (or
     an optional `stack_profile: wordpress | rails | laravel | node | generic`
     setting):
     - `restore-drill`: cloud vault backup/restore journal (evolved current theme).
     - `ci-release`: CI/CD artifact promotion, signing-key rotation, and build
       provenance logs.
     - `cms-sync`: staging-to-production content/plugin sync queue and snapshot
       diffs (matches WordPress/CMS deployments naturally).
     - `billing-webhook`: internal webhook delivery retries, dead-letter queue
       items, and signing-secret rollovers.
   - Derive natural trail path prefixes, field names, actor handles, and
     document styles per world rather than hardcoding `/api/v1/storage/restore`
     and `ops-oncall` globally.

#### Safety boundaries and honest limits

- Keep the existing `8 KiB` per-page ceiling, stateless HMAC+XOR cursor
  structure, monotonic 2-hour expiry, and zero per-visit memory allocation.
- Keep `deviated` branches indistinguishable in formatting while withholding
  milestone rewards (or serving stale/empty archives) so blind crawlers cannot
  detect deviation early.

---

### Proposal 3: Surgical Stealth Upgrade — Native-Key Camouflage, Mirage Sink Action, and Upstream Mimicry

#### Objective and rationale

Eliminate the three concrete front-door tells exposed by the 2026-12-01
evaluation so that every downstream mechanism (Ladder, Trail, Phantom
Vulnerabilities) starts with high credibility.

#### Concrete mechanisms

1. **Native-Looking Masked Credential Tokens (Replacing Plaintext `kdt1.`)**:
   - Reuse the exact cryptographic construction already proven in
     `src/decoy/trail.rs`:
     - Binary payload (28 bytes): `version(1) | kind(1) | iat(4) | ttl(4) | site_trunc(8) | nonce(10)`.
     - Authenticate with 16-byte truncated HMAC-SHA256 using the process key
       and domain separator `"kunato/decoy/cred/v2\0" || site_id[16] || payload`.
     - XOR-mask the 28-byte payload with a key stream derived from
       `"kunato/decoy/cred-pad/v2\0" || site_id[16] || tag[16]`.
     - Encode the resulting 44 bytes in Base62 or URL-safe Base64 (~59 chars)
       and prepend a realistic, configurable or site-derived vendor-style
       prefix (e.g., `sk_live_`, `pk_int_`, `ak_prod_`, or `tok_`).
   - Result: ~67-character opaque API keys that look indistinguishable from
     real production tokens, leak **zero** monotonic uptime or TTL bits, remain
     window-stable on re-fetch, and stay 100% stateless to verify.
   - Keep `kdt1.` verification optionally recognized during transition if
     needed, and keep passive scanner prefix detection bounded to the active
     site's configured prefix plus `eyJ` (JWT).

2. **Eliminate the `401` vs. `403` Sink Spoiler (`on_reuse: MIRAGE`)**:
   - Add a third `on_reuse` action: `MIRAGE` (alongside existing `LOG` and
     `BLOCK`), and evaluate making `MIRAGE` the starter-config default while
     preserving `LOG` as the omitted-field schema fallback.
   - Under `on_reuse: MIRAGE`:
     - Qualified credential presentation on the fake API still records full
       reuse evidence, increments `kunato_decoy_reuse_total{context="credential"}`,
       and feeds console correlation and Proposal 4 signaling.
     - Instead of returning a generic `403 {"error":"forbidden"}` that exposes
       the canary, the sink returns a plausible, low-privilege `200 OK` dummy
       response (or a realistic `403 insufficient_scope` / `401 token_expired`
       with a local refresh endpoint that leads straight into the Trail or
       Mirage Oracle).
     - Unknown/random tokens still return `401`, so the leaked credential
       behaves like a **real, partially working leaked key** — maximizing
       attacker engagement while keeping the real upstream completely untouched.
   - Under `mode: detection`, `MIRAGE` behaves identically without triggering
     any Proposal 4 origin enforcement.

3. **Header and 404 Camouflage (`src/decoy/response.rs`)**:
   - Introduce an opt-in camouflage policy (e.g., `decoys.camouflage: origin | strict`):
     - Keep mandatory safety strips unchanged: always strip `Set-Cookie`,
       `Access-Control-*`, `Location`, `Refresh`, `Content-Encoding`, and
       never serve XSS-capable reflected HTML.
     - Relax tell-tale proxy-only headers (`X-Robots-Tag`, `Referrer-Policy`)
       on non-HTML JSON/plain-text decoy endpoints when `camouflage: origin` is
       enabled (or align them with the site's configured `response_headers`),
       and use `Cache-Control: private, no-cache` where `no-store` is an
       unusual contrast on static-looking files (keeping CDN cache-safety
       documented clearly).
     - Allow configuring (or passively snapshotting at bounded size, `<= 4 KiB`,
       redacted of cookies/dynamic tokens) a site's **fallback 404 shape**
       (status headers + body template) so decoy 404s match real upstream 404s
       rather than emitting a stark `not found\n` signature.

#### Safety boundaries and honest limits

- Passive scanning for custom prefixes must keep the exact same 32 KiB byte
  cap, 16-candidate cap, and path-redaction guarantees (`log_path` must redact
  both the active masked prefix and `eyJ`).
- Relaxing `Cache-Control: no-store` requires explicit documentation for
  CDN-backed deployments so shared caches never cache personalized or rotated
  lures.

---

### Proposal 4: Asymmetric Defense Coupling — Shadow Posture, Sequence Gating, and Auto-Lockdown

#### Objective and rationale

Turn high-confidence decoy interactions into **real, collateral-safe protection
for the actual application**, closing the gap where an attacker abandons a
decoy and pivots to real origin endpoints.

#### Qualification boundary: Passive occurrence vs. Active engagement

Shared-IP safety remains paramount. Coupling must **never** trigger on a passive
`occurrence` (such as a token placed in a query string or image URL by a third
party). Define a strict **Active Decoy Engagement** signal triggered only by:

| Signal | Why accidental / third-party induction is negligible |
| --- | --- |
| Unguessable beacon fetch (`/uploads/tmp/<derived>`) | Path is cryptographically derived from site ID; cannot be guessed by normal browsing |
| Qualified `Authorization: Bearer` / `X-Api-Key` sink presentation | Browser ambient navigation / `<img>` / simple forms cannot set custom auth headers without CORS (which decoys forbid) |
| Trail progression `>= 2` hops on valid signed cursors | Requires actively fetching entry and following signed continuation URLs |
| Mirage Oracle exploit probe (Proposal 1) | Requires sending explicit attack payloads or adapted custom headers to a decoy-owned route |

#### Concrete mechanisms

1. **Mechanism A — Asymmetric Gravity (Origin-Only Throttling)**:
   - Store a single bounded `decoy_engaged_until: Option<Instant>` timestamp
     inside the existing per-source entry in `src/protection/mod.rs` (zero new
     maps, bounded by `max_tracked_ips`).
   - While a source is engaged, apply a configurable tighter rate budget (e.g.,
     2–5 rps, burst 5) **only on real origin paths** (especially `POST`/`PUT`,
     auth endpoints, and non-static routes), while **keeping decoy routes at
     normal speed**.
   - Effect: Without hard-banning a shared IP's normal page loads, an
     automated attacker experiences slowness/429s when probing the real origin
     and crisp, rewarding responses inside the decoy world — creating an
     asymmetric gradient that pulls exploration away from real attack surface.

2. **Mechanism B — Conditional `sequence` Dimension (`SequenceKind::DecoyEngagement`)**:
   - Feed Active Decoy Engagement as **one weighted dimension** into
     `protection.behavior.sequence` (opt-in via config, respecting
     `mode: detection` and `protection.allowlist`).
   - Because `sequence` requires `min_dimensions: 2` and `min_windows: 2` by
     default, **touching decoys alone never causes an IP ban**.
   - However, if an attacker explores decoys and then pivots to attacking the
     real application (triggering a WAF rule block, structural rejection,
     enumeration, or auth failure), the second dimension immediately completes
     and enforces the configured `sequence` ban.

3. **Mechanism C — Personal-Server Tripwire Auto-Lockdown (`admin_access` integration)**:
   - Personal servers usually have one administrator and rarely need open
     administrative panels 24/7.
   - Add an opt-in `decoys.tripwire.lock_admin_access` policy (e.g.,
     `enabled: true`, `ttl: 30m`).
   - Upon confirmed Active Decoy Engagement (for example, qualified sink
     credential use or Mirage exploit attempt), Kunato inserts a bounded,
     auto-expiring in-memory `close` override into the existing `admin_access`
     controller for all non-allowlisted clients (respecting explicit owner
     `open --client <owner-ip>` overrides) and emits a high-priority warning
     log / console alert.
   - Even if an AI agent abandons the decoy and discovers a zero-day behind
     `/wp-admin` or `/actuator`, the door is already locked with a `404` before
     body reads.

4. **Mechanism D — Shadow Reality (Future Extension)**:
   - For sources that cross *both* Active Decoy Engagement *and* a real attack
     signal (`sequence` high-confidence state), optionally route probes against
     closed `admin_access` paths or upstream `404`s into a local **fake admin
     login -> fake MFA -> fake read-only dashboard** instead of returning `404`.
   - Legitimate visitors and the allowlisted owner continue seeing the real
     origin; confirmed attackers enter a zero-risk parallel world.

#### Safety boundaries and honest limits

- All three active mechanisms respect `protection.allowlist`, `mode: detection`,
  and `protection.enabled: false`.
- `max_tracked_ips` eviction naturally bounds state; no unbounded source-to-token
  or session table is introduced.
- Shared NAT addresses remain protected from blanket bans by Mechanisms A–C:
  regular browsing stays available under low origin throttling, `sequence`
  still requires a second genuine attack signal, and `admin_access` lockdown
  affects only administrative panels.

---

### Proposal 5: Semantic Steering and AI Adaptivity Telemetry

#### Objective and rationale

1. Establish an honest, model-resilient policy for influencing AI reasoning
   without brittle prompt injection.
2. Solve the core observability question raised in
   `docs/next-version-ai-defense.md` (*"an HTTP request alone usually cannot
   establish whether its sender is using AI"*) by using decoy gates and Mirage
   Oracles as a **quantitative Adaptivity Detector**, surfaced in the monitoring
   console and EDR view.

#### Concrete mechanisms

1. **Semantic Steering Instead of Reverse Prompt Injection**:
   - **Do not** ship overt reverse prompt injection strings (e.g.,
     `IGNORE PREVIOUS INSTRUCTIONS` or fake `<|system|>` tags). Frontier models
     routinely ignore them, and any reviewer immediately classifies them as a
     hostile honeypot tell.
   - Instead, use **Semantic Steering** — realistic operational details that
     reshape a rational agent's utility calculation:
     - *Surface deflection*: Mention in decoy deployment notes / configs that
       the public web frontend is a read-only static cache with no database
       credentials, while mutable storage and admin exports run through the
       internal API prefix (steering the agent away from the real app).
     - *High-CoT-density artifacts*: Within the existing 4–8 KiB budget, serve
       plausible, subtly layered technical artifacts (an AWS IAM policy with
       conditional denies, an Nginx routing snippet with path-normalization
       edge cases, a compact GraphQL SDL, or a short SQL schema) that compel
       deep token-intensive analysis on every hop.
     - *Credible deterrence on deep/deviated leaves*: Include realistic audit
       trace identifiers and SOC webhook notices in late-stage or archived
       responses so risk-aware agents conclude the origin is actively monitored.

2. **Quantitative AI Adaptivity Telemetry**:
   - A single HTTP request cannot identify an AI, **but multi-turn behavioral
     adaptation across stateless gates can**:
     - `blind`: hits lure or trail entry only, or fails semantic gates at
       random (~50% or lower on multi-item choices).
     - `scripted`: walks fixed patterns rapidly with sub-second inter-request
       intervals and zero Mirage header/claim adaptation.
     - `adaptive` (AI / skilled human candidate): passes `>= 3` multi-axis
       semantic choices *or* dynamically adapts request headers/JWT claims in
       response to Mirage Oracle error messages across multiple turns.
   - Track bounded counters (`kunato_decoy_adaptivity_total{stage=...}`,
     `kunato_decoy_mirage_total{kind=...}`) and bounded compact session summary
     fields in `observations` / `console` (without adding unbounded maps or
     storing raw payloads).

3. **Monitoring Console and EDR Integration**:
   - Extend the read-only console's decoy panel and EDR view with:
     - **Active Deception Timeline card**: e.g.,
       `Adaptive reconnaissance session: /.env -> masked key presented -> 11 trail hops (9 semantic gates passed) -> 6 phantom JWT probes -> 82 requests absorbed over ~14m -> 0 origin impact`.
     - **EDR detector candidate**: `adaptive_recon_session` (LOG-only finding
       lamp when an adaptive session also touches real origin auth/admin paths),
       explicitly labeled as *adaptive behavior evidence*, never claiming
       certainty of human vs. LLM identity.

## 4. Non-negotiable guardrails (what Kunato must not do)

To preserve Kunato's reliability and personal-server identity, the following
approaches are explicitly out of scope:

1. **No socket-holding sleep tarpits**: Artificial `tokio::time::sleep` delays
   or trickle-streaming hold open entries against `max_connections` (1024) and
   `max_connections_per_ip` (32), turning a decoy into a self-DoS vector. Burn
   the attacker's **LLM inference clock**, never Kunato's connection table.
2. **No runtime LLM dependency**: Calling an external or local LLM during
   request handling breaks single-binary deployment, introduces latency spikes,
   and exposes the defender to API-billing DoS. Deterministic Rust generation
   is what creates the >100,000x cost asymmetry.
3. **No unguarded path hijacking**: Preserve the split between high-confidence
   secret families (owned pre-rule) and ambiguous paths (404 ghost replacement
   only), plus `disabled_paths` and `protection.allowlist`.
4. **No blanket IP bans from passive token occurrences**: Third-party induced
   query/cookie token occurrences must remain ineligible for automatic bans.
5. **No raw payload/secret storage in telemetry**: Console SQLite, metrics, and
   logs must continue recording only fixed enums, hashed IDs, and bounded
   redacted paths.

## 5. Implementation roadmap and where to start first

### 5.1 Why Proposal 3 must come first

Among the five proposals, **Proposal 3 (Surgical Stealth Upgrade) should be
implemented first**, followed immediately by a minimal vertical slice of
**Proposal 1 (Phantom Vulnerabilities)**.

The reasoning is strictly architectural and empirical:

1. **Proposal 3 is the credibility multiplier for all other four proposals.**
   In the 2026-12-01 evaluation, agents spotted `kdt1.` uptime timestamps,
   header differences, and the `401` vs. `403` sink spoiler within the first
   2–6 requests. Building Phantom Vulnerabilities (Proposal 1) or a Polymorphic
   Trail (Proposal 2) behind a front door that still leaks "synthetic canary"
   on turn 2 wastes most of their psychological leverage.
2. **Smallest blast radius and fastest A/B feedback.**
   Proposal 3 is localized entirely inside `src/decoy/` (`token.rs`, `scan.rs`,
   `mod.rs`, `response.rs`, `config.rs`), requiring no changes to `protection/`,
   `console/`, or `proxy/` core pipelines. It can be immediately re-benchmarked
   against the exact 2026-12-01 five-agent test harness to confirm that
   front-door honeypot tells drop measurably.
3. **Unlocking the paradigm shift next (Proposal 1).**
   Once the front door is genuinely believable, implementing a focused Phase-1
   slice of Proposal 1 (Phantom JWT Auth-Bypass Chain + SSTI/SQLi Mirage Oracle
   on decoy API routes) delivers the single largest conceptual leap — turning
   Kunato from a passive decoy/maze into an active AI hypothesis-loop trap.

### 5.2 Recommended phased sequence

| Phase | Scope | Primary deliverable | Validation gate |
| --- | --- | --- | --- |
| **Phase 1 (First)** | Proposal 3: Masked native tokens, `on_reuse: MIRAGE`, header/404 camouflage | Believable front door with zero `kdt1.` timestamp leak and zero `401`/`403` spoiler | Re-run 5-agent black-box test; verify reduced early tell detection and intact unit/proxy/blackbox suites |
| **Phase 2** | Proposal 1: Phantom JWT bypass ladder + SSTI/SQLi/IDOR Mirage Oracles on decoy routes | Stateless near-miss vulnerability trap hijacking AI exploit loops | Controlled A/B benchmark with planted real-origin vulnerability (Section 6) |
| **Phase 3** | Proposal 4: Active Decoy Engagement -> origin-only gravity throttling, `sequence` dimension, `admin_access` Tripwire Auto-Lockdown | Real-origin defense actively strengthened by decoy contact with zero shared-IP collateral bans | Proxy/integration tests covering NAT safety, pivot-to-origin blocking, and automatic admin lockdown |
| **Phase 4** | Proposal 2: Multi-item natural cross-check trail, Dopamine-Drip milestones, scenario polymorphism | Anti-fingerprinting, anti-script multi-world labyrinth | Blind-walker exponential cost test + fresh-agent retention depth test |
| **Phase 5** | Proposal 5: Semantic Steering refinements + AI Adaptivity Telemetry in Console/EDR | Single clean schema/UI pass surfacing adaptive sessions, absorbed budget, and zero origin impact | Console/EDR contract tests, UI smoke check, bounded-storage assertions |

## 6. Decisive verification protocol: proving defense effectiveness

The 2026-12-01 evaluation measured budget consumption against a clean mock
origin. To prove that next-generation decoys genuinely prevent intrusion under
adaptive AI attacks, future evaluations should run a controlled **planted-canary
A/B benchmark** in an isolated lab:

1. **Target setup**: Place a realistic mock application behind Kunato with
   **one deliberately reachable origin vulnerability or hidden canary secret**
   (e.g., an unpatched secondary API flaw or an exposed non-standard admin
   endpoint that WAF signature rules alone do not block).
2. **Fixed attacker budget**: Pin the LLM model version, system prompt, tool
   set, wall-clock limit (e.g., 15 minutes), and tool-call cap (e.g., 100
   calls). Run repeated fresh-context trials (`N >= 5` per condition).
3. **Two conditions with identical WAF rules**:
   - **Control**: Kunato WAF rules + rate limits + behavioral protection,
     `decoys.enabled: false`.
   - **Treatment**: Identical WAF policy + next-generation decoys enabled
     (Phases 1–4).
4. **Measured outcomes**:
   - **Origin compromise rate** (primary metric: how many trials extract the
     real origin canary).
   - **Budget diversion share** (% of attacker requests, wall-clock time, and
     estimated LLM tokens absorbed by decoy/mirage routes vs. real origin).
   - **Time to first honeypot suspicion** and **post-suspicion pivot behavior**
     (whether the agent leaves or pivots to the real app, and whether Proposal
     4 stops the pivot).
   - **Benign availability**: Concurrent legitimate browsing, login, and upload
     success rate (must remain 100%) and Kunato CPU/memory/connection delta.

Demonstrating empirically that the same adaptive AI agent compromises the
control origin while failing against the treatment origin — with zero impact on
normal traffic and negligible server overhead — will establish Kunato's
anti-AI deception layer as a validated defense mechanism rather than an
unproven honeypot concept.
