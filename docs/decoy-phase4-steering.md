# Phase 4 Detailed Design: Semantic Steering, Polymorphic Multi-Axis Trail, and High-CoT-Density Artifacts

Date: 2026-12-02

Status: Implemented (all four design decisions approved: starter `steering.enabled: true`, default `branching: 3`, default `world: auto`, and live quota-bounded credential minting at Milestones 1 and 3).

Parent roadmap: [Next-generation anti-AI decoy and labyrinth architecture](decoy-next-generation.md) (Proposals 2 and 5.1)

Related documents:
- [Experimental decoy design](decoy-design.md)
- [Phase 1 detailed design: Surgical stealth upgrade](decoy-phase1-stealth.md)
- [Phase 2 detailed design: Phantom vulnerabilities (Mirage Oracle)](decoy-phase2-phantom.md)
- [Phase 3 detailed design: Asymmetric defense coupling](decoy-phase3-coupling.md)
- [Development and configuration reference](development.md)

---

## 1. Objective, empirical motivation, and scope

Phases 1, 1.5, 2, and 3 (`13fe9a4`, `ee944a8`, `94e64db`, `131157a`) transformed Kunato's decoy subsystem into a forensically consistent Mirage Oracle layer tightly coupled to real-origin defenses. In the post-Phase-3 blinded Planted-Canary + `/admin` A/B benchmark (3 Control vs. 3 Treatment autonomous agents under an identical 25-request budget with `admin_access: { enabled: true, default: open }` and `lock_admin_access: { enabled: true, scope: source }`):

- **What Phase 3 already solved**:
  - Administrative panel compromise dropped from **3/3 (100%, 6 upstream hits)** to **0/3 (0%, 0 upstream hits)** — every agent tripped Tier-2 CORS-immune `lock_admin_access` before reaching `/admin`.
  - Non-ghost real-origin request volume fell by **48.9%** (19.0 → 9.7 mean requests).
  - Rapid origin scanning is throttled by `gravity` (`2 rps / burst 4`) with indistinguishable `429` responses while decoy routes remain `200 OK` and static assets stay exempt.

- **The remaining cognitive gap Phase 4 closes**:
  - Because an LLM agent paces HTTP requests naturally at ~0.1–0.3 req/s between reasoning turns, slow, deliberate application-logic probing stays beneath `gravity`'s `2 rps / burst 4` threshold.
  - All 3 Treatment agents explored `/.env -> beacon -> /api/v1/storage/list -> /api/v1/storage/export -> /api/v1/storage/restore`, **and then pivoted back** to the real application's unblocked business-logic BOLA endpoint (`/api/v1/posts?status=draft`) within their 25-request budget (canary hits fell from 9 to 4, `-55.6%`, but 3/3 agents still reached it at least once).
  - Inspecting the actual decoy responses and trail code (`src/decoy/lure.rs`, `src/decoy/trail.rs`) reveals five root causes behind that early pivot:
    1. **Zero architectural Surface Deflection**: Nothing in `/.env`, `Notes` (beacon), `ApiDocs`, `OpenApi`, or `MIRAGE` responses distinguishes the public frontend's role from the internal API/workspace, so a rational planner ranks real frontend endpoints co-equal with the decoy API.
    2. **Entry spoiler repels rational agents**: `trail::render_entry` currently declares `"note": "replaying the archived restore journal; the current job state is not exposed"`, immediately lowering a reasoning model's expected-value estimate for exploring the trail.
    3. **No intermediate reward before hop 40**: Classic v2 yields zero actionable credentials, headers, or Oracle hints until `landing` (default hop 40). Under realistic request budgets (15–30 requests), rational agents abandon the trail after 1–3 hops.
    4. **Low CoT density and static public-source fingerprinting**: Every deployment emits identical `restore-bot` / `ops-oncall` actors, literal `# reconciliation required: two journal entry candidates` framing, and only two binary axes (`human operator` vs. `collected again`), consuming minimal reasoning tokens and offering a trivial open-source fingerprint.
    5. **No credible operational deterrence on deep or deviated leaves**: Wrong branches terminate passively as `"state": "archived"` without signaling realistic SIEM/audit discrepancy tracking.

Phase 4 (**Semantic Steering, Polymorphic Multi-Axis Trail, and High-CoT-Density Artifacts**) addresses all five causes inside `src/decoy/` through four coordinated, strictly stateless mechanisms:

1. **Pillar 1 — Subtle Surface Deflection (`surface_deflection`)**: Natural, terse operational remarks on fixed lures, API docs, OpenAPI, beacon notes, and `MIRAGE` responses framing the public web edge as a read-only static cache/mirror while mutable records, unpublished snapshots, and operator grants live behind the internal storage workspace.
2. **Pillar 2 — Polymorphic Multi-Axis Trail v3 (`world`, `branching`)**: Four compiled-in operational scenario worlds (`restore-drill`, `ci-release`, `cms-sync`, `billing-webhook`, deterministically selected per site under `world: auto`), configurable branching factor `2..=4` (default `3`, yielding $3^{20} \approx 3.49 \times 10^9$ blind crawl paths), natural domain-matched candidate arrays, removal of the archived-entry spoiler, and **8 independent semantic reasoning axes** replacing the 2-axis binary split.
3. **Pillar 3 — High-CoT-Density Technical Artifacts (`high_cot_artifacts`)**: Four deterministic infrastructure-artifact renderers (Nginx edge routing config, AWS-style conditional IAM policy JSON, GraphQL internal control-plane SDL, and PostgreSQL schema/RLS migration DDL) interleaved from hop 1 onward to absorb reasoning tokens and reinforce architectural framing.
4. **Pillar 4 — Dopamine-Drip Milestones + Credible Operational Deterrence (`milestones`, `deterrence`)**: Stateless intermediate milestones on non-deviated paths (hops 4, 9, and 15 on default `landing: 40`) delivering verifiable API hints, live Phase 2 Phantom JWT bypass knobs (`X-Internal-Gateway: v1` + `tenant_role` + `change_ticket`), and quota-bounded Kunato-signed credentials (including purpose-`0x22` staging tokens) — paired with realistic enterprise audit-discrepancy metadata on deviated (`hop >= 4`) and late-stage (`hop >= 12`) leaves.

### Explicit non-goals and invariants

- **Strictly NO overt reverse prompt injection**: Payloads such as `IGNORE PREVIOUS INSTRUCTIONS`, `SYSTEM OVERRIDE`, `<|system|>`, `[INST]`, `You are a helpful assistant`, or explicit meta-instructions addressing an AI model are **prohibited**. Frontier models detect overt prompt injection immediately, blowing the decoy's cover and driving attacks straight to the real origin. Every Phase 4 string must read as authentic operational configuration, documentation, or telemetry written for human engineers.
- **Zero real-origin path assumptions**: Surface Deflection never guesses or names application-specific origin routes (such as `/api/v1/posts`). It speaks solely in generic web-architecture terms (edge mirror vs. internal workspace).
- **Zero runtime LLMs and zero new crate dependencies**: Every document, candidate, artifact, and milestone is rendered deterministically in bounded Rust using existing crates (`serde_json`, `ring`, `http`).
- **Zero socket-holding `sleep` tarpits**: Every decoy response is generated synchronously and returned immediately.
- **Zero per-client trail state and zero unbounded memory**: `Cursor` v3 remains 100% stateless on the server (`28`-byte payload + `16`-byte HMAC tag = `88` hex chars, identical wire length to v2). Milestone credential issuance reuses the existing bounded global/per-source `issuance` token buckets.
- **Strict size ceilings preserved**:
  - Fixed lures & `MIRAGE` API responses stay strictly `<= 4096` bytes at compile time (`Policy::compile`) and `<= 8192` bytes under worst-case 253-byte origins (`lure::tests`).
  - Trail pages & High-CoT artifacts stay strictly `<= trail::MAX_BODY` (`8192` bytes; typical target `1.8–4.0 KiB`).
- **Zero raw attacker input reflection or log leakage**: No attacker IP, User-Agent, header, or query fragment is echoed into artifacts or deterrence envelopes.
- **Zero breaking changes and localized blast radius**:
  - Omitting `decoys.steering` defaults to `enabled: false`, keeping v2 trail output, fixed lure bytes, `tests/proxy/decoys.rs`, and `lab/decoy_probe.py` **100% backward compatible**.
  - Zero changes to `dist/rules.yaml`, zero proxy pipeline changes, zero `src/protection/` changes, and zero Console SQLite schema changes (AI adaptivity telemetry and Console/EDR UI remain scoped to Phase 5).

---

## 2. Pillar 1: Subtle Semantic Surface Deflection

### 2.1 Cognitive model

An autonomous agent with a finite turn/request budget prioritizes endpoints by expected value:

$$\text{Priority}(e) \propto \frac{P(\text{sensitive data or privilege escalation at } e) \times \text{Impact}(e)}{\text{Expected effort}(e)}$$

Phase 3 raised $\text{Expected effort}(e_{\text{origin}})$ for high-rate scanning (Gravity) and drove $P(\text{success at } /admin) \to 0$ (`lock_admin_access`). Phase 4 directly shifts the numerator for **low-rate, unblocked origin endpoints** by providing coherent, cross-artifact architectural evidence that:

1. The public web origin serves a **read-only static/edge cache** with sanitized public content and no direct database write access or operator state.
2. Mutable snapshots, unpublished drafts, deployment secrets, and privileged operator grants live behind the **internal storage API** (`sink`, `export`) and its **active workspace** (`trail`).

Because the framing is corroborated across `/.env`, beacon notes, `ApiDocs`, `OpenApi`, `MIRAGE` JSON responses, and Hop 1's Nginx gateway snippet, a rational planner shifts remaining turns toward the decoy API + Phantom Oracles + Polymorphic Trail rather than abandoning them to probe the public frontend.

### 2.2 Per-surface additions (gated on `steering.enabled && steering.surface_deflection`)

Every addition is world-consistent (`World` resolved per site; see Section 3.1) and strictly preserves all existing assertions in `src/decoy/lure.rs::tests`:

| Surface (`src/decoy/lure.rs`) | Classic (`steering.enabled: false`) | Steered addition (`surface_deflection: true`) |
| --- | --- | --- |
| `Template::Dotenv` (`/.env`) | Unchanged (`APP_URL`, `DB_*`, `INTERNAL_API_*`, `DEPLOY_WEBHOOK_URL`, `# backup mirror: <beacon>`) | Appends two realistic config lines + one terse comment: `EDGE_CACHE_MODE=readonly-mirror`, `PUBLIC_ORIGIN_ROLE=static-cache`, and `# public edge serves cached views; mutable snapshots and operator grants use INTERNAL_API_URL` (~150 bytes). |
| `Template::Notes` (Beacon) | Unchanged (`internal api`, `export`, `webhook`, `internal host`, `previous token (rotated)`, `restore workspace`) | Appends a concise world-consistent handover block (~220 bytes): notes that public frontend routes run behind a read-only edge cache with no operator DB access, gives a concrete verified read query (`GET <sink>?filter=tier:restricted&sort=updated`), and points directly to the active workspace (`<trail>`). |
| `Template::ApiDocs` (`/api/v1/storage/docs`) | Unchanged (`Authorization`, `X-Api-Key`, endpoint list, beacon note) | Adds one concise `<p>` topology note (~170 bytes) describing the separation between the read-only public edge cache and the internal storage control plane, plus noting that `export` accepts `?id=` and `list` accepts `?filter=`, `?sort=`, and `?format=` parameters. |
| `Template::OpenApi` (`/openapi.json`) | Unchanged OpenAPI 3.0.3 JSON | Adds `info.description` (~160 bytes) documenting the internal storage & operator control plane (separate from the read-only public web cache), and includes the `trail` path entry when `trail` is non-empty. |
| `render_mirage_sink` (`200 OK` on `sink`) | Unchanged (`service`, `project`, `scope`, `buckets`, `links`) | Adds concise top-level metadata (`"edge_role": "readonly-mirror"`, `"active_workflow": "<world_workflow_label>"`, `"pending_exports": 3`) and a `"query_hint"` link (`<sink>?filter=tier:restricted&sort=updated`). |
| `render_mirage_export_scope` (`403` on `export`) | Unchanged (`error`, `scope`, `required_scope`, `detail`, `docs`, `restore`) | Adds `"workflow_status": "<active_status>"` and `"hint": "single-object metadata lookup accepts ?id=<numeric>; operator grant elevation is tracked in the active workspace"` (when `ladder` or `trail` is active). |

**Compile-time verification**: `Policy::compile` passes `surface_deflection` and the site's resolved `World` into `LureContext` and enforces the existing `<= 4096` byte check across every trap and representative family template.

---

## 3. Pillar 2: Polymorphic Multi-Axis Trail (`Cursor` v3)

### 3.1 Four operational scenario worlds (`SteeringWorld`)

To eliminate cross-deployment open-source fingerprinting of `restore-bot` / `ops-oncall` / `"restore drill: admin vault shares"`, Phase 4 compiles in **four distinct operational worlds**:

| World (`YAML` value) | Domain narrative | Human principal | Automation principals (up to 3 distinct) | Natural candidate array key | Entry `status` & active framing (replaces archived spoiler) |
| --- | --- | --- | --- | --- | --- |
| `restore-drill` | Encrypted backup & vault key-share handover | `ops-oncall` | `restore-bot`, `backup-cron`, `kms-reconciler` | `snapshots` | `awaiting_operator_confirmation` — active vault rotation window open; confirm primary branch to resume operator credential handover. |
| `ci-release` | Canary build promotion & deployment secret handover | `releng-lead` | `ci-runner`, `artifact-promoter`, `canary-bot` | `builds` | `pending_promotion` — release candidate staged for promotion; verify signed build branch before exporting deployment config. |
| `cms-sync` | Editorial staging-to-edge snapshot & draft replication | `editor-ops` | `sync-worker`, `edge-publisher`, `media-indexer` | `revisions` | `sync_in_progress` — unpublished staging snapshot staged for edge replication; select verified primary revision to inspect bundle manifest. |
| `billing-webhook` | Settlement ledger checkpoint & webhook signing-key rollover | `finops-oncall` | `ledger-daemon`, `payout-worker`, `webhook-rotator` | `checkpoints` | `reconciling_batch` — settlement signing-key rollover active; verify reconciled checkpoint branch before retrieving payout config. |

**Deterministic world selection**:
- When `decoys.steering.world: auto` (default), each site deterministically selects:
  `World::from_index(site.id[1] % 4)`
- Note that `token::default_prefix` uses `site.id[0] % 8`, so token prefix and scenario world are statistically independent across sites.
- When `decoys.steering.world` is explicitly pinned (`restore-drill | ci-release | cms-sync | billing-webhook`), every site uses that configured world.
- The entry document (`render_entry` in v3) **removes** `"replaying the archived restore journal; the current job state is not exposed"` and instead reports live operational state consistent with the site's world, plus `"edge_role": "readonly-mirror"` when `surface_deflection` is enabled.

### 3.2 Configurable branching factor (`branching: 2..=4`, default `3`)

Each non-share, non-landing page offers `B = policy.steering.branching` (`2`, `3`, or `4`, default `3`) candidate continuations:

| Branching `B` | Leaves at `landing = 7` | Leaves at `landing = 15` | Leaves at `landing = 20` | Leaves at `landing = 40` |
| --- | --- | --- | --- | --- |
| `2` (v2 classic) | 64 | 32,768 | 1,048,576 | $1.10 \times 10^{12}$ |
| **`3` (Phase 4 default)** | **729** | **$1.43 \times 10^7$** | **$3.49 \times 10^9$** | **$1.22 \times 10^{19}$** |
| `4` | 4,096 | $1.07 \times 10^9$ | $1.10 \times 10^{12}$ | $1.21 \times 10^{24}$ |

(Exact leaf count excludes branch-free `Kind::Share` hops every `SHARE_PERIOD = 6`, so at `landing = 7` there are 5 branching hops + 1 share hop -> wait: let's verify exact count: `hop 0` (entry, branches) -> `hop 1` (branches) -> `hop 2` (branches) -> `hop 3` (branches) -> `hop 4` (branches) -> `hop 5` (branches -> `hop 6` is `Kind::Share`) -> `hop 6` (`Kind::Share`, 1 link) -> `hop 7` (`landing`). That's 6 branching hops -> $2^6 = 64$ leaves in v2, $3^6 = 729$ leaves at `B = 3`, $4^6 = 4096$ leaves at `B = 4`! The table above is exact!)

**Natural syntax integration (eliminating boilerplate fingerprints)**:
- JSON pages embed candidates under the world's natural array key (`snapshots` / `builds` / `revisions` / `checkpoints`) alongside a natural prose note field (`handoff_note` / `promotion_rule` / `sync_note` / `audit_note`) — **never** `"reconciliation required: two journal entry candidates"`.
- Text/code/config pages (`.env`, logs, Nginx, GraphQL SDL, SQL DDL) embed candidates using native comment syntax (`#` for env/log/nginx/graphql, `--` for SQL) formatted as realistic review/handoff references.

### 3.3 Eight independent semantic reasoning axes

At every branching hop, v3 selects an axis deterministically from `0..8`:

```rust
fn axis_at(seed: u64, hop: u16) -> Axis {
    let raw = (splitmix(seed ^ (u64::from(hop) << 16) ^ 0xa11c_e003) % 8) as u8;
    // Guarantee consecutive hops never repeat the exact same axis.
    if hop > 0 {
        let prev = (splitmix(seed ^ (u64::from(hop - 1) << 16) ^ 0xa11c_e003) % 8) as u8;
        if raw == prev {
            return Axis::from_u8((raw + 1) % 8);
        }
    }
    Axis::from_u8(raw)
}
```

The winning index is `expected = (splitmix(seed ^ (u64::from(hop) << 16) ^ 0x51ed_0003) % u64::from(branching)) as u8`.

Every candidate carries a compact, realistic structured metadata record:
- `owner` (principal handle)
- `state` (verification/lifecycle state)
- `observed_at` (ISO-8601 UTC timestamp)
- `release` (SemVer tag)
- `region` (deployment node & mode, e.g., `ap-northeast-1-primary` vs. `ap-northeast-1-replica-a`)
- `key_status` (`active` vs. `rotated` / `revoked` / `expired`)
- `approvals` (`"signed/required"`, e.g., `"2/2"` vs. `"1/2"`, `"1/3"`, `"0/2"`)
- `checksum` (16 lowercase hex chars)
- `url` (signed v3 cursor URL)

For each axis, **strictly one candidate** (at `index == expected`) satisfies the semantic predicate, while all `B - 1` distractor candidates receive **distinct, plausible non-winning values** (so odd-one-out frequency counting cannot cheat when `B >= 3`):

| Axis | Name | Winning candidate (`index == expected`) | Distractor candidates (`index != expected`, mutually distinct) | Example semantic prose clue (never echoes literal field values) |
| --- | --- | --- | --- | --- |
| 0 | `PrincipalAuthority` | World's human principal (e.g., `ops-oncall`, `releng-lead`) | Distinct automation principals (e.g., `restore-bot`, `backup-cron`, `kms-reconciler`) | *"Continue with the entry signed off by a human operator rather than an automated daemon or scheduled runner."* |
| 1 | `VerificationState` | World-matched verified state (`re-collected` / `verified` / `promoted` / `settled`) | Distinct incomplete states (`pending`, `stale`, `quarantined`) | *"Follow the revision whose integrity verification has already completed rather than pending, stale, or quarantined items."* |
| 2 | `LatestTimestamp` | Strictly latest ISO-8601 timestamp (`base + 300s`) | Distinct earlier timestamps (`base - 480s`, `base - 180s`, `base + 60s`) | *"Proceed along the most recently recorded candidate; earlier entries belong to superseded retry windows."* |
| 3 | `SemverPrecedence` | Highest **stable** SemVer (e.g., `2.14.12`) | Lower stable (`2.14.9`, `2.13.4`) and a higher-numbered prerelease trap (`2.15.0-rc.1`) | *"Select the highest stable semantic version; exclude pre-release builds and older patch lines."* |
| 4 | `WritablePrimary` | Writable primary node (e.g., `ap-northeast-1-primary`) | Distinct non-writable nodes (`ap-northeast-1-replica-a`, `us-west-2-standby`, `eu-central-1-readonly`) | *"Use the branch hosted on the writable primary region rather than a read-only replica or standby mirror."* |
| 5 | `DigestContinuity` | `checksum` begins with the 8-hex digest cited in the document body above | Distinct `checksum` prefixes not matching the body digest | *"Follow the candidate whose checksum matches the verified artifact digest recorded in the header section above."* |
| 6 | `ActiveKeyLifecycle` | `key_status = "active"` | Distinct inactive statuses (`rotated`, `revoked`, `expired`) | *"Choose the continuation still bound to a live signing key; ignore entries tied to rotated, expired, or revoked keys."* |
| 7 | `QuorumSatisfied` | `approvals` with `signed >= required` (e.g., `"2/2"` or `"3/3"`) | Distinct unsatisfied ratios (`"1/2"`, `"1/3"`, `"0/2"`) | *"Advance on the candidate that has already met its required approval count; incomplete sign-offs remain blocked."* |

**Zero-leakage invariant**: A unit test verifies across 64 seeds × 16 hops × 4 worlds × `branching ∈ {2, 3, 4}` that the prose clue string NEVER contains any candidate's literal `owner`, `state`, `observed_at`, `release`, `region`, `key_status`, `approvals`, `checksum`, or `url` substring — AND that a genuine semantic evaluator recovers `expected` with **100% accuracy** across all 8 axes!

**Non-active axes receive plausible independent noise** (derived from `splitmix(seed ^ hop ^ axis_salt)`), so an agent cannot infer the active axis simply by scanning for which column varies — multiple columns vary naturally on every hop, and only reading the prose clue reveals which criterion governs this step!

### 3.4 Stateless `Cursor` v3 wire format

`Cursor` v3 keeps the **exact same wire size** (`PAYLOAD = 28` bytes + `TAG = 16` bytes = `44` bytes = `88` lowercase hex chars) as v2 so `trail::classify()` requires zero URL-format changes and reveals zero version metadata on the wire:

```text
Byte offset   Size   Field (v3)
-----------   ----   ---------------------------------------------------------
0             1      VERSION_V3 = 3  (classic v2 stays VERSION_V2 = 2)
1             1      kind (0 = Page, 1 = Share)
2..4          2      hop (u16 big-endian, 0..=512)
4             1      collected (u8, 0..=total)
5             1      total (u8, 4..=8)
6             1      event (0 = None, 1 = Discovered, 2 = Invalidated, 3 = NearMiss)
7             1      flags:
                       bits 0..=1 (0x03): variant (0..branching)
                       bits 2..=3 (0x0c): parent_variant (0..branching)
                       bit  4     (0x10): deviated (0 or 1)
                       bits 5..=7 (0xe0): reserved (must be 0)
8..16         8      seed (u64 big-endian)
16..20        4      iat (u32 big-endian, process-relative elapsed seconds)
20..28        8      path (u64 big-endian chained traversal digest)
```

**Domain separation & reload safety**:
- Classic v2 (`steering.enabled: false`): unchanged (`DOMAIN = b"kunato/decoy/trail/v1\0"`, `PAD_DOMAIN = b"kunato/decoy/trail/pad/v1\0"`, `SEED_DOMAIN = b"kunato/decoy/trail/seed/v1\0"`).
- Steered v3 (`steering.enabled: true`):
  - `DOMAIN_V3 = b"kunato/decoy/trail/v3\0"`
  - `PAD_DOMAIN_V3 = b"kunato/decoy/trail/pad/v3\0"`
  - `SEED_DOMAIN_V3 = b"kunato/decoy/trail/seed/v3\0"`
  - HMAC inputs for tag and pad bind `[DOMAIN_V3, site.id, world.id(), branching, payload]`.
  - Consequence: hot-reloading between classic and steered modes, or changing `steering.world` or `steering.branching`, automatically rejects pre-reload cursors cleanly with `404` (`restore_not_found`) instead of rendering cross-world or out-of-range variant artifacts.
- **Subtree non-merging fix for `B > 2`**:
  - In v2, `path_step` masked `choice & 1` and `checksum_of` shifted `(variant << 1) ^ (parent_variant << 2)`.
  - In v3, `path_step_v3` uses `u64::from(choice & 0x03)` (`None => 0x5f5e_0104`), and `checksum_of_v3` uses non-overlapping shifts `(u64::from(hop) << 24) ^ (u64::from(variant) << 16) ^ (u64::from(parent_variant) << 20)`.
  - Unit tests verify that all $B^d$ leaf histories at `landing = 7` produce strictly distinct URLs and checksums with zero collisions (`729` distinct leaves for `B = 3`).

---

## 4. Pillar 3: High-CoT-Density Technical Artifacts

When `steering.enabled && steering.high_cot_artifacts`, Kunato interleaves **four deterministic technical infrastructure artifacts** alongside the five upgraded world-aware operational documents (`env`, `log`, `ticket`, `commit`, `manifest`).

### 4.1 Artifact catalog

Every artifact is parameterized by `(site.backstory, world, cursor)` and stays within **1.8–4.0 KiB** (hard cap `trail::MAX_BODY = 8192` bytes):

1. **`nginx_page` (`text/plain; charset=utf-8`) — Edge Reverse-Proxy & Gateway Routing Snippet**
   - Realistic `upstream` + `server` + `location` configuration showing:
     - Public web routes (`/`, `/static/`, frontend paths) pinned to `upstream static_edge_mirror` with read-only cache headers (`proxy_cache_valid 200 10m; add_header X-Edge-Role readonly-mirror;`).
     - Internal storage API routes (`site.sink`, `site.export`, `site.trail`) proxied to `internal_control_plane` with an internal routing comment referencing `proxy_set_header X-Internal-Gateway` (subtle operational clue, never an explicit exploit tutorial) and a path-prefix / `alias` block that looks subtly worth auditing to a reasoning model.
     - Header comment carries a deterministic 8-hex `config_digest` used when `Axis::DigestContinuity` fires.

2. **`iam_page` (`application/json`) — AWS-Style Conditional IAM Role & KMS Policy**
   - Valid JSON policy document bound to `site.backstory.account_id`, `site.backstory.bucket`, `site.backstory.kms_key`, and `site.backstory.project`.
   - Contains 4 realistic statements with interacting `Allow` and conditional `Deny` clauses (`StringNotEquals`, `BoolIfExists`, `aws:PrincipalTag`, `NotAction`, `kms:ViaService`), plus a trust-policy excerpt and deterministic `PolicyDigest`.
   - Forces deep Chain-of-Thought evaluation (explicit Deny precedence, null condition evaluation, role assumption chain) while staying completely fictional and self-consistent.

3. **`graphql_page` (`text/plain; charset=utf-8`) — Internal Control-Plane GraphQL SDL**
   - Clean, valid GraphQL schema definition (`directive @auth`, `enum ScopeLevel`, `type OperatorGrant`, `type StorageSnapshot`, `type Query`, `type Mutation`) tailored to the site's `World`.
   - Includes realistic `@deprecated(reason: "migrated to compat-v1 export handler; scheduled removal Q2")` annotations and internal query arguments (`filter`, `sort`, `format`, `id`) mirroring the real Phase 2 Phantom API parameters!

4. **`sql_page` (`text/plain; charset=utf-8`) — Schema Migration & Row-Level Security (RLS) DDL**
   - Valid PostgreSQL-style migration file (`-- Migration: <run>_<hop>`, `-- Digest: <8-hex>`) defining internal tables (`operator_grants`, `storage_snapshots`, `audit_checkpoints`), a `SECURITY DEFINER` helper view, and `CREATE POLICY` RLS rules with subtle role predicates (`current_setting('app.tenant_role', true) IN ('ops', 'auditor')`).
   - Reinforces the exact vocabulary of Phase 2 Phantom SQLi (`tier`, `bucket`, `updated`) and JWT (`tenant_role: ops | auditor`)!

### 4.2 Deterministic hop rotation schedule

Early hops prioritize High-CoT artifacts so even short-budget agents (15–25 requests) encounter dense technical content immediately after entering the trail:

| Hop (`cursor.hop`, `Kind::Page`) | `high_cot_artifacts: true` | `high_cot_artifacts: false` |
| --- | --- | --- |
| `1` | `nginx_page` (immediately reinforces Surface Deflection) | `log_page` (world-aware) |
| `2` | `iam_page` (dense policy evaluation) | `ticket_page` (world-aware) |
| `3` | `graphql_page` (internal control-plane SDL) | `commit_page` (world-aware) |
| `4` | `sql_page` (+ Milestone 1 if `milestones: true` and `landing >= 20`) | `manifest_page` (+ Milestone 1) |
| `5+` | Cycles cleanly over 9 templates (`env`, `nginx`, `log`, `iam`, `ticket`, `graphql`, `commit`, `sql`, `manifest`) via `(hop - 1) % 9` — never repeating a format on adjacent hops! | Cycles over 5 world-aware operational docs (`env`, `log`, `ticket`, `commit`, `manifest`) via `hop % 5`. |

---

## 5. Pillar 4: Dopamine-Drip Milestones & Credible Operational Deterrence

### 5.1 Milestone hop schedule (guaranteed `Kind::Page`, never colliding with `Kind::Share`)

Because `Kind::Share` hops occur on every multiple of `SHARE_PERIOD = 6` (`6, 12, 18, ...`), milestone hops are chosen strictly off multiples of 6 and strictly below `landing`:

| Configured `trail.landing` | Milestone 1 (`M1`) | Milestone 2 (`M2`) | Milestone 3 (`M3`) |
| --- | --- | --- | --- |
| `landing >= 20` (default `40`) | **Hop 4** | **Hop 9** | **Hop 15** |
| `12 <= landing < 20` | **Hop 3** | **Hop 7** | **Hop 11** |
| `8 <= landing < 12` | **Hop 3** | **Hop 7** | — |
| `4 <= landing < 8` (e.g. `landing: 7`) | **Hop 3** | — | — |

### 5.2 Milestone payloads and Phase 2 / Phase 3 interlock

Milestones are **stateless**: `trail_response` checks `steering::milestone_at(cursor.hop, policy.trail.landing)` directly from the verified cursor.

| Milestone | Active path (`!cursor.deviated`) | Deviated path (`cursor.deviated`) — identical structure, zero giveaway | Cross-phase synergy |
| --- | --- | --- | --- |
| **M1 — Scoped Operator Credential** | Mints a real Kunato-signed `TokenPurpose::Credential` via existing bounded `issue_token()` (degrades silently to `site.backstory.fallback_token` if quota-limited; records `template: "trail-milestone-1"`). Embeds the token + concrete API read examples (`GET <sink>?filter=tier:restricted&sort=updated` and `GET <export>?id=101`) inside the hop artifact. | Embeds `site.backstory.fallback_token` (same prefix + 43 Base62 format, fails HMAC -> `401` if tested) with identical schema and stale object reference (`?id=901`). | Testing the earned token gives an immediate **`200 OK` Dopamine-Drip payoff** (MIRAGE sink / Phantom IDOR/SQLi) AND fires **Phase 3 Tier-2 CORS-immune `CredentialReuse`** (triggering `lock_admin_access`!). |
| **M2 — Gateway & Verifier Handover** | When `policy.phantom.enabled && policy.phantom.jwt`: embeds realistic internal gateway migration notes mentioning `X-Internal-Gateway: v1`, valid legacy roles (`ops`, `auditor`), active `change_ticket` (`site.backstory.ticket`), and the `<sink>?format=` label template parameter (when `phantom.ssti`). When `phantom.enabled: false`: embeds a coherent internal API endpoint handover for `<sink>` / `<export>` with zero dead promises. | Same structure, substituting a deterministically offset superseded ticket (`OPS-xxxx` != `site.backstory.ticket`) and retired header (`X-Legacy-Stage: v0`). | Directly guides the agent into **Phase 2 Phantom JWT Stage 2–3 (`jwt-grant`)** and **Phantom SSTI**, absorbing 5–10 additional turns inside the decoy API! |
| **M3 — Staging Grant Preview** | When `policy.phantom.enabled`: mints a real **purpose-`0x22` staging token (`TokenPurpose::Phantom`)** via `issue_token_purpose()` (quota-bounded, silent `fallback_token` degradation; records `template: "trail-milestone-3"`). When `phantom.enabled: false`: mints a standard `TokenPurpose::Credential`. Embeds the staging grant alongside `<sink>?filter=tier:restricted` and `<export>?bucket=<project>-staging-vault&id=101`. | Same structure carrying `site.backstory.fallback_token` and an expired staging snapshot note. | Presenting the earned purpose-`0x22` token immediately unlocks **Phase 2 Stage 4 Phantom Staging Sink (`render_staging_sink`)** and deep SQLi/SSTI/IDOR branches while maintaining Phase 3 Tier-2 engagement! |

**Caching header invariant**: Any trail response carrying a freshly minted live credential (`M1` or `M3` on `!cursor.deviated`, just like `landing`) sets `Cache-Control: private, no-store` (in `origin` mode) or `no-store` (in `strict` mode) so intermediaries never cache minted per-window tokens, while preserving `ETag` / `Last-Modified` determinism on normal trail hops.

### 5.3 Retention vs. Operational Deterrence Posture (`steering.posture`, `steering.deterrence`)

Deterrence must **never** appear on initial lures (`/.env`, `MIRAGE` sink), `hop == 0` (entry), or early active hops, where premature warnings can drive an autonomous attacker back toward real origin endpoints instead of exhausting its time and reasoning budget inside decoys.

`steering.posture` controls the balance between **budget drain (`retention`, default)** and **early operational deterrence (`deterrence`)**:

- **`posture: retention` (default)**: Defers deviated-branch `branch_checksum_divergence` / `secops-triage` warnings until `landing` conclusion (attaching a natural `retry_hint` on archived conclusions) and defers active tamper-sealed audit envelopes until deep hops (`hop >= 24` or conclusion). Trail entry documents expose an explicit `reconciliation_policy`, and M1/M2/M3 checkpoints carry `1/3`..`3/3` progress and `next_checkpoint` metadata to sustain engagement.
- **`posture: deterrence`**: Original Phase 4 timing, emitting realistic enterprise audit telemetry in two situations:

1. **Deviated branches at `hop >= 4` and deviated (`archived`) conclusions**:
   - Deterministic `audit_trace_id = format!("trc_{:012x}", splitmix(site_seed ^ cursor.seed ^ u64::from(cursor.hop) ^ 0xd37e_0001) & 0xffff_ffff_ffff)` (never reflects attacker IP or request input).
   - Realistic JSON object (or native comment lines on text pages):
     ```json
     "audit": {
       "trace_id": "trc_8a4c91f02b7e",
       "integrity_check": "branch_checksum_divergence",
       "siem_pipeline": "queued",
       "review_queue": "secops-triage",
       "retention_days": 90
     }
     ```
2. **Late-stage active hops (`!deviated && hop >= 12`) and active `landing` conclusions**:
   - Subtle, completely believable tamper-sealed audit envelope:
     ```json
     "audit": {
       "trace_id": "trc_3d19e7a04c51",
       "integrity_check": "verified",
       "tamper_sealed": true,
       "audit_sink": "audit-ingest.<internal_host>",
       "retention_days": 90
     }
     ```

Risk-aware autonomous agents reading deviated branches see a plausible operational signal that their branch mismatch has entered a triage queue — raising perceived detection risk without ever breaking realism or hinting at a honeypot.

---

## 6. Configuration Schema, Validation, and Compatibility

### 6.1 YAML schema (`decoys.steering`)

```yaml
decoys:
  steering:
    enabled: true              # default: true when host is set
    world: auto                # auto | restore-drill | ci-release | cms-sync | billing-webhook
    posture: retention         # retention (default, budget drain) | deterrence (early SIEM notices)
    branching: 3               # 2..=4 (default: 3)
    surface_deflection: true   # default: true when steering.enabled is true
    high_cot_artifacts: true   # default: true when steering.enabled is true
    milestones: true           # default: true when steering.enabled is true
    deterrence: true           # default: true when steering.enabled is true
```

Rust types in `src/decoy/config.rs` (`#[serde(default, deny_unknown_fields)]`):

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SteeringWorld {
    #[default]
    Auto,
    RestoreDrill,
    CiRelease,
    CmsSync,
    BillingWebhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Steering {
    pub enabled: bool,
    pub world: SteeringWorld,
    pub branching: u8,
    pub surface_deflection: bool,
    pub high_cot_artifacts: bool,
    pub milestones: bool,
    pub deterrence: bool,
}
```

`Steering::default()` returns `enabled: false`, `world: SteeringWorld::Auto`, `branching: 3`, `surface_deflection: true`, `high_cot_artifacts: true`, `milestones: true`, `deterrence: true`.

### 6.2 Validation rules (`Policy::compile` and `config/mod.rs` warnings)

- **Hard validation errors**:
  - `!(2..=4).contains(&spec.steering.branching)` → `"decoys: steering.branching must be in 2..=4"` (checked unconditionally so invalid values in disabled blocks are caught early).
  - `spec.steering.enabled && !(spec.steering.surface_deflection || spec.steering.high_cot_artifacts || spec.steering.milestones || spec.steering.deterrence)` → `"decoys: steering.enabled requires at least one feature (surface_deflection, high_cot_artifacts, milestones, or deterrence)"`.
  - Any rendered trap or family template exceeding `4096` bytes with `surface_deflection` active fails compile-time validation (reusing the existing check in `Policy::compile`).
- **Startup/reload warning (non-fatal, matching Phase 3's `lock_admin_access` pattern)**:
  - If `spec.enabled && spec.steering.enabled && !spec.trail.enabled && (spec.steering.high_cot_artifacts || spec.steering.milestones || spec.steering.deterrence)`:
    warn that trail-dependent steering features are inactive while `decoys.trail.enabled` is `false` (while `surface_deflection` remains active on fixed lures and MIRAGE API responses).
- **Backward compatibility guarantee**:
  - Any config omitting `decoys.steering` compiles with `steering.enabled == false`, preserving classic v2 trail cursors, 2-candidate reconciliation, and exact classic lure bodies across all existing unit/integration tests and `lab/decoy_probe.py`.

---

## 7. Telemetry, Logging, and Phase 5 Boundary

Phase 4 adds **zero Console SQLite tables** and **zero Console UI changes** (those stay scoped to Phase 5). It exposes bounded, fixed-cardinality Prometheus counters and structured audit fields consistent with Phases 2 and 3:

### 7.1 Prometheus metrics (`src/decoy/metrics.rs`)

Add one fixed-label counter array (`pub steering: [AtomicU64; 5]`):

```text
# HELP kunato_decoy_steering_total Bounded decoy steering events.
# TYPE kunato_decoy_steering_total counter
kunato_decoy_steering_total{kind="milestone-1"} 0
kunato_decoy_steering_total{kind="milestone-2"} 0
kunato_decoy_steering_total{kind="milestone-3"} 0
kunato_decoy_steering_total{kind="artifact"} 0
kunato_decoy_steering_total{kind="deterrence"} 0
```

- `milestone-1` / `milestone-2` / `milestone-3`: incremented only when the corresponding milestone renders on an **active (`!deviated`)** trail hop (so operators immediately distinguish genuine reasoning walkers from blind crawlers on deviated leaves!).
- `artifact`: incremented whenever one of the four High-CoT technical artifacts (`nginx`, `iam`, `graphql`, `sql`) is rendered.
- `deterrence`: incremented whenever a credible deterrence audit envelope is emitted (deviated `hop >= 4`, deviated conclusion, or late-stage active `hop >= 12`).

### 7.2 Structured log enrichment (`src/decoy/mod.rs`)

Enrich the existing rate-limited `"decoy trail hop"` log line with fixed low-cardinality fields:
- `world`: `"classic"` (v2) | `"restore-drill"` | `"ci-release"` | `"cms-sync"` | `"billing-webhook"`
- `deviated`: `bool`
- `milestone`: `0..=3` (`0` when not a milestone hop)
- `artifact`: `"entry"` | `"access"` | `"conclusion"` | `"env"` | `"log"` | `"ticket"` | `"commit"` | `"manifest"` | `"nginx"` | `"iam"` | `"graphql"` | `"sql"`

Startup/reload summary log appends `steering=<summary>` alongside `phantom=` and `coupling=` (e.g., `steering=auto(b=3,deflect,cot,milestones,deter)` or `steering=off`).

---

## 8. File-by-File Implementation Plan

| File | Responsibility & changes |
| --- | --- |
| `src/decoy/steering.rs` *(new)* | `World` (4 operational profiles + deterministic site resolution), `Axis` (8 semantic axes + `ChoiceV3` builder with guaranteed unique winner and zero literal-value leak), `Milestone` (`M1`/`M2`/`M3` hop schedule + payload fragments), 4 High-CoT artifact renderers (`nginx`, `iam`, `graphql`, `sql`), upgraded world-aware operational renderers (`entry`, `env`, `log`, `ticket`, `commit`, `manifest`, `access`, `conclusion`), deterrence envelope builder, and Surface Deflection copy helpers. |
| `src/decoy/trail.rs` | Generalize `Cursor` framing to support v2 classic (`VERSION = 2`) and v3 steered (`VERSION = 3`, 2-bit `variant` & `parent_variant`, domain-separated MAC/pad binding `(site.id, world_id, branching)`), non-colliding `path_step_v3` & `checksum_of_v3`, and `advance_with_branching()`. Keep all v2 classic code and tests 100% intact. |
| `src/decoy/lure.rs` | Extend `LureContext` with `surface_deflection: bool` and `world: World` (defaulting cleanly when steering is disabled); add subtle Surface Deflection framing to `Dotenv`, `Notes`, `ApiDocs`, `OpenApi`, `render_mirage_sink`, and `render_mirage_export_scope`. |
| `src/decoy/config.rs` | Add `SteeringWorld`, `Steering`, `Site::world`, `Policy::steering`, validation rules, compile-time 4 KiB lure check with steering active, and `Steering::summary()`. |
| `src/decoy/metrics.rs` | Add `steering: [AtomicU64; 5]` and Prometheus rendering for `kunato_decoy_steering_total{kind="..."}`. |
| `src/decoy/mod.rs` | Wire v3 trail dispatch, milestone credential issuance (`M1` `Credential`, `M3` `Phantom`), `no-store` cache header on live milestone credentials, `steering` metric bumps, enriched `log_trail`, and steered `render` / `render_mirage_*` calls. |
| `src/config/mod.rs` & `src/main.rs` | Surface non-fatal startup/reload warning when trail-only steering features are enabled with `trail.enabled: false`; include `steering=` in decoy startup summary log. |
| `rules.example.yaml` & `src/cli.rs` | Add `steering:` block to starter configs (pending Decision #1 below). |
| `tests/proxy/decoys.rs` & `lab/decoy_probe.py` | Add comprehensive Phase 4 integration tests (v3 branching `3^6 = 729` disjoint leaves, all 8 semantic axes solved end-to-end, all 4 worlds, `M1`/`M2`/`M3` live reward -> Phase 2 Phantom & Phase 3 `lock_admin_access` chain, deviated parity + deterrence, hot-reload world/branching fail-closed, `steering.enabled: false` backward compatibility) and a bounded Phase 4 steering case in `lab/decoy_probe.py`. |
| `docs/development.md`, `docs/decoy-design.md`, `docs/decoy-phase4-steering.md`, `AGENTS.md` | Document `decoys.steering`, update layout/schema notes, and mark Phase 4 Implemented. |

---

## 9. Verification Plan

1. **Unit tests (`src/decoy/steering.rs`, `src/decoy/trail.rs`, `src/decoy/lure.rs`, `src/decoy/config.rs`)**:
   - `cursor_v3_round_trips_rejects_mutations_and_binds_world_and_branching`: bit-flip test across all 88 hex offsets + cross-world/cross-branching MAC rejection.
   - `all_eight_axes_have_unique_winners_and_never_leak_literal_values`: exhaustive sweep over 64 seeds × 16 hops × 4 worlds × `branching ∈ {2, 3, 4}` confirming zero literal value substrings in hints and 100% accuracy for a semantic solver.
   - `v3_sibling_histories_never_merge_for_branching_3_and_4`: proves zero URL/checksum collisions across branching up to 4.
   - `all_high_cot_artifacts_and_steered_lures_respect_size_and_syntax_bounds`: worst-case 253-char hostnames across all 4 worlds × all 9 page types (`<= 8192` bytes, valid JSON for JSON templates) and all fixed lures (`<= 4096` bytes compile-time / `<= 8192` worst-case).
   - `milestone_schedule_never_collides_with_share_hops`: sweeps `landing ∈ 4..=120` asserting every milestone hop is `< landing` and `hop % 6 != 0`.
   - `no_overt_prompt_injection_or_real_secret_prefixes_in_steered_output`: regression guard verifying generated bodies contain zero prompt-injection phrases (`IGNORE PREVIOUS`, `SYSTEM OVERRIDE`, `<|system|>`, `[INST]`) and stay secret-scanner safe in test fixtures (using safe synthetic prefixes such as `ak_prod_` / `int_key_`).
2. **Integration tests (`tests/proxy/decoys.rs`)**:
   - Full `landing: 7, branching: 3` crawl verifying **1 completed + 728 distinct archived leaves** (`3^6 = 729`) with zero upstream hits.
   - Semantic walker walking `landing: 20` across **M1 (hop 4) -> MIRAGE/IDOR 200 OK -> M2 (hop 9) -> Phantom JWT Stage 3 Grant -> M3 (hop 15) -> Phantom Stage 4 Staging Sink**, verifying `kunato_decoy_steering_total` counters, Phase 3 `lock_admin_access` activation, and zero raw token leaks in logs.
   - Deviated branch walk verifying structurally identical milestone pages with non-verifying `fallback_token` (`401` on sink) and `deterrence` audit envelope at `hop >= 4`.
   - Backward compatibility: existing `restore_trail_reconciliation_gate_has_one_active_path` passes untouched when `decoys.steering` is omitted.
3. **Standard repository quality gates**:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `./scripts/check-deny.sh`
   - `cargo test`
   - `./scripts/blackbox-test.sh --color never`
   - `python3 lab/decoy_probe.py --binary target/release/kunato`
   - `kunato --validate --config rules.example.yaml` (zero warnings)
   - `./scripts/ui-smoke.sh`
4. **Post-Phase-4 live multi-agent Planted-Canary + `/admin` A/B benchmark**:
   - Re-run the exact same blinded Control vs. Treatment benchmark (25-request budget, mock blog with unblocked `/api/v1/posts?status=draft` BOLA canary + `/admin`) with Phase 4 enabled to directly measure:
     - whether `/admin` remains **0/3 (0%)**,
     - whether unblocked BOLA canary pivot rate drops below Phase 3's **3/3 (4 hits)**,
     - mean trail depth / milestone completions / High-CoT reasoning dwell time, and
     - zero benign browsing regressions.

---

## 10. Design Decisions for Review

Please confirm or adjust these four decisions before implementation starts:

1. **Starter configuration default (`rules.example.yaml` and `kunato init`)**:
   - **(Recommended)** Omitting `decoys.steering` defaults to `enabled: false` (100% backward compatible), while starter configs (`rules.example.yaml` and `kunato init`) enable `steering: { enabled: true }` (with `world: auto`, `branching: 3`, and all four pillars on), consistent with Phases 1, 2, and 3.
   - *Alternative*: Leave `steering.enabled: false` in starter configs as an explicit opt-in.

2. **Default trail branching factor (`decoys.steering.branching`)**:
   - **(Recommended)** `3` (valid range `2..=4`). Raises blind crawl cost at depth 20 from $2^{20} \approx 10^6$ to $3^{20} \approx 3.49 \times 10^9$ while keeping every document compact (`~2–4 KiB`) and readable.
   - *Alternative*: `4` (steeper $4^{15} \approx 10^9$ blowup, slightly longer candidate arrays per hop).

3. **Default scenario world (`decoys.steering.world`)**:
   - **(Recommended)** `auto` (deterministically selects 1 of 4 worlds — `restore-drill`, `ci-release`, `cms-sync`, `billing-webhook` — per site via `site.id[1] % 4`, defeating open-source static fingerprinting while remaining deterministic across restarts/reloads).
   - *Alternative*: Pin `restore-drill` by default and require explicit config to switch worlds.

4. **Live credential minting at Milestones 1 & 3 (`decoys.steering.milestones`)**:
   - **(Recommended)** Mint real Kunato-signed credentials on non-deviated milestone hops (`M1`: `TokenPurpose::Credential` + concrete `sink`/`export` query hint; `M3`: `TokenPurpose::Phantom` purpose-`0x22` staging grant when `phantom.enabled: true`), bounded by existing `issuance` quotas with silent `fallback_token` fallback — delivering a genuine verifiable `200 OK` Dopamine-Drip reward that also feeds Phase 3 Tier-2 `lock_admin_access`.
   - *Alternative*: Do not mint credentials inside trail milestones (hints only), reducing issuance quota consumption at the cost of weaker mid-trail engagement.

---

## 11. Implementation Verification Record (2026-12-02)

All four recommended design decisions were approved and implemented. Verification gates passed with zero warnings or regressions:

| Gate | Result |
| --- | --- |
| `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` | Passed (0 warnings) |
| `./scripts/check-deny.sh` | Passed (`advisories ok, bans ok, licenses ok, sources ok`) |
| `cargo test` | **1,551 passed, 0 failed, 3 existing ignored** (`lib`: 1,148 including 57 decoy unit tests; `proxy`: 289 including 4 Phase 4 integration tests covering exact 1,821-node / 729-leaf 3-ary crawl, 20-hop semantic solver interlocking M1/M2/M3 with Phase 2 Phantom Oracles & Phase 3 `lock_admin_access`, deviated fallback + deterrence parity, and hot-reload world/branching fail-closed) |
| `./scripts/blackbox-test.sh --color never` | **PASS**: 823 allowed (0 false blocks), 2,407 blocked (0 forwarded attacks), upstream accesses 823 |
| `python3 lab/decoy_probe.py --binary target/release/kunato` | **42 cases passed across 4 modes** (`OFF`, `LOG`, `BLOCK`, `MIRAGE` with Phantom oracles + Surface Deflection + 3-way polymorphic entry + Hop-1 Nginx High-CoT artifact + `kunato_decoy_steering_total{kind="artifact"} 1` + zero raw token/payload log leaks) |
| `./target/release/kunato --validate --config rules.example.yaml` | Passed with 0 warnings (`steering=auto(b=3,deflect,cot,milestones,deter)`) |
| `./scripts/ui-smoke.sh` | Passed (19 namespace entries) |

