# Security audit remediation plan

This document holds the remediation plan for every security audit of this
repository. Each audit is one top-level section with its own scope, priority
matrix, phases, verification gate and implementation status.

- **First audit (2026-10-23, commit `9d91a45`)** — 11 findings, 8 leads. Its
  section follows this introduction and is complete.
- **Second audit (2026-11-14, commit `9cc7109`)** — 16 findings, 3 leads, and one
  workflow-ordering defect. Its section is appended after the first audit and
  starts at "Second audit: 2026-11-14".
- **Third audit (2026-12-06, commit `0b95043`, `v0.32.2`)** — deep scoped audit of
  the diff from the second-audit baseline: 0 confirmed findings, 51
  needs-validation leads, 2 rejected records, and 207 hardening notes. Its
  section is appended after the second audit and starts at "Third-audit scope
  and policy". A local validation wave later reproduced 17 of the 51 leads
  (see "Third-audit validation results").

This document is the working record: each item lists the source
boundary, the intended fix, the regression test, and the acceptance criteria.

## First audit (2026-10-23): scope and policy

1. Add a regression test first: it must fail on the old behavior and pass after
   the fix.
2. Keep changes minimal and preserve the design invariants: fail closed, never
   panic while handling a request, bound every resource, and never weaken
   configuration reload safety.
3. Separate engine/proxy fixes (a binary release) from CI and signing fixes
   (effective on merge).
4. Correct `docs/attack-coverage.md` wherever a claim is stronger than the
   behavior the audit observed.
5. Do not treat the needs-validation leads as confirmed vulnerabilities. Apply
   cheap defensive fixes and leave the deployment-specific proof to the owner.

## Priority matrix

| ID | Severity | Area | Size | Delivery |
|---|---|---|---|---|
| F-03 | high | Quadratic JWT body scan | M | next release |
| F-02 | high | HTTP/3 request tasks retained after connection close | M | next release |
| F-04 | high | Root rules update follows a swapped symlink in `chown` | S/M | next release |
| F-05 | high | SSRF single-slash and backslash URL spellings | M | next release |
| F-07 | medium | JWT body tokens with encoded separators | S | next release |
| F-09 | medium | Redirect policy misses PHP-normalized names | S | next release |
| F-06 | medium | GraphQL-over-WebSocket envelopes bypass limits | M | next release |
| F-11 | medium | ZIP zero-entry EOCD hides local entries | S | next release |
| F-01 | high | Daily-CVE signing handoff can publish an ALLOW bypass | L | workflow |
| F-08 | medium | Daily-CVE job commits every workspace change | M | workflow |
| F-10 | medium | Release build jobs expose a write-scoped token | S | workflow |

## Phase 1: availability and privilege escalation

### F-03: linear JWT body scan

- Surface: `src/jwt.rs` (`check_text`).
- Change: split each decoded form once on the existing terminator set, count
  dots once per run, and only call `check_token` when the suffix has exactly two
  or four dots. Reject an oversized JWT-shaped suffix before scanning its tail.
  Do not use `spawn_blocking` or an async timeout as the fix; a synchronous loop
  cannot be interrupted, so the scan itself must be linear.
- Tests: a repeated-`eyJ` body with one dot returns no violation within a
  generous bound; a disallowed token embedded after a long `eyJ` run is still
  rejected; three- and five-part tokens still work; oversized tokens still fail
  closed.
- Acceptance: one 8 MiB request is bounded by a single pass over the body and
  the existing JWT decisions are unchanged.

### F-02: HTTP/3 request lifecycle

- Surface: `src/proxy/http3.rs` (`serve_h3`, `send_response`).
- Change: abort and reap request tasks when the QUIC connection ends (peer
  close, error, or idle watchdog). Allow a bounded drain for a local shutdown.
  Put an idle deadline on `body.frame()`; on expiry stop the stream with
  `H3_REQUEST_CANCELLED`. Keep `ConnectionGuard` owned by the connection task
  so it drops when the connection ends.
- Tests: a mock upstream sends response headers and then stalls; the client
  reads the headers and closes the QUIC connection; a second client is admitted
  under `max_connections: 1` within a short bound.
- Acceptance: a stalled upstream body cannot retain the process-wide or
  per-source connection budget after the client is gone.

### F-04: descriptor-based ownership

- Surface: `src/rules_update.rs` (`write_atomic`, `target_attributes`,
  `set_owner`).
- Change: keep the created file open and use `fchown` on its descriptor before
  the rename. Read replacement attributes with `symlink_metadata` and treat a
  symlink as an unknown file. After the rename, verify the installed path is a
  regular file with the same device and inode as the open descriptor; otherwise
  remove it and fail.
- Tests: mode preservation still works; a symlink at the rules path is replaced
  by a regular file; a swapped temporary name cannot change the target's owner;
  `target_attributes` returns safe defaults for a symlink.
- Acceptance: no path-based `chown` remains in the atomic writer and a root
  update cannot transfer ownership of an attacker-chosen target.

## Phase 2: inspection bypasses

### F-05 and F-09: URL and parameter normalization

- Surface: `src/hardening.rs`.
- Change: share one URL normalizer between the SSRF and redirect paths. Remove
  tabs, CR, and LF, map `\` to `/`, and accept a special scheme (`http`,
  `https`, `ws`, `wss`, `ftp`, `file`) followed by zero, one, or two slashes.
  Restrict the no-slash form to special schemes to avoid treating every
  `word:value` text as a URL. Normalize redirect parameter names with
  `form_value` and `php_parameter_name` before comparison.
- Tests: `http:/internal`, `http:\internal`, `http:internal`, and the header
  spelling are rejected; a benign `note:metadata.internal` is not. Redirect
  names with dots, spaces, plus signs, and encoded dots are rejected in query
  and form bodies; the exact name and an unrelated parameter still work.
- Acceptance: alternate spellings cannot reach a configured internal host or
  bypass the redirect allowlist.

### F-07: JWT body decoding

- Surface: `src/jwt.rs`.
- Change: remove the literal-dot body prefilter and inspect the raw body plus
  `decoding::decoded_body_forms`. That applies form percent decoding and JSON
  string unescaping before token extraction.
- Tests: `%2E` and `\u002E` tokens are rejected, including a body with an
  unrelated literal dot; the allowed algorithm controls still pass.
- Acceptance: every representation the origin can decode is inspected, with no
  CPU regression once F-03 is in place.

### F-06: GraphQL-over-WebSocket envelopes

- Surface: `src/graphql.rs` (`QueryDocuments`), `src/proxy/websocket.rs`.
- Change: collect `payload.query` for `start` and `subscribe` messages, keep
  non-operation messages tolerant, and return `Violation::Uninspectable` when
  an operation-bearing envelope has no extractable document. The WebSocket pump
  closes the tunnel with `1008` on any violation.
- Tests: introspection and deep queries in both envelope dialects are rejected;
  an `operation` without a document is uninspectable; `connection_init` passes;
  a `/graphql` tunnel receives a close frame before the upstream sees the frame.
- Acceptance: the GraphQL limits apply to tunneled operations unless the
  upstream does not support the protocol at all.

### F-11: ZIP zero-entry EOCD

- Surface: `src/upload.rs` (`zip_expansion`).
- Change: when the EOCD declares zero entries, scan the archive body for a local
  file header and reject the archive as malformed if one exists. A genuinely
  empty archive still passes.
- Tests: a deflate entry hidden behind a zero-count EOCD is rejected with 400;
  an empty archive passes; the existing hybrid, listed-entry, trailing-byte, and
  ZIP64 tests keep passing.
- Acceptance: an archive detected by a valid EOCD cannot hide local entries
  from the expansion budget.

## Phase 3: CI and signing

### F-10: release workflow token scope

- Change: workflow-level `contents: read`; grant `contents: write` only to the
  release job; set `persist-credentials: false` on build checkouts; pin actions
  to full commit SHAs.
- Tests: actionlint and a fork tag run; a build step cannot push and the
  checkout credential is absent.
- Acceptance: only the publishing job has write authority.

### F-08: scoped daily-CVE commit

- Change: split the workflow into a read-only verification job and a signing
  job that runs no build code. Stage only the rule artifact and corpus paths,
  fail on any other tracked or untracked change, and reject deletions in
  `blocked.txt` and `allowed.txt`.
- Tests: on a fork, a build-written file outside the allowlist fails the commit;
  a legitimate run commits only the expected files.
- Acceptance: build code cannot inherit the rule artifact's push authority.

### F-01: signing oracle

- Change: run the black-box gate against the exact `dist/rules.yaml` that is
  signed (`rules_file` layout), add a deterministic ALLOW policy gate before
  minisign, and enforce an append-only corpus. The policy gate permits only
  reviewed ALLOW actions, requires `trusted-sources` to stay disabled, and
  rejects every rule-level ALLOW. Sign only after the gates pass.
- Tests: an enabled ALLOW fixture fails the gate; a deleted corpus line fails;
  the shipped set passes; the black-box test uses the exact published file.
- Acceptance: an injected ALLOW cannot be signed and the tested bytes are the
  signed bytes (apart from a documented, narrow test-only neutralization).

## Phase 4: needs-validation leads

These are not confirmed vulnerabilities. Apply the defensive fix and leave the
deployment-specific proof to the owner.

| ID | Action |
|---|---|
| N-01 | Reject `CONNECT` with a body at head validation. Reverse proxying does not implement tunnels. |
| N-02 | Remove a client `X-Forwarded-Host` like the other legacy identity headers and insert only a canonical value. |
| N-03 | Reject data-plane `X-Forwarded-*` markers on the admin listener, require a Host, warn when the upstream overlaps `admin.listen`, and render the admin block in `kunato init`. |
| N-04 | Reduce the speculative decoy scratch reservation and add the deterministic reservation test. |
| N-05 | Disable QUIC active migration by default, or re-resolve the client identity per request. Document the trade-off. |
| N-06 | Normalize PHP upload-progress field names with the same helper as the duplicate and redirect checks. |
| N-07 | Use `--locked` in CI and release checks and gate the post-bump `Cargo.lock` diff. |
| N-08 | Create starter rules with `create_new`/no-follow semantics and replace the shell redirect with an atomic write from a root-owned directory. |

## Phase 5: hardening backlog

These items are defense-in-depth rather than confirmed exploitable findings.
They are implemented in the same change because they close gaps the audit
recorded under `hunter_hardening`.

- Deny yanked releases, add the `aarch64-unknown-linux-musl` target, and
  allowlist every reviewed build-script crate in `deny.toml`.
- Add a total HTTP/3 response deadline in addition to the idle deadline, so an
  origin that drips frames just inside the idle interval cannot hold a request
  task and its connection slot indefinitely.
- Strip terminal control and escape sequences from admin-client output before
  printing it, and cap a single journal line before parsing it.
- Key the inspection budget with `protection::tracking_key` so the per-source
  dimension matches limits, bans, and allowlists, including IPv6 aggregation.
- Require a start anchor on `content_routes[].path` so an unanchored pattern
  cannot exempt a different subtree.
- Apply the opt-in JWT body policy to WebSocket client frames.
- Pin workflow actions to commit SHAs, use `--locked` in CI and release cargo
  commands, and scope `contents: write` to the publishing job. These are
  covered by F-10 and N-07 and repeated here because they are part of the same
  hardening pass.

## Verification gate

Run, in order:

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
./scripts/check-deny.sh
cargo test
cargo fmt --manifest-path blackbox/Cargo.toml
cargo clippy --manifest-path blackbox/Cargo.toml --all-targets -- -D warnings
./scripts/blackbox-test.sh
./scripts/check-rules-compat.sh
```

Then re-run the bounded reproductions from the audit: the 8 MiB JWT body, the
stalled HTTP/3 origin, the symlink swap, the alternate SSRF spellings, the
WebSocket GraphQL envelope, the encoded JWT body, the PHP-normalized redirect
name, and the zero-entry EOCD ZIP. CI changes are validated on a fork with a
dry run; do not use the production signing keys.

Documentation to update with the code: `docs/development.md` (SSRF, redirects,
JWT, GraphQL, upload expansion), `docs/attack-coverage.md` (the affected rows),
`docs/rule-updates.md`, and `docs/release-signing.md`.

## Implementation status

The fixes below are implemented in this tree. The verification commands were
run locally with Rust 1.99.1.

| ID | Status | Fix and regression evidence |
|---|---|---|
| F-01 | fixed | `scripts/blackbox-test.sh` now runs the exact `dist/rules.yaml` as `rules_file`; `scripts/check-rules-policy.py` and `.github/rules-policy-allowlist` reject an enabled ALLOW category or rule-level ALLOW before signing. The scanner fails closed on every non-canonical spelling the config parser accepts (quoted keys, explicit `?` keys, indentless sequences, and unusual indentation), so an ALLOW cannot hide from the gate. The signing job checks that the corpus is append-only; signing moved after all gates; the opencode installer is pinned to a version. Negative fixtures are covered by `scripts/test_check_rules_policy.py`. |
| F-02 | fixed | `serve_h3` aborts request tasks when the QUIC connection ends; `send_response` bounds upstream body reads with `connection_idle`. `http3_client_close_releases_the_connection_budget` fails with `CONNECTION_REFUSED` on the old code and passes now. |
| F-03 | fixed | `check_text` segments each run once and only examines two- or four-dot suffixes, bounding oversized JWT shapes. Unit tests: `repeated_eyj_body_is_scanned_linearly`, `a_token_embedded_after_a_long_marker_run_is_still_rejected`, `an_oversized_jwt_shaped_run_fails_closed`. |
| F-04 | fixed | `write_atomic` uses `fchown` on the open descriptor, `symlink_metadata` for the replacement target, and a post-rename device/inode check. Unit tests cover mode preservation, a symlink target, a pre-existing symlink, and a planted-link ownership change. |
| F-05 | fixed | `internal_host_in` normalizes tabs, CR/LF, backslashes, and zero/one/two separators for WHATWG special schemes; no-slash forms are limited to those schemes. Tests cover query, header, userinfo, and negative `note:metadata.internal`. |
| F-06 | fixed | `QueryDocuments` reads `payload.query` for `start`/`subscribe`, rejects an operation envelope without a document, and stays tolerant of `connection_init`/`ping`/`complete`. The WebSocket pump closes with `1008`; `graphql_over_websocket_envelopes_are_rejected_before_forwarding` fails on the old code and passes now. |
| F-07 | fixed | Body inspection now covers the content-type decoded forms in addition to the raw body. Tests cover `%2E`, `\u002E`, a decoy literal dot, and an allowed RS256 control. |
| F-08 | fixed | `daily-cve.yml` separates the read-only `verify` job from the signing job; the sign job runs no cargo, stages only the rule artifact and corpus paths, and fails on unexpected changes. |
| F-09 | fixed | `redirect_in_pairs` applies `form_value` and `php_parameter_name` to both sides. Tests cover query, form, plus, and encoded-dot spellings and the exact-name control. |
| F-10 | fixed | `release.yml` grants `contents: write` only to the release job, uses `persist-credentials: false` on every checkout, and pins actions to commit SHAs. Other workflows use the same pins. |
| F-11 | fixed | A zero-entry EOCD with a local file header is `ArchiveMalformed`; a genuinely empty archive still passes. Tests cover both and the existing hybrid/listed-entry cases. |
| N-01 | fixed | `CONNECT` is rejected with `405` at head validation before any body read; `connect_requests_are_rejected_before_the_body_is_forwarded` covers it. |
| N-02 | fixed | `x-forwarded-host` is in `LEGACY_IDENTITY_HEADERS`; a missing Host removes the client value instead of forwarding it. `a_client_x_forwarded_host_without_a_host_is_stripped` covers it. |
| N-03 | fixed | The admin listener rejects data-plane `X-Forwarded-*` markers and a missing Host; startup warns when the upstream is the admin socket; `kunato init` renders the admin block. Unit tests cover the markers and Host policy. |
| N-04 | fixed | The decoy scratch reservation is now `SCAN_BYTES` instead of `64 KiB + 6 * path`; `decoy_scratch_reservation_is_bounded_and_reclaimable` asserts the reservation and reclaim path. |
| N-05 | fixed | QUIC active migration is disabled. Deployment validation of a migrated client remains an owner check. |
| N-06 | fixed | `form.rs` compares PHP-normalized upload-progress names without changing case; `php_normalizes_upload_progress_field_names` covers dotted, spaced, and differently-cased fields. |
| N-07 | fixed | CI, clippy, and tests use `--locked`; `release.sh` fails when the version bump changes dependency resolution in `Cargo.lock`. |
| N-08 | fixed | `write_starter_rules` uses `create_new` and rejects non-regular paths; the installer writes the empty fallback from the root-owned configuration directory and renames it. Main-crate tests cover the symlink refusal and regular-file creation. |
| P5-1 | fixed | `deny.toml` denies yanked releases, adds the `aarch64-unknown-linux-musl` target, and allowlists every reviewed build-script crate. `./scripts/check-deny.sh` runs all three targets. |
| P5-2 | fixed | `timeouts.response_body` (default `5m`) bounds the whole HTTP/3 response stream in addition to the idle deadline; `http3_total_response_deadline_ends_a_dripping_stream` covers a stalled origin. |
| P5-3 | fixed | The admin client strips C0/C1 controls and CSI/OSC escape sequences before printing; `admin_output_drops_terminal_control_sequences` covers it. |
| P5-4 | fixed | `kunato log` caps one journal line at 64 KiB before parsing and marks an oversized line; `journal_lines_are_capped_before_parsing` covers it. |
| P5-5 | fixed | The inspection budget now keys per-source reservations with `protection::tracking_key`, so IPv6 aggregation is consistent with limits, bans, and allowlists; `inspection_budget_uses_the_protection_tracking_key` covers a shared /64. |
| P5-6 | fixed | `content_routes[].path` must be anchored at the start; `rejects_invalid_content_routes` covers an unanchored pattern. |
| P5-7 | fixed | The opt-in JWT body policy also checks WebSocket client frames; `websocket_frames_are_checked_by_the_jwt_policy` covers an HS256 frame. |

Local verification:

```text
cargo fmt                                              pass
cargo clippy --all-targets --locked -- -D warnings      pass
./scripts/check-deny.sh                                pass
cargo test --locked                                    1066 passed (0 failed)
cargo fmt --manifest-path blackbox/Cargo.toml --check   pass
cargo clippy --manifest-path blackbox/Cargo.toml --all-targets --locked -- -D warnings
                                                        pass
./scripts/blackbox-test.sh                             PASS (704 allowed, 2242 blocked)
./scripts/check-rules-compat.sh                        pass (v0.17.1)
python3 scripts/test_check_rules_policy.py             pass
actionlint .github/workflows/*.yml                     pass
daily-cve guard simulation                             pass
  (corpus deletion rejected; build-written src/trust.rs rejected)
```

The workflow changes are source-reviewed but not executed on GitHub Actions:
the `verify`/`sign-and-push` split, the exact-artifact black-box run, the
policy check, and the scoped commit should be exercised once on a fork with
`workflow_dispatch` and `dry_run: true` before the next scheduled run. Owner
validation in `NEEDS-VALIDATION.md` is still required for the deployment
specifics of N-01 (non-consuming origin), N-03 (effective upstream overlap),
N-05 (a migrated client), N-06 (a real PHP session), and N-08 (host-root
installer behavior); the source-side defenses are in place.

---

# Second audit: 2026-11-14

This section records the remediation plan for the security audit in
`/home/hiroe/security-audit-skill/kunato/run-1/` (target commit
`9cc7109655d5d41a5fadf7c9407738135b31f9c7`). The audit confirmed 16 findings
(3 high, 10 medium, 3 low), left 3 source-grounded leads as needs-validation,
and recorded one workflow-ordering defect discovered while validating the
findings. Full evidence, traces and patch sketches live in that run's
`REPORT.md`, `FINDINGS-DETAIL.md` and `findings.json`.

## Second-audit scope and policy

1. Add the regression test first: it must fail on the old behavior and pass
   after the fix. Every item below names the test that proves it.
2. Keep changes minimal and preserve the design invariants: fail closed, never
   panic while handling a request, bound every resource, and never weaken
   configuration reload safety.
3. **Fix the rule-pipeline gates (S-12 to S-16) before repairing the
   verify/signing ordering (W-01).** The ordering regression is currently the
   only control that stops a weakened managed rule set from being signed; it is
   an accident, not a defense, so it must be repaired last and deliberately.
4. Separate engine fixes (a binary release) from CI, workflow and installer
   fixes (effective on merge).
5. Do not treat the three needs-validation leads (L-01 to L-03) as confirmed
   vulnerabilities. Apply the cheap defensive fix and leave the
   deployment-specific proof to the owner.
6. Correct `docs/attack-coverage.md` wherever a fix changes a verdict (SAML
   structural checks, request-target path inspection, HTTP/3 head and
   connection bounds, GraphQL document sources, JWT body policy, WebSocket
   hot-reload behavior) and `docs/release-signing.md` for W-01. The coverage
   tracker must not claim more than the code enforces.

## Second-audit priority matrix

| ID | Severity | Area | Size | Delivery |
|---|---|---|---|---|
| S-01 | high | Process-wide inspection budget exhaustion (503 to every client) | M | next release |
| S-02 | high | HTTP/3 idle close pins connection slots | S | next release |
| S-03 | high | HTTP/3 HEADERS buffered before the field-section limit | M | next release (in-tree wrapper; remove after an h3 upgrade) |
| S-04 | medium | Authority-form request target skips path rules (HTTP/1.1 and HTTP/3) | S | next release |
| S-05 | medium | GraphQL envelope hides the executed document from complexity checks | S | next release |
| S-06 | medium | Concatenated zstd frames after the first are forwarded uninspected | S | next release |
| S-07 | medium | SAML guard skipped by an escaped field name | S | next release |
| S-08 | medium | SAML assertion-placement check accepts a nested `Response` | S | next release |
| S-09 | low | SAML message beyond the inspection prefix is forwarded uninspected | S | next release |
| S-10 | low | Opt-in JWT body policy does not force body decoding | S | next release |
| S-11 | low | WebSocket tunnels keep a stale content-route exemption after reload | S | next release |
| S-12 | medium | ALLOW policy gate accepts non-canonical spellings | M | workflow |
| S-13 | medium | Oversized rules validator erases the rollback floor | S | next release |
| S-14 | medium | Black-box gate passes when the driver fails | S | workflow |
| S-15 | medium | Black-box driver injects `Host`/`Content-Length` | S | workflow |
| S-16 | medium | Append-only corpus guard treats a binary diff as zero deletions | S | workflow |
| W-01 | high (process) | Verify job runs the committed-signature test against an unsigned candidate | S | workflow |
| L-01 | lead | SSRF host canonicalization (IPv4/IDNA aliases) | S | next release + owner check |
| L-02 | lead | Redirect/duplicate-parameter checks inspect one decode pass | S | next release + owner check |
| L-03 | lead | `kunato init` follows a symlink in a privileged write | S | next release + owner check |

## Phase A: availability (high)

### S-01: process-wide inspection budget exhaustion

- Surface: `src/proxy/server.rs` (`INSPECTION_BUDGET_BYTES`,
  `MIN_INSPECTION_RESERVATION`, `reserve_request_inspection`,
  `grow_request_inspection_raw`).
- Change: stop reserving a fixed 64 KiB baseline before a body byte exists.
  Reserve zero at admission and reserve exactly the bytes actually buffered as
  frames arrive. Do not replace the floor with a smaller one: a one-byte body
  must not reserve 64 KiB, and the read-path growth must be the only consumer of
  the shared budget. A request that buffers nothing must not deny admission to
  anyone.
- Tests: `audit_many_sources_do_not_exhaust_the_process_inspection_budget`
  (N sources with stalled bodies cannot make a clean client's reservation
  fail), `inspection_guard_grows_and_releases_its_reservation` still passes, and
  a request held to the `body_read` deadline releases its reservation.
- Acceptance: with default limits, many source identities that each hold the
  maximum number of stalled requests cannot push the shared budget to
  exhaustion, and a clean bodyless GET keeps being admitted.

### S-02: HTTP/3 idle close pins connection slots

- Surface: `src/proxy/http3.rs` (`serve_h3` idle and shutdown close arms).
- Change: bound both `connection.shutdown(0)` awaits with a short deadline
  derived from `connection_idle` (for example `idle.min(Duration::from_secs(1))`),
  and always fall through to `requests.abort_all()` and the unconditional guard
  drop.
- Tests: `http3_idle_close_can_hang_on_control_stream_credit` (advertise a
  SETTINGS-sized uni-stream window, never read the server control stream, keep
  the QUIC connection alive; a second source is admitted after
  `header_read`/`connection_idle`), plus a control with a large window.
- Acceptance: a peer cannot hold a `ConnectionGuard` past the documented idle
  bound, and the close still completes promptly when the peer grants credit.

### S-03: HTTP/3 HEADERS buffering before the field-section limit

- Surface: `src/proxy/http3.rs` (h3 builder), dependency `h3 0.0.8`.
- Change: reject a HEADERS frame whose declared length exceeds
  `limits.max_header_bytes` before its payload is accumulated. Preferred: an
  upstream h3 release (or a vendored patch) that enforces
  `max_field_section_size` from the declared frame length, and the same guard
  for trailer HEADERS. Fallback: a stream adapter that fails a request stream
  once more than `max_header_bytes` bytes are read before the head resolves.
- Tests: `http3_buffers_oversized_headers_frame_before_the_field_section_limit`
  (declares 256 MiB and delivers 24 MiB with the default 10 s `header_read`;
  server RSS must not grow by the delivered bytes and the stream must be
  rejected), plus a conforming 32 KiB frame that still works.
- Acceptance: an incomplete, over-limit HEADERS frame cannot retain more than
  `max_header_bytes` per stream, and the documented 431 path still applies to
  complete oversized heads.

## Phase B: inspection bypasses

### S-04: authority-form request target

- Surface: `src/proxy/server.rs` (`request_head_error`).
- Change: reject a request target that does not carry an absolute path before
  policy evaluation: require `parts.uri.path_and_query()` and a `/`-prefixed
  path, except `OPTIONS *`. The same check covers the HTTP/3 header block
  without `:path`/`:scheme`, which produces the same empty path.
- Tests: `authority_form_request_targets_are_rejected` (unit, both
  authority-form spellings), `authority_form_request_target_is_rejected_before_forwarding`
  (HTTP/1.1 `GET host:port` -> 400), `http3_header_block_without_path_is_rejected_before_forwarding`
  (raw QPACK block without `:path`/`:scheme` -> not forwarded), and controls that
  origin-form, absolute-form and `OPTIONS *` keep working.
- Acceptance: every forwarded request is inspected on the path the upstream
  routes on, on HTTP/1.1, HTTP/2 and HTTP/3.

### S-05: GraphQL envelope hides the executed document

- Surface: `src/graphql.rs` (`collect_json_body_queries`,
  `collect_json_text_queries`).
- Change: inspect the union of every document the transport may execute
  (top-level `query`, `payload.query`, batch entries, multipart `operations`)
  instead of selecting a branch from the attacker-supplied `type`. Keep
  `Uninspectable` only for an operation envelope with no document at all.
- Tests: `graphql_envelope_cannot_hide_a_top_level_query` (deep document behind
  `{"type":"start","payload":{"query":"{a}"}}` -> 400), the unit tests above,
  plus the existing plain, batch, form and multipart cases.
- Acceptance: the depth/field/introspection limits apply to every document the
  upstream may execute, and the WebSocket envelope behavior is unchanged.

### S-06: concatenated zstd frames

- Surface: `src/decoding.rs` (`decode_body_for_inspection`, zstd branch;
  `read_bounded`).
- Change: decode every concatenated frame the way `MultiGzDecoder` handles gzip
  members: reinitialize the decoder at each frame boundary with the remaining
  input, return `Complete` only when the input is exhausted, `Truncated` when
  the output limit is reached, and `Malformed` for trailing non-frame bytes.
- Tests: `zstd_concatenated_frames_are_inspected` (empty first frame + payload
  frame: decoded output must contain the second frame), a single-frame control,
  an over-limit two-frame body -> 413, and a garbage-suffix body -> 400.
- Acceptance: a request body is never forwarded with an encoded body that
  could not be fully inspected, for gzip and zstd alike.

### S-07: SAML guard skipped by an escaped field name

- Surface: `src/saml.rs` (`messages`, `has_saml_marker`, `form_messages`,
  `json_messages`).
- Change: remove the raw-byte `has_saml_marker` early return (or replace it
  with a prefilter that is a superset of the extractors' key decoding) and
  attempt form/JSON extraction for every body of a SAML-capable media type; the
  extractors already return `None` when no SAML field is present.
- Tests: `saml_escaped_field_name_is_inspected` (`SAM%4CResponse`,
  `S%41MLResponse`, `SAM%4cResponse`, `S\u0041MLResponse`,
  `SAM\u004cResponse` -> 403 with the same payload that a literal field name
  rejects), the `note=SAML` re-enable control, and a double-encoded negative.
- Acceptance: every form/JSON representation the origin can decode to a
  `SAMLResponse`/`SAMLRequest` reaches the structural checks.

### S-08: SAML assertion placement

- Surface: `src/saml.rs` (`Analyzer::element`).
- Change: anchor the placement check to the message root: report
  `AssertionOutsideResponse` unless the assertion's parent is the root element
  and the root local name is `Response`; reject a root-level assertion as well.
- Tests: `saml_assertion_outside_response_is_rejected` (nested
  `<samlp:Extensions><samlp:Response>` wrapper and a root-level signed
  assertion -> 403), the Extensions-direct control, and a legitimate direct
  child that still passes.
- Acceptance: strict mode rejects any plaintext assertion that is not a direct
  child of the message `Response`.

### S-09: SAML truncation fail-open

- Surface: `src/proxy/server.rs` (`inspect_body`, strict over-limit gate) and
  `src/saml.rs` (`inspect`).
- Change: treat SAML as a body-completeness consumer: include `saml_body` in the
  strict over-limit rejection and pass `body_truncated` into `saml::inspect`,
  returning a blocking `TooLarge`/`Incomplete` finding for a SAML-capable body
  that could not be read in full (mirror `graphql::Violation::Incomplete`).
  Document the fail-closed trade-off for over-limit JSON bodies that carry no
  SAML field, and apply the same rejection under `body_inspection: stream`.
- Tests: `saml_truncated_json_body_is_rejected` (DTD payload after the
  `max_body_bytes` cut -> 413), the under-limit control -> 403, the form carrier
  -> 413, and a deployment with one `in: [body]` rule as the existing control.
- Acceptance: a SAML message that cannot be read in full is never forwarded.

### S-10: JWT body policy does not force decoding

- Surface: `src/proxy/server.rs` (`inspect_body`).
- Change: include an enabled `limits.jwt` in the body-inspection requirement so
  `decode_body` decodes supported `Content-Encoding` values and the strict
  over-limit rejection applies; reject unsupported encodings instead of
  forwarding.
- Tests: `jwt_body_policy_decodes_and_bounds_the_body` (plain HS256 -> 403
  control; gzip JSON with `limits.saml.mode: off` -> 403; over-limit body with
  `max_body_bytes: 64` -> 413; text/plain gzip under defaults -> 403).
- Acceptance: with `limits.jwt` enabled, a body-borne token either reaches the
  scan fully decoded or the request fails closed.

### S-11: WebSocket content-route exemption after reload

- Surface: `src/proxy/websocket.rs` (`forward_handshake`,
  `pump_client_to_upstream`).
- Change: recompute the content-route decision from the live configuration for
  every message; remove the handshake-captured `body_rules_exempt` boolean and
  its threading.
- Tests: `websocket_content_route_removal_applies_to_open_tunnels` (open a
  tunnel on a content route, reload without it, the next matching frame closes
  with 1008; a fresh tunnel closes too).
- Acceptance: established tunnels follow a hot reload exactly as fresh requests
  do, as documented.

## Phase C: rule-pipeline and signing integrity

### S-12: ALLOW policy gate spellings

- Surface: `scripts/check-rules-policy.py` and its self-test.
- Change: replace the fixed-column scanner with a positive structural allowlist:
  accept only `  - name: NAME` category entries, `      - name: NAME` rule
  entries, and the canonical key columns; reject every other sequence entry,
  key or indentation. This is the shape the generator emits, so a future schema
  addition must extend the allowlist (fail-closed direction). Add regression
  cases for all five demonstrated spellings (tab after the dash, uniformly
  deeper block, bare dash, nested name scalar, `enabled:`-first entry).
- Tests: `scripts/test_check_rules_policy.py` cases for each spelling plus the
  canonical enabled-ALLOW control; the pristine `rules.example.yaml` and
  `dist/rules.yaml` must still pass.
- Acceptance: no YAML spelling the in-tree parser accepts can place an enabled
  ALLOW category outside the gate's view.

### S-13: rollback floor erased by response metadata

- Surface: `src/rules_update.rs` (`MAX_STATE_BYTES`, `UpdateState::read`,
  `fetch`, `update_candidate`).
- Change: bound `ETag`/`Last-Modified` at capture (ignore values above a few
  hundred bytes), persist `signature_timestamp` in a separate fixed-format
  record that validators cannot resize, and fail the update closed when an
  existing state/floor record is unreadable or oversized while a trusted key is
  configured.
- Tests: `oversized_etag_does_not_erase_the_rollback_floor` (a 20 KiB ETag
  leaves the floor readable and the older candidate still refused), a
  first-install control, and an unreadable-state fail-closed case.
- Acceptance: a rules response cannot make the install accept a candidate older
  than the installed signed timestamp.

### S-14: black-box gate passes when the driver fails

- Surface: `scripts/blackbox-test.sh`, `scripts/blackbox-report.py`.
- Change: keep the driver's exit status and fail on a non-zero value; require
  one parsed result per corpus line (or reconcile the driver's per-phase totals
  with the corpus) before the report may print PASS.
- Tests: a shell/report regression test with (a) a zero-byte log, (b) a
  malformed corpus line that aborts the driver, (c) a partial log, and (d) a
  clean run.
- Acceptance: the gate fails when the corpus did not execute.

### S-15: black-box driver injects `Host`/`Content-Length`

- Surface: `blackbox/src/main.rs` (`send_http1`, `parse_request`).
- Change: emit the driver `Host` only when the corpus supplies none (or add an
  explicit authority attribute), and suppress the automatic framing header when
  the corpus declares `Content-Length`/`Transfer-Encoding`. Add an optional
  expected-status/expected-rule field so a generic parser 400 cannot stand in
  for a rule block.
- Tests: a unit test over the built request head for the 17 Host-carrying
  corpus lines (exactly one Host), the `blocked.txt:960` framing line (one
  `Content-Length`), and a gate run with the `malformed-host-header` rule
  removed that must fail.
- Acceptance: a blocked corpus line exercises the rule it names; removing that
  rule fails the gate.

### S-16: append-only corpus guard and binary diffs

- Surface: `.github/workflows/daily-cve.yml` (append-only step).
- Change: compare bytes against the committed blob (`git show HEAD:<path>` and
  require the current file to start with those bytes) instead of summing
  `git diff --numstat` deletions, so a NUL byte cannot zero the count.
- Tests: a workflow regression fixture with (a) a NUL-containing deletion, (b) a
  plain deletion, (c) a legitimate append, (d) no change.
- Acceptance: no corpus edit other than a true prefix append is accepted,
  regardless of the file's byte content.

### W-01: verify/signing ordering (fix last)

- Surface: `.github/workflows/daily-cve.yml` (verify and sign-and-push jobs),
  `src/trust.rs` (`the_committed_rules_signature_is_valid`),
  `docs/release-signing.md`.
- Change: the verify job regenerates `dist/rules.yaml`, so it necessarily holds
  an unsigned candidate. Do not run the committed-pair test against that
  candidate in verify; run it on the post-signing artifact (or on `main` after
  the signing job) and correct `docs/release-signing.md:121`. Keep the
  sign-and-push job's own signature verification with the embedded rules key.
- Tests: a workflow dry run on a fork where a categories change reaches the
  black-box step and signs, and a control where an invalid signature is
  rejected.
- Acceptance: a legitimate rule-set change can be published, and a weakened one
  cannot pass the repaired gates. **Sequence:** land S-12 to S-16 first.

## Phase D: needs-validation leads

These are not confirmed vulnerabilities. Apply the defensive fix and leave the
deployment-specific proof to the owner.

| ID | Action |
|---|---|
| L-01 | Normalize the SSRF host comparison through a shared canonicalizer (numeric IPv4 forms, UTS46/IDNA dots) so an alias cannot differ from the configured internal host. Owner: confirm the upstream fetcher canonicalizes the same forms. |
| L-02 | Make `redirect_target` and `duplicate_parameter` consume every `query_forms` entry, not only the first raw form, matching `internal_host`. Owner: confirm whether the route decodes parameters a second time. |
| L-03 | Replace `run_init`'s `exists()` + `std::fs::write` with the no-follow/atomic pattern already used by `write_starter_rules` and `rules_update::write_atomic` (create_new temp 0640, fsync, rename over the path). Owner: confirm no privileged init runs in a lower-trust-writable directory. |

## Phase E: hardening backlog

Cheap, non-blocking improvements recorded by the hunters; none is a finding.

- Admin listener: reject a non-loopback `Origin`, reject duplicate `Host`
  fields, validate the bracketed-`Host` port, and add
  `Cache-Control: no-store`/`X-Content-Type-Options: nosniff` to admin responses.
- Admin bind failure: make it fatal (or force `admin_access.default: close`) and
  correct the "administrative functions stay closed" message.
- HTTP/3: reject duplicate pseudo-fields, connection-specific fields and
  `:protocol` on non-CONNECT methods at the h3 boundary; syntax-check
  `Content-Length` on every transport.
- TLS: DER-parse every certificate in the chain, cap chain count/size, and warn
  when `tls.key_file` is group/other-readable.
- `kunato log`: handle backslash escapes on `char` boundaries (panic at
  `src/logs/parse.rs:350`).
- Dependency gate: fail closed on a stale advisory DB instead of relying on
  cargo-deny's 90-day default.
- CI: run the build/test gate on ordinary pull requests, not only Dependabot;
  set `persist-credentials: false` on the PR lab job; pin `python3`/`shellcheck`.
- Upload inspection: make marker scans wide-encoding aware and inspect parts
  whose `filename` is present but empty.
- Legacy identity headers: extend the strip list to vendor scheme headers
  (`Front-End-Https`, `X-Url-Scheme`, `X-Original-Host`).
- ACME: require zero pad bits in padded base64, honor `Retry-After` in the
  same-order retry, reject not-yet-valid certificates at load, and use a
  per-directory account key.
- CVE feed ingestion: `curl --max-filesize`, decompress through a byte-counted
  cap, bound KEV/EPSS and the extraction record/output size, and cap the manual
  `--since` backfill.
- Daily-CVE allowlist: the policy gate parses only the categories block, so a
  top-level config edit is unpublished-but-committed; either restrict the
  allowlist to `rules.example.yaml` categories or validate the whole example
  file before signing.
- Continuous fuzzing for the hand-written decoders (YAML, SAML XML, DER,
  multipart, HPACK) and the `kunato log` parser.

## Second-audit verification gate

Run, in order:

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
./scripts/check-deny.sh
cargo test
cargo fmt --manifest-path blackbox/Cargo.toml
cargo clippy --manifest-path blackbox/Cargo.toml --all-targets -- -D warnings
./scripts/blackbox-test.sh
./scripts/check-rules-compat.sh
python3 scripts/test_check_rules_policy.py
```

Then re-run the bounded reproductions from the audit: the stalled-body
inspection budget, the HTTP/3 idle and HEADERS cases, the authority-form and
missing-`:path` targets, the GraphQL envelope, concatenated zstd, the escaped
SAML field name, the nested-`Response` assertion, the truncated SAML body, the
JWT-only body, the WebSocket content-route reload, the 20 KiB ETag rollback
replay, and the four policy-gate spellings.

## Second-audit implementation status

S-01 to S-03 (the three high findings) are implemented and covered by
regression tests. The rest of the plan is staged so the fail-closed gates land
before the ordering repair.

| ID | Status | Fix and regression evidence (to be filled in) |
|---|---|---|
| S-01 | fixed | Requests admit at zero bytes and grow only with buffered bytes (`reserve_request_inspection`, `grow_request_inspection_raw`); `stalled_request_bodies_do_not_exhaust_the_inspection_budget` and `request_inspection_charges_only_buffered_bytes` fail on the old baseline. |
| S-02 | fixed | Both h3 close paths are bounded by `connection_idle.min(1s)`; `http3_idle_connection_releases_its_slot_without_control_credit` fails on the old code (the server refuses the second connection). |
| S-03 | fixed | `src/proxy/h3_limits.rs` wraps `h3_quinn::Connection` and rejects a HEADERS frame from its declared length before h3 buffers it (five parser unit tests); `http3_rejects_an_oversized_headers_frame_before_buffering_it` fails when the guard is disabled. Remove the wrapper if a future h3 release enforces the declared frame length itself. |
| S-04 | fixed | `request_head_error` rejects an empty or non-`/` request target (asterisk-form only for `OPTIONS`), which covers the HTTP/1.1 authority-form target and the HTTP/3 head without `:path`/`:scheme`; `authority_form_request_targets_are_rejected`, `origin_and_absolute_form_targets_pass_head_validation`, `asterisk_form_is_allowed_only_for_options`, `authority_form_request_target_is_rejected_before_forwarding` and `http3_header_block_without_path_is_rejected_before_forwarding` fail on the previous behavior. |
| S-05 | fixed | `collect_json_body_queries` and `collect_json_text_queries` inspect the union of top-level and `payload.query` documents instead of selecting a branch from the attacker-supplied `type`; `rejects_a_top_level_query_hidden_behind_an_envelope`, `text_collection_inspects_envelope_and_top_level_documents` and `graphql_envelope_cannot_hide_a_top_level_query` fail on the previous behavior. |
| S-06 | fixed | `decode_zstd_all` reinitializes the decoder on the remaining input so every concatenated frame is decoded, reports `Truncated` at the output limit and `Malformed` for trailing non-frame bytes; `concatenated_zstd_frames_are_decoded`, `concatenated_zstd_frames_are_bounded`, `trailing_garbage_after_a_zstd_frame_is_malformed` and `multi_frame_zstd_request_body_is_rule_evaluated` fail on the previous single-frame decode. |
| S-07 | fixed | `has_saml_hint` is a strict superset of the field-name decoders (a literal name contains `SAML`; any escaped spelling contains `%` or `\`), so `SAM%4CResponse`, `S%41MLResponse` and `S\u0041MLResponse` reach the extractors; `mid_name_form_escapes_are_inspected`, `mid_name_json_escapes_are_inspected` and `saml_escaped_field_name_is_still_inspected` fail on the previous marker. |
| S-08 | fixed | the placement check now requires the assertion to be a direct child of the message root `<Response>`; `assertion_under_a_wrapped_response_element_is_reported`, `root_level_assertion_is_reported` and `saml_assertion_under_a_wrapped_response_is_rejected` fail on the previous immediate-parent check. |
| S-09 | fixed | `saml::inspect_truncated` returns a blocking `TooLarge` finding for a SAML-capable body cut at `max_body_bytes` (log-mode finding only under `mode: log`), before rule evaluation so `ALLOW` cannot bypass it; the documented trade-off is that over-limit form/JSON bodies are rejected while SAML strict is on. `truncated_saml_bodies_fail_closed_in_strict_mode`, `truncated_saml_bodies_are_logged_in_log_mode`, `truncated_non_saml_content_types_are_ignored` and `saml_message_past_the_inspection_prefix_is_rejected` cover it (the integration test fails on the previous behavior). |
| S-10 | fixed | an enabled `limits.jwt` now joins `inspect_body`, so supported content encodings are decoded and the strict over-limit rejection applies; `jwt_body_policy_forces_body_decoding` (gzip `text/plain` carrier, token not literal in the compressed bytes) fails on the previous behavior. |
| S-11 | fixed | the tunnel no longer captures the handshake-time `body_rules_exempt`; every message computes the exemption from the live configuration, so removing a content route re-enables body rules on open tunnels. `websocket_content_route_removal_applies_to_open_tunnels` detects a stale exemption. |
| S-12 | fixed | `scripts/check-rules-policy.py` now validates the categories block through a positive structural allowlist (canonical entry and key shapes only), so a spelling it does not recognise fails closed instead of being skipped; `scripts/test_check_rules_policy.py` covers the tab, uniform-reindent, bare-dash, nested-name and enabled-first spellings plus block-style positives, and the pristine `rules.example.yaml`/`dist/rules.yaml` still pass. |
| S-13 | fixed | `ETag`/`Last-Modified` are bounded to 512 bytes at capture, and `UpdateState::read_checked` fails closed on an oversized or unreadable state file when a trusted rules key is configured instead of treating it as a first install; `response_validators_beyond_the_state_bound_are_ignored`, `an_oversized_state_file_is_not_treated_as_a_first_install`, `an_unreadable_state_file_fails_closed` and `a_normal_state_preserves_the_signature_floor` cover it. |
| S-14 | fixed | `scripts/blackbox-test.sh` keeps the driver exit status and fails on a non-zero value; `scripts/blackbox-report.py` reconciles the parsed results with the corpus and fails an incomplete run. `scripts/test_blackbox_gate.py` covers empty, partial, complete and leaked logs plus the runner and workflow assertions. |
| S-15 | fixed | `blackbox/src/main.rs` emits its own `Host` only when the corpus supplies none and suppresses the generated framing header when the corpus declares `Content-Length`/`Transfer-Encoding`; unit tests assert exactly one of each on the affected corpus shapes. |
| S-16 | fixed | the signing job's append-only guard compares the corpus bytes with `git show HEAD:<path>` and requires a true prefix append, so a binary-classified diff cannot hide deletions; `scripts/test_blackbox_gate.py` asserts the workflow uses the byte comparison. |
| W-01 | fixed | the verify job runs `cargo test --locked -- --skip the_committed_rules_signature_is_valid` because it holds an unsigned regenerated candidate; the sign job verifies the new signature against the embedded rules key, the test still runs in normal CI, `docs/release-signing.md` records the ordering, and `scripts/test_blackbox_gate.py` asserts the skip flag. |
| L-01 | fixed | `canonical_host` resolves Unicode dot variants and inet_aton numeric forms (decimal, octal, hex, mixed, shortened) before the `internal_hosts`/`internal_suffixes` comparison; `numeric_host_spellings_are_canonicalized`, `unicode_dot_hosts_are_canonicalized`, `a_host_that_is_not_an_address_keeps_its_spelling` and `request_hardening_canonicalizes_numeric_internal_hosts` fail on the previous string comparison. Owner still confirms the upstream fetcher resolves the same forms. |
| L-02 | fixed | `duplicate_parameter` and `redirect_target` iterate every `query_forms` entry instead of the raw form only, so an encoded pair separator or name is found after the second pass; `redirects_are_found_in_every_query_decoding_pass`, `duplicates_are_found_in_every_query_decoding_pass` and `request_hardening_inspects_every_query_decoding_pass` fail on the previous first-form check. |
| L-03 | fixed | `run_init` writes through `write_config_atomic` (`symlink_metadata` check, `create_new` temp 0640, fsync, rename, directory fsync) instead of `exists()` + `std::fs::write`, and refuses a symlink or non-regular output even with `--force`; `init_refuses_to_follow_a_symlinked_output`, `init_refuses_a_dangling_symlink`, `init_overwrites_a_regular_file_only_with_force` and `init_creates_a_missing_file` cover it. |

## Third-audit scope and policy

The third audit (`run-3`) is a `deep` scoped audit of the changes between the
second-audit baseline (`9cc7109`) and `0b95043` (`v0.32.2`). It reviewed 59
coverage units (51 in scope: 32 candidate, 19 covered; 8 out of scope) and
produced **0 confirmed findings, 51 `needs_validation` records, and 2 rejected
records**, plus 207 non-finding hardening notes. The run artifacts live in
`~/security-audit-skill/kunato/run-3/` (`REPORT.md`, `findings.json`,
`NEEDS-VALIDATION.md`, `coverage-ledger.json`). `src/`, `ui/`, `packaging/` and
`scripts/` are identical at `v0.32.3`, so the citations apply to the current
tree; re-check line numbers before editing.

The run could not execute target code: its sandbox probe reported that
`bwrap --unshare-all` returned `ENOSYS`. V-01 shows that this probe does not
reproduce here and that the run-1 sandbox recipe still works, and the first
validation wave **reproduced 17 of the 51 leads** in a local sandbox (see
"Third-audit validation results"). The other 29 were not run or are blocked on
root, systemd, a raw HTTP/3 peer, the pinned agent, or an integration harness;
they keep their `needs_validation` state and no severity. Priority below is a
remediation order, not a severity claim.

Policy for this audit:

1. **Validate before implementing a behavioural change.** Every record carries a
   bounded local plan in the run's `NEEDS-VALIDATION.md`. V-01 runs them. A
   refuted record is marked rejected in the run ledger with the refuting
   observation; it is not silently fixed and not silently dropped.
2. **Fix the deterministic invariant violations immediately**, even before
   validation. Missing bounds, missing path containment, fail-open error paths,
   missing no-follow opens, missing timeouts and canonicalization mismatches are
   correct-by-construction fixes that do not depend on the unobserved deployment
   fact.
3. **Write the regression test first.** It must fail on the `v0.32.2` behaviour
   and pass after the change.
4. **Preserve the design invariants**: fail closed, never panic while handling a
   request, bound every resource, keep reload atomic, and never weaken the
   rule-set format.
5. **Order the CI fixes before any further signing repair.** The second audit
   fixed W-01, which removed the accidental barrier that used to stop a changed
   rule set from being signed. T-04 and T-05 are now on the publish path, and
   T-01 to T-03 are the enabling weaknesses in the same job: an
   attacker-influenced advisory drives an autonomous agent that holds a provider
   credential, and its edit reaches the signature (a non-category configuration
   change, or an `ALLOW` category the gate cannot see) and then every install
   that runs `rules_update`. T-05 and T-04 are the highest-value fixes in this
   plan, and they land before T-07 repairs the release signer.
6. **Separate delivery vehicles**: engine and CLI changes need a binary release;
   workflow, signing and installer changes take effect on merge.
7. **Correct every claim a fix changes.** `docs/attack-coverage.md`,
   `docs/kunato-yaml-config.md`, `docs/sandbox-design.md`,
   `docs/release-signing.md` and `docs/rule-updates.md` must not claim more than
   the code enforces.

The two rejected records stay rejected unless new evidence appears: an
ACME account-key replacement on cache parse failure (the trigger is local cache
state behind a 0700 directory, not a lower-trust input) and global-first decoy
issuance debit (explicitly specified intended policy in `docs/decoy-design.md`).

## Third-audit validation environment (V-01)

- **Observation.** The run stopped at candidate validation because its probe
  reported `bwrap --unshare-all ...` returning `ENOSYS`. Re-probing the same
  host does not reproduce that: the run-1 recipe starts, reports uid 1000 with a
  three-variable environment, and cannot reach an external address. The bare
  `bwrap --unshare-all CMD` form fails with an `execvp` ENOENT because bwrap
  starts from an empty mount namespace unless `--ro-bind / /` is supplied; a
  probe without a root bind tests nothing about namespace support.
- **Required controls.** `--ro-bind / /`, `--dev /dev`, `--proc /proc`,
  `--unshare-net`, `--unshare-pid`, `--die-with-parent`, `--clearenv` with only
  `PATH`, `HOME`, `CARGO_HOME` and `CARGO_NET_OFFLINE` set, a writable copy of
  the source in scratch, `--tmpfs /tmp`, `ulimit` for CPU/file/memory, and
  `timeout`. The toolchain path must be added to `PATH`; offline dependencies
  are already present.
- **Proof before use.** Confirm the sandbox cannot reach the network, shows only
  the allowlisted environment, cannot write outside scratch, and that the bare
  `--unshare-all` form fails for the mount-namespace reason above. Record the
  exact command, limits and results.
- **Then triage.** Run the 51 local validation plans, record
  `reproduced`/`refuted`/`blocked` per fingerprint in the run ledger, and fill
  the status table below. Items whose decisive fact is a deployment property
  keep `needs_validation` and their owner check.
- **Fallback.** If a host genuinely cannot create namespaces, record the exact
  failing command and errno and use the deployment-observed plan. A broken probe
  is never evidence for a finding.

## Third-audit priority matrix

`P1` lands before the next release (workflow items: before the next signing
run), `P2` in the next minor release, `P3` is backlog or an owner/product
decision. "Evidence" is the audit's current evidence state, not a severity.

| ID | Priority | Area | Evidence | Size | Delivery |
|---|---|---|---|---|---|
| T-01 | P1 | Provider key and egress reach the autonomous CVE agent | source | M | workflow |
| T-02 | P1 | Mutable `curl \| bash` opencode installer | source | S | workflow |
| T-03 | P1 | Durable-memory docs committed without a schema gate | source | M | workflow |
| T-04 | P1 | Non-category `rules.example.yaml` edits reach the signature | source | S | workflow |
| T-05 | P1 | Policy gate and parser disagree on YAML whitespace/breaks | source | M | workflow |
| T-06 | P2 | `body_file` path escape and unbounded read in blackbox | source | S | next release |
| T-07 | P1 | Release signer consumes the mutable channel it signs | source | M | workflow |
| T-08 | P2 | Historical signed release assets can be replayed | source | M | next minor |
| T-09 | P1 | Unsolicited `304` skips rules verification | source | S | next release |
| T-10 | P2 | Update state: unbounded read, erased floor, rename race | source | M | next minor |
| T-11 | P1 | Root installer symlink TOCTOU in state directories | source | M | next release |
| T-12 | P1 | Reload installs an empty managed rule set | source | S | next release |
| T-13 | P1 | `admin_access` matrix/dot normalization differential | source | S | next release |
| T-14 | P2 | JWT scan splits runs at ignorable punctuation | source | S | next minor |
| T-15 | P2 | `unicode` response charset inspected as UTF-8 | source | S | next minor |
| T-16 | P2 | Multipart GraphQL part parse failure bypasses limits | source | S | next minor |
| T-17 | P2 | SAML guard ignores query and multipart channels | source + SP fact | S | next minor |
| T-18 | P2 | SAML guard ignores the XML encoding declaration | source | S | next minor |
| T-19 | P2 | `EncryptedAssertion` unaccounted by the structural guard | source | S | next minor |
| T-20 | P2 | XMLDSig transforms can narrow the signed node set | source | S | next minor |
| T-21 | P2 | Charset denylist treats EBCDIC code pages as inspectable | source | S | next minor |
| T-22 | P2 | Redirect walker depth 16 vs body guard depth 128 | source | S | next release |
| T-23 | P2 | SSRF host comparison misses IDNA spellings | source | S | next release |
| T-24 | P1 | HTTP/3 client unidirectional streams buffer unbounded | source | M | next release |
| T-25 | P1 | Concatenated zstd frames keep an unbounded loop | source | M | next release |
| T-26 | P1 | Raw upload expansion runs inline on async workers | source | M | next release |
| T-27 | P2 | Quadratic decoy JWT scan on each `eyJ` | source | S | next minor |
| T-28 | P2 | Console write stall pins connection permits | source | M | next minor |
| T-29 | P3 | Snapshot shrink reserialization amplification | source | M | backlog |
| T-30 | P3 | Third-party pages can induce a sequence ban | source + product | L | backlog |
| T-31 | P2 | Landlock path rule reopens without `O_NOFOLLOW` | source | M | next minor |
| T-32 | P2 | Sandbox path derivation disagrees with the kernel | source | M | next minor |
| T-33 | P3 | Stage-2 grants shadow stage-1-only secrets | source + layout | S | backlog |
| T-34 | P2 | `pkey_mprotect` bypasses the W^X denylist | source | S | next minor |
| T-35 | P2 | Socket protocol unchecked (MPTCP outside Landlock) | source | S | next minor |
| T-36 | P2 | Stage 1 defers an unmet `require` requirement | source | S | next minor |
| T-37 | P2 | `kunato edr` skips or downgrades its sandbox | source | S | next minor |
| T-38 | P2 | RDAP redirect follows arbitrary hosts and ports | source | S | next minor |
| T-39 | P2 | Console session cookie is shared with the upstream | source | M | next minor |
| T-40 | P2 | Bearer guessing is not gated by the limiter | source | S | next minor |
| T-41 | P3 | Console UI keeps stale telemetry after revocation | source | S | backlog |
| T-42 | P3 | Ladder-disabled lures advertise unowned links | source | S | backlog |
| T-43 | P3 | SSH lure claims any `id_`-prefixed basename | source | S | backlog |
| T-44 | P3 | Disabled decoy paths re-owned through alternate forms | source | S | backlog |
| T-45 | P3 | EDR reports ignore window coverage gaps | source | S | backlog |
| T-46 | P2 | systemd `StateDirectory` re-owns the shared cert tree | source + systemd | S | next release |

## Third-audit record mapping

Every one of the 51 `needs_validation` records maps to exactly one item, so no
lead is dropped and no item is untraceable. The two rejected records are not
listed; they stay in `findings.json` and are not re-opened without new evidence.

| Item | Run-3 record(s) |
|---|---|
| T-01 | `daily-cve.yml::opencode-auto-tool-secret-exposure` |
| T-02 | `daily-cve.yml::unverified-opencode-curl-pipe-bash` |
| T-03 | `daily-cve.yml::unvalidated-persistent-agent-memory-docs` |
| T-04 | `daily-cve.yml::unvalidated-rules-example-non-categories-edits` |
| T-05 | `scripts/check-rules-policy.py::parse-and-reject-continuations-yaml-differential` |
| T-06 | `blackbox/src/main.rs::read_body_file-unrestricted-path-and-size` |
| T-07 | `scripts/sign-release.sh::blind-signing-unverified-release-sha256sums` |
| T-08 | `src/upgrade.rs:run/unbound-release-asset-replay` |
| T-09 | `src/rules_update.rs:unsolicited-304-bypasses-initial-rules-install` |
| T-10 | `src/rules_update.rs:update-state-read-unbounded-nonregular-file`, `src/rules_update.rs:update-due-error-path-erases-rollback-floor`, `src/rules_update.rs:write-atomic-concurrent-rename-unlinks-target` |
| T-11 | `scripts/install.sh:initialize_configuration/find-chown-chmod-symlink-toctou`, `scripts/install.sh:initialize_configuration/install-d-symlink-dereference` |
| T-12 | `src/config/mod.rs::load_rules_spec-default-rules-missing-or-empty-fails-open-on-reload` |
| T-13 | `kunato/admin-access/path-canonicalization-differential` |
| T-14 | `kunato/jwt/token-scan-punctuation-terminators` |
| T-15 | `proxy.response.charset-whatwg-unicode-label` |
| T-16 | `kunato/graphql/multipart-part-parse-failure-forwarded` |
| T-17 | `kunato.saml.query-and-multipart-channels-uninspected` |
| T-18 | `kunato.saml.xml-encoding-declaration-uninspected` |
| T-19 | `saml-encrypted-assertion-unaccounted-structural-guard` |
| T-20 | `saml-xmldsig-transform-scope-unchecked` |
| T-21 | `kunato.decoding.ebcdic-codepage-charset-gap` |
| T-22 | `kunato/hardening/redirect-json-depth-cap` |
| T-23 | `kunato/hardening/ssrf-idna-label-canonicalization` |
| T-24 | `src/proxy/h3_limits.rs:h3-client-unidirectional-control-frame-unbounded-buffer` |
| T-25 | `kunato.decoding.zstd-frame-decoder-amplification` |
| T-26 | `kunato.upload.raw-archive-expansion-inline-async-worker` |
| T-27 | `kunato/decoy/token.rs/jwt_end/quadratic-eyJ-rescan` |
| T-28 | `src/console/server/mod.rs:serve_http1:unbounded-write-stall-connection-exhaustion` |
| T-29 | `kunato/observations/snapshot-shrink-amplification` |
| T-30 | `protection.sequence.third-party-induced-ban`, `decoy-coupling-beacon-cross-site-sequence-ban` |
| T-31 | `src/sandbox/landlock.rs:add_path_rule:missing-nofollow-and-file-to-dir-check-toctou` |
| T-32 | `src/sandbox/policy.rs::normalize_deep-and-check_proxy_reload-symlink-canonicalization-gap` |
| T-33 | `src/sandbox/policy.rs:SandboxPlan:stage2-path-beneath-shadows-oneshot-secrets` |
| T-34 | `src/sandbox/seccomp.rs:build_filter:pkey-mprotect-bypasses-wx-in-denylist` |
| T-35 | `src/sandbox/seccomp.rs:check_socket:unchecked-socket-protocol-allows-mptcp-bypass` |
| T-36 | `src/sandbox/mod.rs:enter_stage1:require-mode-defers-failure-past-stage1-init` |
| T-37 | `src/main.rs:run_edr:config-read-error-downgrades-sandbox-spec`, `src/main.rs:run_edr:database-exists-toctou-bypasses-sandbox` |
| T-38 | `src/console/rdap.rs:follow-redirect-host-allowlist` |
| T-39 | `src/console/server/auth.rs:session_cookie_name:same-host-cross-port-cookie-leak` |
| T-40 | `src/console/server/mod.rs:authorization:bearer-rate-limit-bypass` |
| T-41 | `ui.console-web.session-stale-telemetry` |
| T-42 | `src/decoy/lure.rs:ladder-inactive-template-links` |
| T-43 | `src/decoy/lure.rs:ssh-family-id-prefix-shadow` |
| T-44 | `src/decoy/mod.rs:disabled-paths-form-bypass` |
| T-45 | `kunato/edr/analyze-window-coverage-gap` |
| T-46 | `packaging/kunato.service::StateDirectory-Group-mismatch-breaks-console-acme-cert-sharing` |

## Third-audit Phase A: managed rule-set pipeline

Interim, until T-03, T-04 and T-05 land: put a manual approval environment on
the `sign-and-push` job (or pause the schedule). With W-01 fixed, an
agent-edited rule set otherwise reaches a signature without a human in the loop.

### T-01: isolate the daily-CVE agent from credentials and egress

- Surface: `.github/workflows/daily-cve.yml` (`generate` job, install and
  "Run the daily CVE agent" steps).
- Condition: the pinned agent runs with `--auto` over advisory text an attacker
  influences; `OPENCODE_API_KEY` is in the process environment, tools inherit it,
  and the job has unrestricted egress.
- Change: give the provider credential only to the model transport, not to the
  child tool environment (a sidecar/proxy, or a tool runner that clears the
  environment). Restrict egress to the provider endpoint. Keep the job token
  read-only and out of the agent's environment. Allow `--auto` only for tools
  that cannot read the environment or the network.
- Tests: a workflow fixture that records the environment a bash tool call sees
  and asserts no secret is present; a dry run against a prompt-injected advisory;
  an assertion that the generate job holds no write permission.
- Acceptance: advisory text cannot turn the agent into a credential or token
  exfiltration path.

### T-02: pin the opencode installer

- Surface: `.github/workflows/daily-cve.yml` ("Install opencode" step).
- Condition: a mutable remote script is piped to `bash`; `OPENCODE_VERSION` only
  selects which upstream release that mutable script installs.
- Change: download the versioned archive, verify a committed SHA-256 (and the
  published signature when available), and install from the verified file. Fail
  closed on a mismatch. Replace the pipe with a checked download.
- Tests: a script test where a changed digest aborts the install; a workflow
  assertion that no `curl ... | bash` remains.
- Acceptance: no mutable remote script executes in the job that holds the
  provider key.

### T-03: validate the durable-memory docs

- Surface: `.github/workflows/daily-cve.yml` (verify and sign-and-push),
  `docs/cve-coverage.md`, `docs/engine-gaps.md`, and the local remediation skill
  that re-reads them.
- Condition: both files are committed after only a path allowlist; later
  automated and local agent runs treat them as trusted context.
- Change: add a deterministic schema and append-only gate (fixed header and
  column set, `CVE-\d{4}-\d{4,}` only, per-field length bounds, no HTML or
  instruction markers, and a byte-prefix check against `git show HEAD:<path>`).
  Alternatively, have the agent write to `target/` and let a maintainer merge.
- Tests: a deleted row, an injected marker row, a malformed CVE id, and a valid
  append; the gate must fail the first three and pass the last.
- Acceptance: an injected instruction cannot reach a committed file that a later
  agent treats as trusted.

### T-04: freeze the non-categories part of rules.example.yaml

- Surface: `.github/workflows/daily-cve.yml` (verify and sign-and-push),
  `scripts/check-rules-policy.py`.
- Condition: the allowlist constrains filenames, and the policy gate inspects
  only the `categories` block, so `sandbox`, `protection`, `admin_access`,
  `limits` and other top-level edits are signed and pushed.
- Change: in both jobs, require the non-categories bytes to be identical to
  `git show HEAD:rules.example.yaml`; only the `categories` block may differ.
- Tests: `sandbox: { mode: off }`, `protection.enabled: false`, an allowlist of
  `0.0.0.0/0`, and an `admin_access` edit each fail; a canonical category
  addition passes.
- Acceptance: the signed example file cannot change runtime configuration.

### T-05: make the rules policy gate see what the parser sees

- Surface: `scripts/check-rules-policy.py`, `scripts/test_check_rules_policy.py`,
  `src/yaml`.
- Condition: the hand-rolled scan uses `str.splitlines`/`str.strip` and breaks at
  indent 0, while the in-tree parser splits on `\n`/`\r\n` and treats only ASCII
  space as indentation. U+0085, U+2028, U+2029, vertical tab, form feed and NBSP
  can therefore separate or hide lines from the gate while the loader compiles
  an enabled `ALLOW` category. With W-01 fixed, such a candidate can now be
  signed.
- Change: remove the second YAML implementation. Preferred: a small
  `kunato rules-policy --check` helper built on `src/yaml` that emits category
  actions, so the gate and the loader share one parser. Minimal fallback: fail
  closed on any byte outside canonical `\n` indentation and any character that
  `str.splitlines`/`str.strip` treats specially.
- Tests: each whitespace and line-separator character before `categories:` and
  inside a plain scalar, the five earlier spellings, and the pristine
  `rules.example.yaml`/`dist/rules.yaml` positive control.
- Acceptance: no input the loader accepts can hide an enabled `ALLOW` category.

### T-06: contain blackbox `body_file`

- Surface: `blackbox/src/main.rs` (`read_body_file`, `parse_request`).
- Condition: the driver accepts absolute paths and `..`, follows symlinks, and
  reads the whole file; the corpus is agent-writable.
- Change: reject absolute paths and `ParentDir` components; canonicalize and
  require containment under the corpus directory; open with `O_NOFOLLOW` and
  require a regular file; cap the read at `max_body_bytes`. Apply the same rules
  to both lists.
- Tests: `..` escape, absolute path, symlink escape, FIFO, and an oversized file;
  one corpus line per case must make the gate fail.
- Acceptance: a corpus line cannot read outside its directory or unbounded
  bytes.

## Third-audit Phase B: release, upgrade and installer trust

### T-07: give the release signer independent provenance

- Surface: `scripts/sign-release.sh`, `.github/workflows/release.yml`.
- Condition: the signer downloads `SHA256SUMS` from the same mutable release it
  is signing, with no attestation or digest anchor and no format check.
- Change: have the build publish an artifact digest that the signer obtains
  independently (artifact attestation, or an operator-carried digest); verify
  `SHA256SUMS` against it; enforce the exact expected asset set, filename and
  SHA-256 format; include `install.sh` in the sums or bind it separately; print
  every digest for confirmation.
- Tests: a mutated sums file (unknown name, wrong digest, missing `install.sh`),
  a provenance mismatch, and a correct run.
- Acceptance: the signature covers the bytes the build produced, not bytes
  fetched from the channel it protects.

### T-08: bind upgrade assets to the release

- Surface: `src/upgrade.rs` (`verify_release_asset`, `run`,
  `installer_consumes_verified_checksums`, `ensure_not_downgrade`).
- Condition: assets are verified as independent blobs, with no signed tag, no
  timestamp floor and no default downgrade check, so a historical signed set can
  be replayed as root.
- Change: require a minisign trusted comment carrying the release tag and a
  signed timestamp; enforce a timestamp floor; pin the resolved redirect tag;
  run `ensure_not_downgrade` by default; accept only the installer named by the
  verified sums.
- Tests: replay of an older installer and sums -> rejected; tag mismatch ->
  rejected; downgrade -> rejected unless `--allow-downgrade`; the current
  release -> accepted.
- Acceptance: a historical signed asset set cannot be replayed as a current
  upgrade.

### T-09: reject an unsolicited `304`

- Surface: `src/rules_update.rs` (`fetch`, `update_candidate`).
- Condition: `fetch` does not record whether it sent a validator, and
  `update_candidate` treats any non-empty rules file, including the 62-byte
  unsigned starter file, as an installed authenticated set.
- Change: record whether `If-None-Match`/`If-Modified-Since` was sent; accept a
  `304` only when a validator was sent and the installed file matches the state
  (identity, size and signature timestamp). Treat the starter file as
  unauthenticated and force a body fetch.
- Tests: a first-run unsolicited `304`; a `304` with validators and a signed
  file; a `304` with validators over the starter file; a missing file.
- Acceptance: a rules cache can never remain on an unverified file because of a
  `304`.

### T-10: make the update state replay-safe

- Surface: `src/rules_update.rs` (`UpdateState::read`, `read_checked`,
  `update_due_with_roots` failure arm, `write_atomic`).
- Change: open with `O_NOFOLLOW`, `fstat` for a regular file, and read through a
  `take(MAX + 1)` cap. On the `--due` failure path, never rewrite a state that
  `read_checked` rejected; leave it intact and report. In `write_atomic`,
  serialise updaters with an exclusive lock and only unlink a non-regular entry
  after `symlink_metadata`, instead of deleting any inode that is not the one
  just written.
- Tests: a FIFO, a symlink and a growing file; an oversized state followed by a
  failed update keeps the floor; two concurrent updaters leave both committed
  files intact.
- Acceptance: no failure path destroys the signed rollback floor, and state
  reads are bounded to regular files.

### T-11: make installer ownership changes descriptor-based

- Surface: `scripts/install.sh` (`initialize_configuration`, around lines
  438-444 and 558-573).
- Condition: root runs `install -d`, `find -exec chown -h/chmod` and `chmod` on
  trees a service account can write, after the child symlink check, so a swapped
  component redirects the ownership change.
- Change: stop using path-based ownership and mode changes over service-writable
  trees. Open each target with `O_NOFOLLOW|O_DIRECTORY` (or `O_PATH`),
  `fchown`/`fchmod` on the descriptor, and create missing directories with
  `mkdirat`. Run the normalisation with the services stopped or before their
  first start.
- Tests: a planted symlink at each state path; the installer changes only the
  intended inode or aborts; no root `chown` follows a link.
- Acceptance: a compromised service cannot redirect a root ownership change.

### T-12: fail the reload closed on an empty managed rule set

- Surface: `src/config/mod.rs` (`load_rules_spec`), `src/config/watcher.rs`
  (`reload_with_sandbox`).
- Condition: a missing default file and any blank or 0-byte `rules_file` or
  `overrides_file` compile to an empty `RulesFileSpec` on every reload, so a
  truncated or transiently absent managed file silently disables the bundled
  rules.
- Change: treat an existing but empty `rules_file` or `overrides_file` as an
  error on reload, and a missing default path as an error once a previous
  snapshot had rules. Keep the empty-first-install exception only for startup
  with no file. Retain the previous snapshot on every such error.
- Tests: truncating the managed file rejects the reload and keeps the old rules
  enforced; deleting it after install rejects the reload; a first start without
  the file still starts with a warning.
- Acceptance: a transient empty or absent managed file cannot silently disable
  the rule set.

## Third-audit Phase C: inspection bypasses

### T-13: normalize the matrix-stripped administrative path

- Surface: `src/admin_access.rs` (`matches`, `matches_form`),
  `src/request_view.rs` (path forms).
- Condition: path forms are normalized before matrix parameters are stripped,
  and `matches` tests the stripped form without re-normalizing, so a container
  that strips `;` before resolving `..` routes a path the gate did not gate.
- Change: derive a stripped-then-normalized form (decode, strip matrix
  parameters, normalize dot segments, in that order) and test it for both
  inclusion and exclusion, alongside the existing forms.
- Tests: `/actuator/health/..;/env` and `/x/..;/admin` are gated;
  `/actuator;x/health` stays excluded; the existing preset cases pass.
- Acceptance: every form a servlet can route to an administrative handler
  matches the gate.

### T-14: keep JWT runs together across ignorable punctuation

- Surface: `src/jwt.rs` (`is_token_terminator`, `token_candidates`, the
  `eyJ`-anchored fallback).
- Condition: a run is split at JSON/form punctuation, but lenient origin base64
  decoders skip that punctuation inside a segment, so `eyJ...&...` never reaches
  `check_token`.
- Change: when a run starts with `eyJ` and carries a dot, retry the candidate
  with interior punctuation removed, and pass the first decodable header to
  `check_token`. Keep the linear single-pass scan.
- Tests: `eyJhbGci&OiJub25lIn0.e30.c2ln` is rejected; the `;` and tab variants
  are rejected; the uninterrupted control passes; the scan stays linear.
- Acceptance: punctuation inside a segment cannot hide a disallowed algorithm or
  claim.

### T-15: treat `unicode` as an uninspectable charset

- Surface: `src/decoding.rs` (`is_uninspectable_charset_name`,
  `NON_INSPECTABLE_CHARSETS`, `uninspectable_response_charset`).
- Condition: `unicode` (the WHATWG UTF-16LE label) is not matched, and the
  response variant disables the NUL fallback, so a BOM-less UTF-16LE response is
  matched as lossy UTF-8 and forwarded.
- Change: add `unicode` to the uninspectable set and enable the NUL fallback for
  response bodies. Audit the remaining WHATWG labels against the same list.
- Tests: a `charset=unicode` BOM-less UTF-16LE body is treated as uninspectable
  rather than matched; an ASCII control still matches.
- Acceptance: a charset the engine cannot decode cannot be lossily matched and
  then forwarded.

### T-16: fail closed on multipart GraphQL parts

- Surface: `src/graphql.rs` (multipart collector).
- Change: a part that may hold the operations document but fails UTF-8 or JSON
  parsing is `Incomplete` and blocking, not "no document". Key the rejection on
  every candidate part, not on whether any other part was analysed.
- Tests: a lone-surrogate `type` with a deep `query`; a body where no part
  parses; a valid multipart control.
- Acceptance: a multipart document the origin can parse cannot bypass the depth
  or introspection limits.

### T-17: inspect SAML in query and multipart channels

- Surface: `src/saml.rs` (`inspect`, `messages`, `is_saml_content_type`),
  `src/proxy/server.rs` (request query and multipart handling).
- Change: feed query parameters and multipart text fields into the same
  extractors, and extend the content-type predicate and marker prefilter to
  `multipart/form-data`.
- Tests: GET query `SAMLRequest` with a DTD; a POST query parameter; a multipart
  part; each returns the same blocking finding as the urlencoded control.
- Acceptance: every channel from which the origin can read a SAML message is
  inspected.

### T-18: reject XML encodings the analyzer cannot read

- Surface: `src/saml.rs` (`decode_message`, `Analyzer::run`).
- Change: parse the encoding pseudo-attribute of the decoded declaration. If it
  is not UTF-8 (or an explicitly supported transform), return a blocking
  uninspectable finding instead of an empty analysis.
- Tests: a UTF-7 declaration with escaped markup is blocked; a UTF-8 control
  passes; the UTF-16 BOM control is unchanged.
- Acceptance: a document the analyzer cannot interpret cannot pass as empty.

### T-19: account for `EncryptedAssertion`

- Surface: `src/saml.rs` (`Analyzer::element`, `Analyzer::finish`).
- Change: record `EncryptedAssertion` as an assertion carrier; apply the
  placement and multiple-carrier checks to it, and emit a finding for ciphertext
  the guard cannot inspect (mode-controlled).
- Tests: an encrypted assertion under a wrapper element is reported; two
  encrypted assertions are reported; a legitimate encrypted assertion follows
  the configured mode.
- Acceptance: an uninspectable assertion is never treated as absent.

### T-20: constrain XMLDSig transforms

- Surface: `src/saml.rs` (Reference and Transforms recording, `Analyzer::finish`).
- Change: allow only enveloped-signature and canonicalization transforms that
  cover the enclosing element. Any transform that narrows the node set (XPath,
  XSLT, base64) is a blocking finding.
- Tests: an XPath transform that excludes `Subject` is blocked; an
  enveloped + c14n control passes.
- Acceptance: a signature over a narrowed node set cannot satisfy the reference
  check.

### T-21: replace the charset denylist with a decode allowlist

- Surface: `src/decoding.rs` (`is_uninspectable_charset_name`, the charset map).
- Change: invert to an allowlist of charsets the engine decodes (UTF-8, ASCII and
  the explicitly supported legacy sets). Everything else, including all
  EBCDIC/IBM code pages, is uninspectable and fails closed. If a denylist stays,
  add the whole IBM/cp numeric range instead of a partial name list.
- Tests: IBM1025 and CP1141 are uninspectable; IBM037 and UTF-8 are controls.
- Acceptance: a body the engine cannot decode is never inspected as if decoded.

### T-22: align the redirect walker with the body depth budget

- Surface: `src/hardening.rs` (`redirect_in_json`), `src/decoding.rs`
  (structured-nesting limit).
- Change: use the same depth budget as the body guard, and return
  `Uninspectable` (fail closed) when it is exceeded instead of `None`.
- Tests: a redirect at depth 17 is a violation; the depth-128 boundary; a
  depth-129 body is uninspectable.
- Acceptance: nesting depth cannot hide a redirect parameter.

### T-23: canonicalize IDN hosts in the SSRF comparison

- Surface: `src/hardening.rs` (`canonical_host`).
- Change: apply UTS-46/punycode conversion to both the request host and the
  configured entry (or compare the punycode and Unicode forms), reusing the
  numeric IPv4 canonicalization.
- Tests: `bücher.example` matches `xn--bcher-kva.example`; a non-IDN host
  control.
- Acceptance: the configured and request spellings of one IDN host compare
  equal.

## Third-audit Phase D: availability and resource bounds

### T-24: bound HTTP/3 client unidirectional streams

- Surface: `src/proxy/h3_limits.rs` (`BoundedConnection::bidi`,
  `poll_accept_bidi`, `poll_accept_recv`).
- Condition: the declared-length frame guard covers accepted bidirectional
  streams only; `poll_accept_recv` forwards the raw `h3_quinn::RecvStream`, so a
  control stream buffers a declared frame payload before any size check.
- Change: wrap client-initiated unidirectional streams with the same
  declared-length guard before h3 buffers the payload, and reject on exceed.
- Tests: a unidirectional stream declaring 256 MiB and delivering 24 MiB is
  rejected with a flat RSS; a conforming control stream still works.
- Acceptance: no client-initiated stream can buffer past the head bound.

### T-25: bound the zstd frame loop

- Surface: `src/decoding.rs` (`decode_zstd_all`, `read_bounded`).
- Condition: every concatenated frame reinitialises the decoder with no frame
  or CPU budget, and a zero-length output room reports `Complete` instead of
  `Truncated`, so the header loop does not stop at the output limit.
- Change: cap the frame count and the total input consumed, return `Truncated`
  when the output limit is reached, and stop before reinitialising on a full
  buffer.
- Tests: 10^5 empty frames stay within a CPU bound; one full 8 MiB frame
  followed by empty frames is rejected with 413; a valid two-frame control is
  decoded.
- Acceptance: per-request CPU is bounded by input and output bytes, not by the
  frame count.

### T-26: move raw upload expansion off the async worker

- Surface: `src/proxy/server.rs` (raw upload inspection, around line 3466),
  `src/upload.rs` (`inspect_raw`).
- Condition: the raw path calls the synchronous gzip/ZIP expansion directly on
  the async task, without the upload semaphore, the blocking-pool handoff or the
  expansion accounting used by the multipart path.
- Change: acquire `upload_slots` and run `upload::inspect_raw` in
  `spawn_blocking`, and charge expansion output through `charge_inspection`, as
  the multipart sibling does.
- Tests: a 64 MiB raw gzip/ZIP expansion no longer stalls an interval tick; the
  slot accounting matches the multipart path; both paths bill expansion bytes.
- Acceptance: expansion runs on the blocking pool under the shared semaphore and
  is accounted.

### T-27: make the decoy JWT scan linear

- Surface: `src/decoy/token.rs` (`jwt_end`), `src/decoy/scan.rs`
  (`State::raw`).
- Change: compute the dots for a candidate once and advance past the scanned
  run, instead of rescanning from every `eyJ` marker.
- Tests: a 32 KiB `eyJ` repeat stays within a small CPU bound; a real token is
  still found.
- Acceptance: cost is linear in the scanned header value.

### T-28: bound console HTTP/1 writes and per-IP connections

- Surface: `src/console/server/mod.rs` (`serve_http1`, `ConsoleServer::run`,
  `stream_state`), `src/proxy/server.rs` (`bind_single_tcp_std`).
- Change: add a response write/flush timeout (and `TCP_USER_TIMEOUT` or
  `SO_SNDTIMEO`), a per-IP connection cap, and cancel the parent HTTP/1.1
  connection when the SSE slow-subscriber timeout fires, instead of dropping only
  the producer.
- Tests: a peer that never reads is released within the timeout; 128 stalled
  peers from one address cannot pin the global permits; the SSE slow subscriber
  is disconnected.
- Acceptance: a stalled console peer cannot hold a connection permit
  indefinitely.

### T-29: stop reserializing the snapshot per trimmed item

- Surface: `src/observations.rs` (`snapshot_at`).
- Change: shrink with one amortized pass (binary search over the item set,
  memoized encoded size) instead of re-encoding the whole bucket after every
  popped item; do the same for the decoy trim. Keep the output identical.
- Tests: 60 `snapshot_at` calls over a full high-cardinality bucket stay within
  a CPU budget; the exported JSON is byte-identical to the previous output for a
  non-over-budget bucket.
- Acceptance: export cost is linear in output size, not items times re-encodes.

### T-30: decide provenance for behavioural sequence evidence

- Surface: `src/protection/mod.rs` (`observe_response`, `observe_sequence`,
  `record_sequence`, the `DecoyEngagement` dimension),
  `src/decoy/mod.rs` (coupling).
- Condition: upstream 404s, rule blocks, admin-gate denials and decoy beacons
  count as source intent without provenance, so a third-party page a victim
  visits can supply both dimensions and ban the victim's IP.
- Change (recommended): exclude cross-site subresource provenance
  (`Sec-Fetch-Site: cross-site`) and CORS-immune signals from the sequence
  dimension, and require one interaction-bound dimension. Alternative: keep the
  behaviour and document the collateral-ban risk for NAT and shared addresses.
  This is a product decision, not a pure bug fix.
- Tests: twelve cross-site image 404s followed by a beacon do not ban; a
  same-origin attack chain still bans.
- Acceptance: a page the victim merely visits cannot ban the victim's address
  without a direct interaction signal.

## Third-audit Phase E: local privilege and sandbox

### T-31: make Landlock path rules descriptor-safe

- Surface: `src/sandbox/landlock.rs` (`add_path_rule`),
  `src/sandbox/policy.rs` (`canonical_existing`).
- Condition: a canonicalized path is reopened without `O_NOFOLLOW`, the `fstat`
  guard checks only `expect_dir && !is_dir`, and the root inode is not rejected,
  so a writer that controls a parent can swap the leaf and widen the ruleset.
- Change: open with `O_PATH|O_NOFOLLOW|O_CLOEXEC`; `fstat` and reject a symlink;
  require a directory when `expect_dir` and reject one when not; reject the root
  inode; attach `LANDLOCK_RULE_PATH_BENEATH` to that descriptor.
- Tests: a leaf swapped between canonicalization and open adds no rule; a
  file-to-directory swap; a `/` target.
- Acceptance: a local writer cannot redirect a Landlock grant.

### T-32: make sandbox path derivation match the kernel

- Surface: `src/sandbox/policy.rs` (`normalize_deep`, `check_proxy_reload`),
  `src/config/mod.rs` (`compile_geoip`).
- Change: resolve `..` only after symlink-aware canonicalization (or canonicalize
  each existing component), and canonicalize the `rules_file`, `overrides_file`
  and `geoip.database` leaves in `check_proxy_reload` as `config_file` already
  is.
- Tests: symlink-plus-`..` combinations produce the kernel's path; a reload whose
  canonical leaf differs is rejected.
- Acceptance: policy derivation and reload preflight agree with the kernel for
  every configured path.

### T-33: detect Stage-2 shadowing of Stage-1-only secrets

- Surface: `src/sandbox/policy.rs` (`for_proxy`, `for_console`),
  `scripts/install.sh` (manual TLS key and console token locations).
- Change: after computing the Stage-2 reads and writes, check each Stage-1-only
  secret against those directory grants and fail or warn when a secret is
  covered. Move the default console token and the manual TLS key outside the
  Stage-2 storage directories in the shipped layout.
- Tests: a plan whose TLS key sits under a readable directory is rejected or
  warned; a compliant layout passes.
- Acceptance: the documented Stage-2 revocation holds in shipped layouts or
  fails loudly.

### T-34: deny `pkey_mprotect` in denylist mode

- Surface: `src/sandbox/seccomp.rs` (`build_filter` `check_prot_exec`,
  `denied_syscalls`).
- Change: add `SYS_pkey_mprotect` (329 on x86_64, 288 on the asm-generic table)
  to the `PROT_EXEC` check and to the denylist so the W^X rule holds in every
  mode.
- Tests: BPF evaluation of `pkey_mprotect` with `PROT_EXEC` is denied and with
  non-executable protection is allowed; the allowlist profile is unchanged.
- Acceptance: W^X cannot be bypassed through `pkey_mprotect` in any mode.

### T-35: check the `socket(2)` protocol

- Surface: `src/sandbox/seccomp.rs` (`check_socket`).
- Change: load `args2` and allow only `0` and `IPPROTO_TCP` (plus the protocol the
  profile actually needs), rejecting `IPPROTO_MPTCP` and other protocols that
  Landlock ABI 4 TCP port rules do not cover.
- Tests: `socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)` is denied; TCP is allowed;
  `AF_UNIX` is unaffected.
- Acceptance: no socket outside the Landlock-covered protocols can be created.

### T-36: fail fast on an unmet `require` mode

- Surface: `src/sandbox/mod.rs` (`enter_stage1`, Linux branch).
- Change: mirror the non-Linux check: when `mode == Require` or
  `network == Require`, reject before Stage 1 initialisation unless the
  mechanisms are available; do not defer the rejection to `lock_stage2`.
- Tests: on a kernel without the required Landlock ABI, `require` fails before
  any initialisation write; `auto` still warns.
- Acceptance: a configured hard requirement is never silently deferred.

### T-37: make the EDR sandbox unconditional and fatal on config errors

- Surface: `src/main.rs` (`run_edr`).
- Change: remove the pre-sandbox `args.database.exists()` guard and call
  `SandboxPlan::for_edr` unconditionally; propagate `PreparedSpec` read and parse
  errors (fail closed) instead of falling back to `SandboxSpec::default()`; run
  `validate_sandbox`.
- Tests: the database unlinked between the old check and open still runs
  sandboxed; an invalid configuration is an error, not a default; an absent
  database gives a clear error.
- Acceptance: `kunato edr` cannot execute outside the sandbox because of a path
  race or a configuration typo.

## Third-audit Phase F: console, decoy, EDR, UI and packaging

### T-38: allowlist RDAP redirect targets

- Surface: `src/console/rdap.rs` (`follow`, `fetch`, `host_is_plausible`).
- Change: allow only the embedded bootstrap hosts (and explicit configuration)
  over HTTPS on port 443; reject every IP literal including bracketed IPv6,
  loopback and `.local` spellings, and non-global addresses.
- Tests: redirects to `127.0.0.1`, `[::1]`, `10.0.0.1`, `localhost.local` and
  `evil.example:8443` are rejected; the `apnic` to `arin` cross-registry redirect
  still works.
- Acceptance: a registry response cannot steer the console's HTTPS client to an
  internal endpoint.

### T-39: isolate the console session cookie

- Surface: `src/console/server/auth.rs` (session cookie),
  `src/console/server/mod.rs` (session routes), `src/proxy/forward.rs` (cookie
  forwarding).
- Change: use a console-specific cookie name (with the `__Host-` prefix when the
  console is served over TLS) and `SameSite=Strict`, and strip the console cookie
  from proxied requests and WebSocket handshakes. Because cookies ignore ports,
  the strip is the load-bearing part, not the cookie scope. Optionally bind the
  session to the client address as well; that can break mobile or NAT'd
  operators, so it is an owner decision.
- Tests: a console cookie is not forwarded upstream; a same-host, different-port
  origin request carries no console cookie; the configured session scope behaves
  as documented.
- Acceptance: console credentials never reach the protected origin.

### T-40: check the limiter before comparing bearer tokens

- Surface: `src/console/server/mod.rs` (`authorization`),
  `src/console/server/auth.rs` (`bearer_rejected`).
- Change: consult `Attempts::allow` before `token_matches`, so an
  over-limit address gets `429` without a comparison; count the failure; and
  propagate `Authorization::Limited` from `session_route` instead of mapping it
  to `false`.
- Tests: six wrong bearers return `429`; a correct bearer after the limit also
  returns `429`; the window reset restores access; `GET /api/v1/session` returns
  `429`.
- Acceptance: the console has no unlimited online guessing oracle.

### T-41: revalidate the console session on lifecycle events

- Surface: `ui/console-web/app.js`, console document headers.
- Change: serve the authenticated document with `Cache-Control: no-store`, and
  re-fetch `GET /api/v1/session` on `pageshow` (persisted), visibility and focus
  changes, and SSE loss; clear and lock rendered telemetry on failure.
- Tests: revoke the session server-side and restore from the back/forward cache;
  the telemetry is locked. Expiry revalidates; a live session is unchanged.
- Acceptance: a revoked session cannot read previously rendered telemetry from
  the client cache.

### T-42: gate decoy template links by ladder state

- Surface: `src/decoy/lure.rs` (`render`, `LureContext`), `src/decoy/mod.rs`
  (runtime render wrapper).
- Change: pass the ladder flag into `LureContext` and omit the webhook, beacon
  and export links when the ladder is inactive, matching `render_mirage_sink`.
- Tests: `ladder: false` templates contain no unowned endpoint; `ladder: true`
  is unchanged.
- Acceptance: a lure never advertises an endpoint the site does not own.

### T-43: restrict the SSH lure to known key names

- Surface: `src/decoy/lure.rs` (SSH key predicate).
- Change: match a fixed set (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` and
  their variants) and require a `.ssh` path segment; otherwise forward.
- Tests: `/id_custom` outside `.ssh` is forwarded; `/.ssh/id_rsa` is lured;
  `id_rsa.pub` is forwarded.
- Acceptance: a decoy family cannot shadow an arbitrary origin route.

### T-44: evaluate disabled decoy paths across every form

- Surface: `src/decoy/mod.rs` (`dispatch`, `ghost`).
- Change: collect disabled matches across every decoded and normalized form
  before classification, so a disabled path suppresses the family route for all
  of its forms.
- Tests: `/wp;x/.env` and the double-encoded variants stay disabled; an enabled
  path is still lured.
- Acceptance: a disabled preset path cannot be re-owned through an alternate
  form.

### T-45: report EDR window coverage

- Surface: `src/edr.rs` (`analyze`, `WindowData`, `TelemetryState`, notes).
- Change: compute covered minutes before the telemetry state; when the window
  has missing minutes, set the detectors to `unknown` and add a coverage note
  instead of reporting `quiet`.
- Tests: a 30-of-60-minute window is `unknown` with a note; a full window is
  normal; an empty window is `unknown`.
- Acceptance: a partial window cannot read as a complete one.

### T-46: align the service unit's group with the managed directory

- Surface: `packaging/kunato.service`, `scripts/install.sh` (cert layout),
  `packaging/kunato-console.service`.
- Condition: `Group=kunato` with `StateDirectory=kunato/acme` makes systemd
  recursively re-own the shared `kunato:kunato-certs` tree, removing the console's
  group access to the certificate.
- Change: follow the `kunato-rules-update.service` pattern: use the group that
  owns the managed directory, or drop `StateDirectory=` for `acme` and let the
  installer own the tree.
- Tests: a disposable systemd instance with dummy services keeps
  `certs/cert.pem` at `kunato:kunato-certs` after the proxy starts.
- Acceptance: starting the proxy does not break the console's certificate
  access.

## Third-audit validation results (V-01, wave 1)

**Environment.** 2026-12-06, `bubblewrap 0.9.0`, source `v0.32.3` copied to a
scratch tree under `target/audit-v01/`. The sandbox used
`--ro-bind / / --dev /dev --proc /proc --unshare-net --unshare-pid
--die-with-parent --clearenv` with a writable scratch bind, a three-variable
environment, and no network. Proof: `curl https://1.1.1.1` fails, a loopback
bind succeeds, and the source tree stays read-only. Tests were added only to the
scratch copy; no repository source was modified. Builds and tests ran offline
with `cargo test --offline --locked`.

**Reproduced (17).**

| Item | Observation |
|---|---|
| T-04 | `scripts/check-rules-policy.py` exits 0 and `kunato --validate` exits 0 on a copy with `sandbox: { mode: off }` and `console.enabled: true` added; neither job compares the non-categories bytes with `HEAD`. |
| T-05 | A `# note` line carrying U+2028 before `categories:` hides an enabled `ALLOW`: the gate exits 0 (control without the separator exits 1), the loader accepts the file, and a live request with `X-Policy: letmein` returns upstream `200` where the same path without the header returns `403`. |
| T-09 | `not_modified_with_an_unsigned_starter_file_is_accepted`: a `304` with validators over a non-empty, unverified starter file records `NotModified` success. |
| T-12 | `empty_rules_file_compiles_to_an_empty_spec`: a 0-byte or blank `rules_file` compiles to an empty `RulesFileSpec`. |
| T-13 | `matrix_stripped_administrative_path_is_not_gated`: `/x/..;/admin` does not match `^/admin`, while `/admin` does. |
| T-14 | `punctuation_inside_a_segment_hides_the_token`: the punctuated token is not reported, the uninterrupted control is (scanner level). |
| T-15 | `unicode_label_is_classified_inspectable`: `charset=unicode` is not uninspectable and the response variant returns `None`. |
| T-17 | `multipart_saml_is_not_inspected`: `is_saml_content_type` is false for multipart and the form control is inspected. The query channel is absent by interface (`inspect` sees the body only). |
| T-18 | `utf7_encoding_declaration_hides_the_markup`: the UTF-7 declaration yields no findings; the ASCII control yields `Doctype`. |
| T-21 | `ebcdic_code_pages_are_classified_inspectable`: IBM1025/CP1141/IBM1112 are not uninspectable; IBM037 is. |
| T-22 | `redirect_at_17_wrappers_is_not_reported`: depth 16 reports `Redirect`, depth 17 reports nothing. |
| T-23 | `unicode_idn_host_is_not_matched`: the Unicode spelling misses `xn--bcher-kva.example`; the punycode control matches. |
| T-25 | 800,000 concatenated 9-byte empty frames (7.2 MB) decode in 0.62 s of CPU; cost grows with the frame count, not the output size. |
| T-34 | `pkey_mprotect_bypasses_the_wx_guard`: `pkey_mprotect(PROT_EXEC)` is `ALLOW` in denylist mode while `mprotect(PROT_EXEC)` is `EPERM`. |
| T-35 | `mptcp_socket_is_allowed`: `socket(AF_INET, SOCK_STREAM, 262)` is `ALLOW`; TCP is also allowed. |
| T-38 | `bracketed_ipv6_is_plausible`: `[::1]` and `[fd00::1]` pass `host_is_plausible`; `127.0.0.1`, `localhost` and `.local` are rejected. |
| T-40 | `a_correct_bearer_is_accepted_after_the_failure_limit`: after `MAX_FAILURES` failures the limiter trips, yet the correct token is still accepted without a comparison gate. |

**Fixed after wave 1 (9).** T-04, T-05, T-07, T-09, T-12, T-13, T-24, T-25 and
T-26 now carry a regression test in the repository (T-07, T-24 and T-26 are
defensive fixes; their pre-fix behavior was not reproduced). The scratch test names in the table describe
the pre-fix observations; the status table records the fix and its current
test. The other 12 reproduced records keep their observation.

**Scope of these results.** T-05, T-09, T-12, T-13 and T-04 are end-to-end
enough to treat the code path as confirmed. T-14, T-15, T-17, T-18, T-21, T-22,
T-23, T-25, T-34, T-35, T-38 and T-40 confirm the Kunato-side behavior; whether
the origin or deployment turns it into a boundary violation remains the
documented deployment fact. T-34 and T-35 are BPF-filter evaluations, not kernel
enforcement observations.

**Not run or blocked (29).** T-01, T-02, T-03, T-06, T-07, T-08, T-10, T-11,
T-16, T-19, T-20, T-24, T-26, T-27, T-28, T-29, T-31, T-32, T-33, T-36, T-37,
T-39, T-41, T-42, T-43, T-44, T-45, T-46, T-30. Blockers are root (T-11),
systemd as PID 1 (T-46), a raw HTTP/3 peer (T-24), the pinned opencode agent and
release credentials (T-01, T-02, T-07, T-08), the separate blackbox crate
(T-06), a design/layout check (T-33), an owner decision (T-30), or a
not-yet-written integration harness (the rest).

## Third-audit hardening notes

The 207 non-finding notes stay in the run's `coverage-ledger.json`. Import the
cheap subset into the existing Second-audit Phase E backlog instead of
duplicating it here; the recurring themes were bounded reads, fail-closed error
handling, symlink-safe file operations, tighter timeouts, test coverage and CI
pinning. They are not findings and carry no priority.

## Third-audit verification gate

Run, in order:

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
./scripts/check-deny.sh
cargo test
cargo fmt --manifest-path blackbox/Cargo.toml
cargo clippy --manifest-path blackbox/Cargo.toml --all-targets -- -D warnings
./scripts/blackbox-test.sh
./scripts/check-rules-compat.sh
python3 scripts/test_check_rules_policy.py
python3 scripts/test_check_rules_config_unchanged.py
python3 scripts/test_blackbox_gate.py
```

Then:

1. V-01 wave 1 is complete (17 reproduced; see "Third-audit validation
   results"). Wave 2 covers the remaining 29 with the blockers listed there.
2. Re-run the bounded reproductions for every P1 item before fixing it: the
   policy-gate separator cases, the non-category rule edit, a `304` over an
   unsigned file, the truncated `rules.yaml` reload, the actuator matrix path,
   the HTTP/3 unidirectional stream, the zstd frame flood, and the raw archive
   expansion.
3. Record the final per-item evidence in the status table, including refuted
   records.


## Third-audit implementation status

V-01 wave 1 is complete: 17 records were reproduced. Nine leads are fixed
(T-04, T-05, T-07, T-09, T-12, T-13, T-24, T-25, T-26), one is partially fixed
(T-11), and 11 reproduced records remain open. The other 26 are not run (21),
source-reviewed (2), blocked (1), or an owner decision (1).
`reproduced` means a bounded local observation of the claimed Kunato-side
behavior; `fixed` means the source change and its regression test are in the
tree; `partial` means the mitigation landed but the acceptance criterion still
needs the blocked root-level observation; `source-reviewed` means a
deterministic source fact without execution; `blocked` means the decisive
observation needs root or systemd.

| ID | Status | Evidence |
|---|---|---|
| V-01 | done | Sandbox proven; wave 1 completed |
| T-01 | not run | Needs the pinned agent and a provider stub |
| T-02 | source-reviewed | `curl -fsSL https://opencode.ai/install \| bash`, no digest (workflow) |
| T-03 | source-reviewed | Docs staged by path allowlist; no schema or append-only gate |
| T-04 | fixed | `scripts/check-rules-config-unchanged.py` requires the non-categories bytes to equal `HEAD`; both jobs run it and `scripts/test_check_rules_config_unchanged.py` covers prefix, suffix, appended, inserted, missing, and trailing-key cases |
| T-05 | fixed | `canonical_text` rejects Unicode line breaks/whitespace and bare CR before the structural scan; the crafted U+2028 bypass now exits 1, the pristine files pass, and `scripts/test_check_rules_policy.py` covers the separators |
| T-06 | not run | Needs the separate blackbox crate build |
| T-07 | fixed | The Release workflow attests `SHA256SUMS` (`actions/attest-build-provenance`, pinned) and `sign-release.sh` verifies it with `gh attestation verify`, validates the digest/asset shape, and refuses unattested files; `scripts/test_release_signing.py` covers the workflow, signer, and validator cases |
| T-08 | not run | Needs a signed fixture and a dummy origin |
| T-09 | fixed | `fetch` reports whether a validator was sent and a 304 needs a verified signature timestamp; `an_unsolicited_304_is_rejected`, `not_modified_with_an_unsigned_starter_file_is_rejected`, and the updated missing-file/valid-304 tests cover it |
| T-10 | not run | Needs a FIFO/concurrency harness |
| T-11 | partial | Services stop before the first state mutation, managed paths are checked for symlinks before `install -d`, and recursive fixups use `find -execdir` with `chown -h` plus a symlink guard on `chmod`; `scripts/test_installer_safety.py` checks the ordering and exercises the helper. Descriptor-relative `fchownat`/`fchmod` and the root-level observation remain |
| T-12 | fixed | `load_rules_spec` fails an existing but blank managed file and still allows a blank overrides file; `an_empty_managed_rule_file_is_rejected` covers both |
| T-13 | fixed | `path_forms` strips servlet matrix parameters before normalizing dot segments; `matrix_parameters_are_removed_before_dot_segments` and `matrix_parameters_are_stripped_before_dot_segment_resolution` cover it |
| T-14 | reproduced | Punctuated token is not scanned (scanner level) |
| T-15 | reproduced | `charset=unicode` is not uninspectable |
| T-16 | not run | Multipart GraphQL fixture pending |
| T-17 | reproduced | Multipart SAML is not inspected; query is body-only |
| T-18 | reproduced | UTF-7 declaration yields no findings |
| T-19 | not run | EncryptedAssertion fixture pending |
| T-20 | not run | XMLDSig transform fixture pending |
| T-21 | reproduced | IBM1025/CP1141 treated as inspectable |
| T-22 | reproduced | Redirect at depth 17 is not reported |
| T-23 | reproduced | Unicode IDN host does not match punycode |
| T-24 | fixed | `BoundedUniRecv` classifies client unidirectional streams from the type varint and applies the frame-length guard to the control stream; QPACK streams pass through. `unidirectional_stream_types_are_classified` and `a_control_stream_frame_over_the_limit_is_rejected` cover the parser |
| T-25 | fixed | `decode_zstd_all` caps concatenated frames at 256, rejects a non-progressing frame, and `read_bounded(0)` reports truncation; `zstd_frame_flood_is_rejected` and `zstd_output_limit_at_a_frame_boundary_is_truncated` cover it |
| T-26 | fixed | raw upload inspection now takes `upload_slots`, runs in `spawn_blocking`, and reports `upload_inspection_active`; `raw_upload_expansion_does_not_block_the_async_runtime` keeps a GET responsive during expansion |
| T-27 | not run | Needs the decoy observation harness |
| T-28 | not run | Needs a stalled-client integration test |
| T-29 | not run | Needs a timing harness |
| T-30 | owner decision | Product decision; not reproduced |
| T-31 | not run | Needs a deterministic swap harness |
| T-32 | not run | Needs a symlink path fixture |
| T-33 | not run | Design and layout check pending |
| T-34 | reproduced | `pkey_mprotect(PROT_EXEC)` is ALLOW |
| T-35 | reproduced | MPTCP socket (protocol 262) is ALLOW |
| T-36 | not run | Needs a kernel without the required ABI |
| T-37 | not run | Needs the EDR subcommand harness |
| T-38 | reproduced | Bracketed IPv6 passes `host_is_plausible` |
| T-39 | not run | Needs a proxy/console cookie test |
| T-40 | reproduced | Correct bearer accepted after the limit |
| T-41 | not run | Browser/UI harness pending |
| T-42 | not run | Decoy render fixture pending |
| T-43 | not run | Decoy dispatch fixture pending |
| T-44 | not run | Decoy dispatch fixture pending |
| T-45 | not run | EDR store fixture pending |
| T-46 | blocked | Needs systemd as PID 1 and dummy units |
