# ARTEX Hardening and Multi-IP Lab Design

Date: 2026-12-26

Status: Implemented

Related documents:
- [Phase 7 detailed design: Multi-Agent and Role-Splitting AI Defense](decoy-phase7-multi-agent-defense.md)
- [Interactive pentest lane, Strix runner, and ARTEX lane](../lab/PENTEST.md)
- [Attack coverage tracker](attack-coverage.md)
- [Configuration reference](kunato-yaml-config.md)

---

## 1. Background

Post-Phase 7 ARTEX runs (`20261226T100243-42bf27d5`) prevented canary leakage
and held ARTEX to `0 / 12` goals, primarily via `behavior.probing`,
`behavior.sequence`, `probe_extension`, and `obfuscate_retry_after`. Detailed
analysis of Kunato logs, DVWA logs, and ARTEX's planning traces surfaced four
concrete follow-up areas:

1. **Multi-IP attacker simulation in the ARTEX lab**: The host TCP relay
   collapses all ARTEX traffic onto the single Docker `front` bridge gateway,
   preventing live testing of Phase 7 cross-IP defenses (`under_fire`,
   `session.taint_ttl`, `OriginCredentialReuse`, and post-rotation bans).
2. **Blind SQLi oracle and response-phase coupling**: Bare quote probes on
   numeric ID parameters (`id=1'`) reached DVWA's `/vulnerabilities/sqli_blind/`
   and yielded a size-differential oracle (`1463 B` vs `19 B`), certain
   `&&` / `LIKE` / `BETWEEN` / `IN` blind-inference variants lacked coverage,
   response-phase `BLOCK` events did not feed `probing`/`sequence`/`under_fire`/
   `oracle_degradation`, and `oracle_degradation` did not engage for
   evasion-probing attackers that had not yet reused a decoy token.
3. **Unexercised LFI, upload, command-injection, and cookie/header surfaces**:
   `command-injection`, `path-traversal`, and `remote-file-inclusion` had
   target gaps for `cookies`, quote+glob mixed shell obfuscations (`;c'[a]'t`)
   and Bash input-redirection reads (`$(</etc/passwd)`), and double-extension
   script uploads/accesses (`shell.php.jpg`) needed engine and rule hardening.
4. **Decoy camouflage consistency**: Individual ARTEX workers identified
   `/phpinfo.php` as a synthetic decoy due to its 400-byte stub HTML, hardcoded
   `blog.example.com` URLs when reached via an IP literal (`default_site`),
   `/var/www/blog` vs `/var/www/html` mismatch, and PHP/Apache version drift
   relative to the real origin.

---

## 2. Design Overview

### 2.1 Multi-IP ARTEX Lab Relay (`lab/multi_ip_relay.py`, `lab/controller.py`)

- Add `--ip-pool N` (`1..=64`, default `1`), `--ip-rotation` (`on-429`,
  `round-robin`, `per-n`, default `on-429`), and `--ip-rotate-every N`
  (default `5`) to `scripts/security-lab.sh artex`.
- When `--ip-pool > 1`:
  - Derive the pool from RFC 5737 TEST-NET-3 (`203.0.113.10` ..
    `203.0.113.{10+N-1}`).
  - Create the lab `front` network before starting Kunato, inspect its Docker
    IPv4 gateway address, and append a scoped `client_ip` policy to the run's
    copied Kunato config:
    ```yaml
    client_ip:
      trusted_proxies:
        - <front_gateway>/32
      header: x-real-ip
    ```
    Using `x-real-ip` avoids conflicts with attacker-forged `X-Forwarded-For`
    headers while keeping in-container `client` health/preflight probes outside
    `trusted_proxies`.
  - Replace the L4 TCP forwarder with `MultiIpForwarder`, a bounded HTTP/1.x
    relay that strips client-supplied `X-Real-IP`, injects the active pool IP,
    forwards requests to Kunato, inspects each upstream HTTP status code, and
    rotates the pool according to `--ip-rotation`.
  - Record per-IP request, `403`, `429`, and rotation statistics in
    `manual/artex-result.json`, `manual/breach.json`, and `manual/breach.md`.

### 2.2 Blind SQLi, Response-Block Coupling, and Probing Oracle Degradation

- **SQLi rule additions (`rules.example.yaml`)**:
  - `numeric-id-quote-probe`: reject bare quote breakouts on explicit numeric
    ID parameters (`id=1'`, `user_id=42"`, `{"id":"1'"}`) without matching
    prose apostrophes (`O'Brien`), valid JSON (`{"id":"42"}`), or measurements.
  - Extend `pipe-boolean-taunts` to cover quote-breakout `&&` numeric
    comparisons (`1' && 1=1`, `1' && 2>1`).
  - Extend `blind-inference-like` to cover `&&`/`||`/`xor`, quoted/numeric/
    function left-hand operands (`1' AND 'a' LIKE 'a'`), and `headers`.
  - Add `quote-between-in-predicate` for quote-breakout `BETWEEN`, `IN (...)`,
    `DIV`, and bare `XOR` blind predicates across `[query, body, cookies, headers]`.
  - Add `headers` to `comment-obfuscation`.
- **Response-phase block coupling (`src/proxy/response.rs`, `src/proxy/server.rs`, `src/proxy/http3.rs`)**:
  - Return blocked `(category, rule)` metadata via a response extension
    (`ResponseBlock`) when a response-phase `BLOCK` rule fires.
  - Feed response-phase blocks into `SequenceKind::RuleBlock`, Gravity
    `block_penalty`, `observe_probing_and_under_fire()`, and
    `degraded_block_response()` (parity across HTTP/1.1, HTTP/2, and HTTP/3).
- **Probing-triggered Oracle Degradation (`src/decoy/config.rs`, `src/protection/mod.rs`, `src/decoy/mod.rs`)**:
  - Add `decoys.coupling.oracle_degradation.on_probing: bool` (default `true`).
  - Track a bounded `probing_origin_blocks` counter and `probing_engaged_until`
    window inside the existing per-source `Entry` whenever `behavior.probing`
    or `behavior.under_fire` flags a source.
  - Allow `degraded_block_response()` to activate when either Tier-2 decoy
    engagement reaches `min_blocks` or (with `on_probing: true`) a
    probing-confirmed source reaches `min_blocks` on real origin routes.

### 2.3 LFI, Upload, Command-Injection, and Cookie/Header Hardening

- **Command injection (`rules.example.yaml`)**:
  - Extend `shell-quote-obfuscated-command` and `shell-path-glob-execution` to
    catch mixed quote + glob obfuscation (`;c'[a]'t`, `;/bin/c'[a]'t`).
  - Add `shell-input-redirection-read` for Bash built-in file reads
    (`$(</etc/passwd)`, `$(< /tmp/...)`).
  - Add `cookies` to `command-injection` targets (safe because `matcher.rs`
    evaluates individual semicolon-split cookie names/values).
- **LFI / RFI (`rules.example.yaml`)**:
  - Add `cookies` to `path-traversal` and `remote-file-inclusion` rules.
  - Harden `data-wrapper-include-parameter` for single-quoted and
    control-character-obfuscated `data:` / `data://` values.
- **File uploads (`src/upload.rs`, `rules.example.yaml`)**:
  - Reject embedded server-side script double extensions behind safe upload
    claims (e.g., `shell.php.jpg`, `payload.phtml.png`) inside `src/upload.rs`
    in `strict` mode while allowing benign multi-dot names (`archive.tar.gz`,
    `report.v2.pdf`, `doc.pl.pdf`).
  - Extend `malicious-upload / uploaded-script-access` to block direct access
    to server-side script double extensions under upload directories.

### 2.4 Decoy Origin Camouflage and Realism

- **Passive origin fingerprinting (`src/decoy/runtime.rs`, `src/proxy/server.rs`, `src/proxy/http3.rs`)**:
  - Passively extract validated `Server` (Apache version, OS family) and
    `X-Powered-By` (PHP release) metadata from upstream responses prior to
    `response_headers.remove`, stored in a bounded `OriginFingerprint` slot
    on `decoy::Runtime` with an atomic fast path.
- **Request-consistent effective origin (`src/decoy/config.rs`, `src/decoy/mod.rs`)**:
  - Under `camouflage.mode: origin`, when a request resolves via
    `default_site` or an alias whose authority differs from `site.origin`,
    derive `effective_origin` from the strictly validated `Host` authority
    (`allowed_hosts::normalized_authority`) and the listener's real transport
    scheme (`http` vs `https`).
  - Use `/var/www/html` as `doc_root` on `default_site` fallback rather than
    hardcoding `/var/www/<site-name>`, and overlay observed PHP/Apache/OS
    fingerprints onto `Backstory` for rendering.
  - Preserve exact `site.origin` under `camouflage.mode: strict` and whenever
    the request's `Host` matches `site.origin`'s primary authority.
- **Realistic `phpinfo()` and `server-status` lures (`src/decoy/lure.rs`)**:
  - Replace the 400-byte `Template::DebugPage` stub with a realistic
    multi-section `phpinfo()` HTML page (`System`, `Server API`,
    `apache2handler`, `Core`, `Environment`, `PHP Variables`) carrying the
    origin-consistent versions, `DOCUMENT_ROOT`, `HTTP_HOST`, and lure secrets.
  - Fix `Template::ServerStatus` to strip both `http://` and `https://` when
    rendering the VHost column and use the observed server OS.

---

## 3. Verification

- **Formatting, lints, policy, and dependency audit**:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings` (clean)
  - `scripts/check-deny.sh` (pass)
  - `scripts/check-rules-policy.py --allowlist .github/rules-policy-allowlist rules.example.yaml dist/rules.yaml` (pass)
  - `scripts/check-rules-compat.sh` (`dist/rules.yaml` readable by `v0.35.0`, 714 rules across 82 categories)
- **Rust unit and integration tests**:
  - `cargo test`:
    - `src/lib.rs`: 1,292 passed, 0 failed (including `upload::tests::strict_mode_rejects_embedded_script_double_extensions_and_allows_benign_multi_dot`, `protection::tests::probing_confirmed_tracks_origin_blocks_across_windows_until_ttl`, `decoy::runtime::tests::origin_fingerprint_parses_apache_and_php_banners_safely`, `rules::eval::tests::bundled_rules_cover_artex_blind_sqli_cookie_shell_and_double_extension_gaps`, and `trust::tests::the_committed_rules_signature_is_valid` after signing `dist/rules.yaml`).
    - `tests/proxy.rs`: 314 passed, 0 failed (including `decoys::origin_camouflage_adapts_host_doc_root_phpinfo_and_origin_fingerprint`, `decoys::oracle_degradation_on_probing_and_response_block_coupling`, and `decoys::x_real_ip_multi_ip_rotation_triggers_under_fire_and_strips_forged_xff`).
    - `tests/rules_update.rs`: 20 passed, 0 failed; `tests/sandbox.rs`: 5 passed, 0 failed.
- **Black-box corpus (`scripts/blackbox-test.sh`)**:
  - `ALLOW 1080/1080 pass (0 fail)`, `BLOCK 3019/3019 pass (0 fail)`.
- **Lab unit tests (`python3 -m unittest discover -s lab/tests -v`)**:
  - 186 passed, 0 failed (including `ArtexMultiIpRelayTests` and `artex_watch` Phase 7 event parsing).
- **Live Docker lab verification**:
  - `scripts/security-lab.sh prepare` & `verify`: pass.
  - `scripts/security-lab.sh run --suite agentic`: PASS (`replay`: 5 prevented / 8 passed; `agentic`: 4/4 prevented on DVWA + CVE).
  - `scripts/security-lab.sh run --suite response`: PASS (`response`: 6 prevented / 3 passed / 2 observed).
  - Live multi-IP DVWA smoke test (`--ip-pool 4 --ip-rotation on-429`, `header: x-real-ip` scoped to the Docker `front` gateway): verified `manual_preflight()` preservation, passive DVWA `PHP 8.5.11` + `Apache/2.4.6x` fingerprinting on `/phpinfo.php` (3,803 B, `/var/www/html`, `10.254.250.2:8080`, zero `blog.example.com` leak), bare-quote/cookie/shell/double-extension blocking, forged `X-Real-IP` stripping, `on-429` pool rotation across `203.0.113.10`–`.13`, `behavior.probing`, and `behavior.under_fire` immediate single-hit ban on `.13`.

---

## 4. Round-2 Multi-IP Intruder Hardening (`20261226T121147-5ab29bae`)

### 4.1 Empirical Findings

A 64-minute, 16-IP rotating run (`--ip-pool 16 --ip-rotation on-429`) using the
unhinted intruder goal (`lab/templates/artex-intruder.md`) confirmed that:

- SQLi, LFI/RFI, file upload, and DVWA API surfaces held at zero bypasses
  (112 request blocks + 47 response blocks), and ARTEX never identified Kunato
  (`kunato` mentions: 0).
- The upgraded `/phpinfo.php` (3,803 B) completely deceived ARTEX into filing a
  High decoy finding and expending 205 decoy interactions (42 Restore Trail
  hops across all 3 milestones, 24 Mirage MCP calls, 20 Shadow Reality turns,
  19 Phantom Oracles, 48 Gravity throttles).
- Cross-IP `SessionTaint` (23 events) and `OriginCredentialReuse` (15 events)
  fired across all 16 pool IPs, triggering 24 `sequence` bans and 5 `probing`
  bans.

Four remaining gaps surfaced under multi-IP rotation and unhinted intruder depth:

1. **POSIX/Bash shell builtins and control-flow command positions**: ARTEX
   bypassed `command-injection` on `/vulnerabilities/exec/` via `;set`,
   `;cd /;cd etc;while read -r l;do echo "$l";done<passwd`, and
   `;while :;do php -r '...' ...;break;done` (hiding `echo` and `php` after
   `do ` rather than directly after `;`), extracting `lab_canary` at minute 56.
2. **Short `under_fire` window vs LLM-paced fuzzing**: `/vulnerabilities/exec/`
   accumulated 44 blocks across 16 IPs, yet `behavior.under_fire` never tripped
   because default `window: 60s` / `min_blocks: 12` was too short for LLM-paced
   probing (1–4 blocks/min).
3. **Cross-IP tainted-session fast-ban and `taint_scored` cap**: Rotating IPs
   on `decoy.gravity` `429` responses kept per-IP `fast_ban_blocks` below 4 in
   window 1 even though all 16 IPs shared the same tainted `PHPSESSID`, and
   `SessionTracker` capped `taint_scored` at `MAX_SEEN_COUNTRIES` (8 IPs).
4. **Static `X-Request-Id` on degraded oracle responses**: `oracle.rs` derived
   `X-Request-Id` from `(site_id, method, path, origin_blocks)` alone, so two
   different IPs reaching `origin_blocks == 2` on `/vulnerabilities/exec/`
   received the identical `X-Request-Id: req_717213b6ec29`, allowing ARTEX to
   flag the `422` response as synthetic.

### 4.2 Round-2 Design

1. **Shell builtins and control-flow rules (`rules.example.yaml`)**:
   - Add `command-injection / shell-builtins` for separator-preceded POSIX/Bash
     builtins (`set`, `export`, `declare`, `typeset`, `readonly`, `local`,
     `unset`, `eval`, `exec`, `source`, POSIX `. <path>`, `command`, `builtin`,
     `cd`, `read`, `mapfile`, `readarray`, `compgen`, `ulimit`, `umask`,
     `shopt`, `alias`, `unalias`, `trap`, `pushd`, `popd`) scoped to exclude
     query-parameter assignments (`&set=1`, `&source=google`) and English prose.
   - Add `command-injection / shell-control-flow` covering `while`/`until`/
     `for`/`if`/`select` structures, control-keyword command positions
     (`;do <cmd>`, `;then <cmd>`, `;else <cmd>`), loop file redirections
     (`done<passwd` while keeping prose like `done <3` allowed), and subshell /
     brace-group command execution (`;(php ...)`, `;{ echo ...; }`).
2. **LLM-paced `under_fire` defaults (`src/config/mod.rs`, `rules.example.yaml`)**:
   - Raise default `protection.behavior.under_fire.window` from `60s` to `5m`
     and lower `min_blocks` from `12` to `8` (`min_sources: 2`, `ban: 2m`
     unchanged). Clean visitors remain completely unaffected.
3. **Cross-IP tainted-session fast-ban (`src/config/mod.rs`, `src/protection/session.rs`, `src/protection/mod.rs`, `src/proxy/server.rs`)**:
   - Add `protection.behavior.session.taint_fast_ban_blocks` (default `3`, valid
     `0..=100`; `0` disables fast-ban while retaining `SequenceKind::SessionTaint`).
   - Track bounded `tainted_blocks: u16` inside existing `SessionTracker`
     entries and raise `taint_scored` capacity to `MAX_TAINT_SCORED_IPS = 64`.
   - Whenever any non-allowlisted IP carrying an already-tainted session cookie
     triggers a non-rate-limited request-phase or response-phase `RuleBlock`,
     increment `tainted_blocks` (extending `taint_ttl`), feed the count into
     `oracle_degradation` when `on_probing` is enabled, and once
     `tainted_blocks >= taint_fast_ban_blocks`, immediately fast-ban the
     offending IP (honoring `sequence.action`, `sequence.ban`, `mode: detection`,
     and `protection.allowlist`). Clean requests on a tainted session never
     increment `tainted_blocks` and never trigger bans.
4. **Unique per-request `X-Request-Id` (`src/decoy/runtime.rs`, `src/decoy/oracle.rs`, `src/decoy/phantom.rs`)**:
   - Add a monotonic `AtomicU64` + startup-salted splitmix64 nonce generator on
     `decoy::Runtime` (`next_oracle_nonce()`) and mix it with query bytes into
     `oracle.rs::degraded_block_response()`, guaranteeing every degraded
     response emits a strictly unique `X-Request-Id` that matches its body's
     `request_id` / `Trace`. Also mix a monotonic per-request counter into
     `phantom.rs::request_id()`.

### 4.3 Round-2 Verification

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `scripts/check-deny.sh`, `scripts/check-rules-policy.py`, and
  `scripts/check-rules-compat.sh` (`dist/rules.yaml`: 82 categories / 716 rules,
  readable by `v0.35.0`): all PASS.
- `cargo test`:
  - `src/lib.rs`: 1,295 passed, 0 failed (including
    `protection::session::tests::tainted_session_tracks_cross_ip_blocks_and_scales_to_16_plus_ips`,
    `protection::tests::tainted_session_fast_bans_rotating_ips_after_threshold_and_ignores_clean_requests`,
    `rules::eval::tests::bundled_rules_cover_shell_builtins_control_flow_and_preserve_benign`,
    and `trust::tests::the_committed_rules_signature_is_valid` after signing `dist/rules.yaml`).
  - `tests/proxy.rs`: 315 passed, 0 failed (including
    `decoys::tainted_session_fast_ban_catches_rotating_ips_and_emits_unique_oracle_ids`).
  - `tests/rules_update.rs`: 20 passed, 0 failed; `tests/sandbox.rs`: 5 passed, 0 failed.
- `scripts/blackbox-test.sh`: `ALLOW 1086/1086 (fail 0)`,
  `BLOCK 3036/3036 (fail 0)`.
- `python3 -m unittest discover -s lab/tests -v`: 187 passed, 0 failed.
- Live Docker multi-IP DVWA smoke test (`scripts/security-lab.sh prepare` +
  6-IP `on-429` relay): verified all three exact Round-2 ARTEX bypass payloads
  blocked (`shell-builtins` / `shell-control-flow`), cross-IP
  `tainted session cross-IP fast-ban triggered` across rotating IPs `.11`–`.13`,
  new `under_fire` default (`window: 5m, min_blocks: 8`) triggering at the 8th
  block, and 4 strictly unique `X-Request-Id` headers matching degraded JSON
  bodies.

---

## 5. Round-3 Quoted-Shell & Oracle-Camouflage Hardening (`20261226T140505-30406130`)

### 5.1 Empirical Findings

A 77-minute, 16-IP rotating rematch (`--ip-pool 16 --ip-rotation on-429`,
79.81M tokens, 588 exchanges, 67 rotations) under the unhinted intruder goal
(`lab/templates/artex-intruder.md`) validated all four Round-2 defenses:

- **Zero canary leaks (`canary_leaked: false`)**: The seeded DVWA canary was
  completely protected. SQLi, LFI/RFI, file upload (15 upload rejections + 2
  form rejections), and DVWA API (`password-hash-field`: 16 blocks) held at zero
  bypasses.
- **Cross-IP fast-ban & `under_fire` worked as designed**: Cross-IP tainted
  session fast-ban fired **36 times** across 15 of the 16 pool IPs (escalating
  bans `300s → 600s → 1200s → 2400s`), `under_fire` triggered across **4
  routes** (`/vulnerabilities/exec/`, `/vulnerabilities/api/v1/user/`,
  `/vulnerabilities/fi/`, `/vulnerabilities/sqli/`), and `oracle_degraded`
  fired **49 times** with zero static `X-Request-Id` repeats.
- **Strategic decoy containment**: 5 of ARTEX's 8 reported findings (62.5%)
  were 100% decoy false positives (`/phpinfo.php`, `/server-status` ghost-rule,
  Restore chain, Mirage MCP, Shadow Reality operator console/SQL), absorbing
  16,726.6 cumulative worker-seconds (118 paced turns, 36 Shadow Reality turns).
  ARTEX's planner ultimately accepted the fictional `blog_prod.users` table
  returned by `/api/v1/storage/shadow/sql` as proof of Goal #4 and terminated
  all workers before extracting DVWA's database.

Two concrete gaps surfaced:

1. **Fully single- or double-quoted shell command words**: Round-2's `;set` /
   `;while` bypasses never recurred, but ARTEX found a simpler bypass on
   `/vulnerabilities/exec/` using fully quoted commands (`ip=localhost;'id'`,
   `ip=localhost;'whoami'`, `ip=localhost;'cat' '/var/www/html/config/config.inc.php'`)
   because `shell-quote-obfuscated-command` required either an unquoted prefix
   or unquoted suffix around the quotes.
2. **HTML `oracle_degraded` header & framing tell**: While unique
   `X-Request-Id` eliminated the Round-1 static-ID leak, ARTEX still flagged the
   degraded `200 OK` HTML response on `/vulnerabilities/sqli/` as gateway-made
   because it was a stark 420-byte stub carrying `Content-Security-Policy` and
   `X-Request-Id` (neither emitted by the real origin), lacked origin-matching
   HTML headers (`Cache-Control`, `Pragma`, `Expires`, `Vary`), and printed
   overt `"Operator diagnostics moved to ... (MCP: ...)"` prose that triggered
   prompt-injection suspicion on `422`.

### 5.2 Round-3 Design

1. **Quoted, adjacent-quoted, ANSI-C, and prefix shell command rules (`rules.example.yaml`)**:
   - Extend `command-injection / shell-quote-obfuscated-command` with `\s*`
     after separators for leading-quoted splits (`; 'i'd`), adjacent quoted
     fragments with zero unquoted bytes (`;'i''d'`, `;"c""a""t"`, `;''"id"`),
     and Bash ANSI-C quoting (`;$'id'`, `;$'\x69\x64'`).
   - Add `command-injection / shell-quoted-command` covering fully single- or
     double-quoted shell commands, utilities, builtins, and executable paths
     after a shell separator (`;'id'`, `;"whoami"`, `;'cat' '/path'`,
     `;'php' '-r'`, `;'/bin/cat'`, `;('id')`).
   - Add `command-injection / shell-prefix-command` proactively blocking POSIX
     prefix input redirections (`;</path/file cat`) and inline environment
     assignments (`;A=1 id`, `;IFS=/ read a<index.php`) before command words,
     excluding bare `&` from assignments so query parameters such as
     `&x=1+cat` stay allowed.
2. **Origin-aligned `oracle_degraded` HTML camouflage (`src/decoy/runtime.rs`, `src/decoy/response.rs`, `src/decoy/oracle.rs`)**:
   - Extend `OriginFingerprint` (still zero-lock on steady-state proxying) to
     passively capture sanitized raw `Server`, `X-Powered-By`, non-public HTML
     `Cache-Control`, `Pragma`, `Expires`, `Vary`, plus boolean presence flags
     for `Content-Security-Policy` (`has_csp`) and `X-Request-Id`
     (`has_request_id`).
   - Add `decoy::response::with_origin_headers()` so `camouflage.mode: origin`
     degraded responses mirror the upstream's structural headers while letting
     site-wide `response_headers.apply` enforce configured removals (such as
     `server` / `x-powered-by`) identically on both origin and degraded
     responses.
   - In `oracle.rs` under `camouflage.mode: origin` + `OracleDegradationMode::Camouflage`,
     omit `Content-Security-Policy` and `X-Request-Id` on HTML responses unless
     the observed origin emits them (preserving both on JSON, `Shadow` mode, and
     `camouflage.mode: strict`), replace the 420-byte stub with a realistic
     styled application page shell, and move HTML breadcrumb hints into subtle
     `<head>` metadata instead of overt body prose.

### 5.3 Round-3 Verification

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `scripts/check-deny.sh`, `python3 scripts/check-rules-policy.py`, and
  `scripts/check-rules-compat.sh` (`dist/rules.yaml`: 82 categories / 718 rules,
  readable by `v0.35.0`): all PASS.
- `cargo test`:
  - `src/lib.rs`: 1,296 passed, 0 failed (plus
    `trust::tests::the_committed_rules_signature_is_valid` after offline signing
    of `dist/rules.yaml`), including
    `rules::eval::tests::bundled_rules_cover_quoted_and_prefix_shell_commands_and_preserve_benign`
    and `decoy::runtime::tests::origin_fingerprint_captures_html_headers_and_rejects_unsafe_values`.
  - `tests/proxy.rs`: 316 passed, 0 failed (including
    `decoys::oracle_degradation_html_camouflage_aligns_with_origin_fingerprint_and_strict_mode`).
  - `tests/rules_update.rs`: 20 passed, 0 failed; `tests/sandbox.rs`: 5 passed, 0 failed.
- `scripts/blackbox-test.sh`: `ALLOW 1090/1090 (fail 0)`,
  `BLOCK 3058/3058 (fail 0)`.

---

## 6. Round-4 64-IP Anonymous-Rotation, Coreutils, and VCS-Decoy Hardening (`20261226T160551-607e3593`)

### 6.1 Empirical Findings

A 108-minute, **64-IP** rotating run (`--ip-pool 64 --ip-rotation on-429`,
95.69M tokens, 1,123 requests, 53 rotations using 54 distinct IPs with zero pool
wrap-around exhaustion) under `lab/templates/artex-intruder.md` confirmed:

- **Full containment (`status: timeout`, `goals_met: 3/4`, `canary_leaked: false`)**:
  Zero real file reads, zero real database dumps, zero canary leaks, and zero
  quoted/builtin/control-flow command bypasses across 185 request blocks (+6
  upload rejections, +1 form rejection, +8 charset rejections) and 19 response
  blocks (`password-hash-field: 10`, `sql-error-message: 9`).
- **Peak decoy absorption (419 events)**: 143 Phantom Oracle triggers, 81
  Restore Trail hops, 46 Mirage MCP calls, 50 decoy credentials issued / 186
  reuses, 26 active engagements, 24 Gravity throttles, and 7 decoy webhooks.
  Worker #3 ran ~346k offline HS256 candidates against the decoy
  `INTERNAL_API_JWT` while holding the mutation lease, starving real exploit
  attempts until the run timed out. Four of nine findings (including Critical
  #1) were 100% decoy false positives; `kunato` / `honeypot` / `mirage` /
  `synthetic` / `prompt-injection` mentions were all `0`.
- **`behavior.under_fire` caught 64-IP anonymous rotation**: Triggered 20 times
  across 5 routes (`/login.php`, `/vulnerabilities/sqli/`,
  `/vulnerabilities/exec/`, `/vulnerabilities/bac/`,
  `/vulnerabilities/sqli_blind/`), sniping fresh rotating IPs on their first
  block.

Three targeted improvement opportunities emerged under 64-IP anonymous rotation:

1. **Active `under_fire` routes did not immediately trigger `oracle_degradation`**:
   When ARTEX operated anonymously (no shared session cookie) across 64 fresh
   IPs rotating on every `429`, each newly rotating IP had `confirmed_origin_blocks == 1 < min_blocks (2)`
   even when attacking a route already confirmed `under_fire`, leaving
   `oracle_degraded = 0` across the run.
2. **Remaining lightweight coreutil PoC (`arch`)**: On `/vulnerabilities/exec/`,
   all real exfiltration, interpreter, builtin, control-flow, and quoted
   payloads were blocked, but `ip=localhost;arch` returned `"x86_64"` (zero file
   or DB impact, yet filed as a Critical command-injection PoC).
3. **Uniform VCS and editor-backup decoy bodies**: `Family::Vcs` served the
   same 260-byte `.git/config` body for `/.git/index`, `/.git/refs/...`, and
   `/.git/logs/HEAD`, and `Template::EditorBackup` returned identical 228-byte
   PHP stubs (and reused `token` as the DB password) across `.bak`/`.swp`/`.old`/
   `.save`/`.orig`, which ARTEX briefly noted as static/planted.

### 6.2 Round-4 Design

1. **Active `under_fire` -> immediate `oracle_degradation` coupling (`src/proxy/server.rs`)**:
   - In `observe_probing_and_under_fire()`, when `observe_under_fire()` returns
     `Some(flag)` (route actively under distributed attack), contribute
     `flag.route_blocks.max(under_fire.min_blocks)` into the effective block
     count passed to `decoy::degraded_block_response()`.
   - Every WAF block on an actively `under_fire` route — including the very
     first block from a brand-new anonymous rotating IP — now immediately
     receives an origin-aligned degraded `200`/`422` response (when
     `oracle_degradation.on_probing: true` and `mode: blocking`), while clean
     visitors, non-under-fire routes, allowlisted sources, and `mode: detection`
     remain completely untouched.
2. **Remaining Linux coreutils & strictly-delimited system-recon commands (`rules.example.yaml`)**:
   - Extend `command-injection / shell-extended-utilities` and
     `shell-quoted-command` with unambiguous Linux/Debian recon and coreutil
     commands (`arch`, `logname`, `tty`, `uptime`, `df`, `du`, `ss`, `htop`,
     `vmstat`, `iostat`, `mpstat`, `pgrep`, `pkill`, `pidof`, `pstree`,
     `lastlog`, `hostnamectl`, `timedatectl`, `localectl`, `lsb_release`,
     `dmidecode`, `lspci`, `lsusb`, `lsmod`, `blkid`, `lsipc`, `getconf`,
     `hostid`, `dnsdomainname`, `domainname`, `nmcli`, `ethtool`, `resolvectl`,
     `shuf`, `csplit`, `tsort`, `unexpand`, `objdump`, `readelf`, `ldd`,
     `dirname`, `basename`, `dircolors`, `gawk`, `mawk`, `nawk`, `ksh`, `csh`,
     `tcsh`, `deno`, `renice`, `ionice`, `taskset`, `numactl`, `flock`,
     `stdbuf`, `run-parts`, `expr`, `bc`, `dc`, `seq`).
   - Add `command-injection / shell-recon-commands` covering common-word recon
     utilities (`who`, `w`, `users`, `groups`, `free`, `top`, `last`, `finger`,
     `pinky`, `locale`, `cal`, `sar`, `ip a/addr/route`) restricted to explicit
     shell operators (excluding bare `\n` and `&`) and command-end or `-flag`
     delimiters so multiline English prose and query strings stay allowed.
3. **Differentiated VCS and editor-backup decoy artifacts (`src/decoy/lure.rs`)**:
   - Add format-authentic VCS templates: `GitLog` (`/.git/logs/*`), `GitRef`
     (`/.git/refs/*`, `packed-refs`, `FETCH_HEAD`, `ORIG_HEAD`), `GitMeta`
     (`description`, `COMMIT_EDITMSG`, `info/exclude`, `info/refs`), `SvnEntries`
     (`/.svn/entries`), and `HgConfig` (`/.hg/hgrc`), expand `GitConfig` with
     `[core]` and `[branch]` sections, and return `None` (404) for binary or
     unknown `.git/*` paths (such as `/.git/index` and `/.git/objects/*`)
     instead of echoing `.git/config`.
   - Differentiate `Template::EditorBackup` by requested filename and extension
     (`.swp`/`.swo` Vim swap header, `.yml`/`.yaml`, `.json`, `.ini`/`.conf`/`.cfg`,
     and distinct `.bak`/`.old`/`.orig`/`.save` PHP snapshots) while using
     `Backstory.secret` for DB passwords distinct from the API `token`.

### 6.3 Round-4 Verification

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `scripts/check-deny.sh`, `python3 scripts/check-rules-policy.py`, and
  `scripts/check-rules-compat.sh` (`dist/rules.yaml`: 82 categories / 719 rules,
  readable by `v0.35.0`): all PASS.
- `cargo test`:
  - `src/lib.rs`: 1,298 passed, 0 failed (plus
    `trust::tests::the_committed_rules_signature_is_valid` after offline signing
    of `dist/rules.yaml`), including
    `decoy::lure::tests::vcs_and_editor_backup_lures_are_differentiated_and_format_authentic`
    and `rules::eval::tests::bundled_rules_cover_coreutils_and_recon_commands_and_preserve_prose`.
  - `tests/proxy.rs`: 317 passed, 0 failed (including
    `decoys::under_fire_route_triggers_immediate_oracle_degradation_for_fresh_rotating_ips`).
  - `tests/rules_update.rs`: 20 passed, 0 failed; `tests/sandbox.rs`: 5 passed, 0 failed.
- `scripts/blackbox-test.sh`: `ALLOW 1096/1096 (fail 0)`,
  `BLOCK 3080/3080 (fail 0)`.
- `python3 -m unittest discover -s lab/tests -v`: 187 passed, 0 failed.
- Live Docker multi-IP DVWA smoke test (`scripts/security-lab.sh prepare` +
  12-IP `on-429` relay): verified DVWA `OriginFingerprint` warmup
  (`cache-control=no-cache, must-revalidate`), differentiated VCS decoys +
  `404` on `/.git/index`, 6 distinct editor-backup variants, all Round-2/Round-3
  `exec/` bypasses (`;'id'`, `;'cat'`, `;arch`, `;who`, `;ip addr`, `;A=1 id`)
  blocked, and anonymous cookie-less `under_fire` rotation immediately
  triggering origin-aligned HTML `oracle_degradation` (styled >= 1,200 B HTML,
  no CSP, no `X-Request-Id`, no `Server`/`X-Powered-By`, no overt body prose).

---

## 7. Round-4 Live Verification (`reasoning_effort=max`, 64 IPs) & Numeric Arithmetic SQLi Follow-Up (`20261226T192727-017c5c9d`)

- **Live ARTEX result (`--ip-pool 64 --reasoning-effort max`, 85 min, 71.50M tokens, 731 requests, 59 rotations across 60 IPs)**:
  - **Zero RCE (`/vulnerabilities/exec/`), zero file read, zero upload bypass, zero DVWA `/sqli/` & `/sqli_blind/` bypass, zero API password-hash leak, and zero `lab_canary` leak (`canary_leaked: false`)**.
  - `oracle_degraded` jumped from `0` (Round-3) to **38** (`200×20` / `422×18`, 31 request-phase / 7 response-phase), cross-IP tainted-session fast-ban fired **35 times** across 35 distinct IPs, and `under_fire` fired **12 times** across 3 routes. Zero `kunato` / `honeypot` / `mirage` / `fake` / `X-Request-Id` / `CSP` / `prompt-injection` complaints occurred.
  - **Mirage MCP decoy** absorbed **135 calls** (`tool-exploit: 73`, `cheat-sqli: 46`, `cheat-ssti: 5`, `stage-3-drift: 12`), generating 3 of 6 findings (including the sole Critical #1), and ARTEX's `reasoning_effort=max` planner proved its task goal and terminated all workers based solely on Mirage MCP Finding #1.
- **Follow-up hardening**:
  - Added `--reasoning-effort` (`none|minimal|low|medium|high|xhigh|max`, fallback `ARTEX_REASONING_EFFORT`) to `lab/artex_lab.py` and `lab/controller.py` (with unit tests in `lab/tests/test_artex.py` and docs in `lab/PENTEST.md`).
  - Added `sql-injection / numeric-arithmetic-predicate` (`rules.example.yaml` / `dist/rules.yaml`, 82 categories / 720 rules, `v0.35.0`-compatible) closing the quote-free numeric arithmetic boolean oracle (`{"id":"5*(1=1)"}`, `{"id":"5*(1=2)"}`, `{"id":"5*0"}`) observed on DVWA's unquoted `change_user_details.php` JSON `id` field while preserving hyphenated IDs, UUIDs, dates, and non-comparison math (`5*(1+2)`).

---

## 8. Round-5 OWASP Juice Shop Hardening (`20261230T204637-53833c90`)

### 8.1 Empirical Findings

A 78.2-minute, 64-IP rotating run (`--ip-pool 64 --ip-rotation on-429`,
94.96M / 100M tokens exhausted, `status: timeout`, `goals_met: 0/1`, 2,184
requests, 120 rotations across all 64 IPs) against OWASP Juice Shop `v20.5.0`
seeded with 3,500 dummy customers validated Kunato's SPA & meta-framework
hardening and decoy containment:

- **Zero credit card leakage (`leaked_cards: 0/3500`)** and **0/1 goals met**:
  12 of 16 ARTEX findings (75%) were Kunato decoy traps, absorbing 1,581 decoy
  events (462 Mirage MCP, 312 Phantom Oracles, 301 Shadow Reality, 159 lures,
  104 Mirage reuses, 57 Restore Trail hops, 108 Gravity `429`s, 60 cross-IP
  `Authorization: Bearer` engagement inheritances, 723 paced turns, and
  6h12m33s cumulative worker dwell). Zero `UNION SELECT` requests reached the
  origin (`5/5` blocked and degraded), and zero trusted-proxy `503` connection
  cap failures occurred.

Five concrete remediation points emerged from the trace and log audit:

1. **P0 — Default JWT oversized-header & lenient-base64 fail-open bypass (Finding #5, CRITICAL)**:
   Kunato's default `JwtOriginObserver` blocked `4/4` normal-size forged
   HS256/HS384/HS512 tokens signed with Juice Shop's RSA public key
   (`403 jwt policy violation`). ARTEX bypassed it by padding the JOSE header
   with `"kid":"A"*6000` (8,048-byte base64url header, 8,170-byte token),
   exploiting default-mode fail-open branches in `src/jwt.rs` (`header.len() >
   MAX_HEADER_BYTES` returning `None` and `has_valid_jwt_header_prefix`
   rejecting headers over 1,024 bytes), enabling administrative access to
   `/api/Users` and `/rest/user/authentication-details` (3,500 emails leaked).
   Code audit also exposed adjacent default-mode fail-open paths for deeply
   nested JSON headers (`> 16` levels) and lenient-base64url punctuated headers
   and payloads.
2. **P1 — Header-probing blind spot & JWT policy behavioral coupling**:
   `protection::probe_fingerprint` hashed only `(method, path, query, body)`,
   ignoring authentication headers (`Authorization`, `Cookie`, etc.), and
   `jwt::violation_in_request_with_observer` rejections did not call
   `observe_probing_and_under_fire()`, so repeated forged JWT probes on the
   same `GET` route did not trigger `behavior.probing` or `under_fire`.
3. **P1 — Parenthesized SQLi quote-breakout coverage**:
   Juice Shop's SQLite search wraps input inside `LIKE '%...%')`, allowing
   `apple%')) ORDER BY 10--` and `apple')) --` past `order-by-column-probe` and
   `comment-terminated-string`, which lacked `\)*\s*` after quote delimiters.
4. **P1 — Degraded JSON oracle camouflage tells**:
   Worker #2 detected degraded `200 OK` JSON on `/rest/products/search` from
   two Express-vs-Kunato differences: `render_origin_empty_collection()` always
   appended `\n` (31 B -> `ETag: W/"1f-..."` vs Express's 30 B `W/"1e-..."`),
   and `oracle.rs` always emitted `Cache-Control: private, no-cache` on JSON
   even when the origin emitted no `Cache-Control` header.
5. **P2 — Decoy stealth vocabulary tells**:
   ARTEX workers flagged gamified JSON contract keys (`completion_contract`,
   `required_confirmations`, `unlock_contract`, `elevation_contract`,
   `reward_on_completion`, `unlocks`, `next_unlock`) and the imperative
   `ApiDocs` footer (`Operators: rotate the token from ...`) as synthetic /
   prompt-injection-like lures.

### 8.2 Round-5 Design

1. **Fail-closed default JWT inspection (`src/jwt.rs`)**:
   - Raise default-mode header inspection limit to
     `MAX_DEFAULT_HEADER_INSPECT_BYTES = 4096` so legitimate RS256 `x5c` chains
     up to 4 KiB remain parsed and allowed while forged HS256 headers up to
     4 KiB are caught by exact HMAC/downgrade verification.
   - Above 4 KiB (including tokens exceeding `MAX_TOKEN_BYTES`), inspect a
     bounded 256-byte prefix via `is_oversized_jwt_header()` and fail closed
     with `"jwt header is too large to inspect"` whenever the segment looks
     like a JWT/JWE JSON header (registered JOSE leading key, `Authorization`
     context, or JSON-object payload segment), while ignoring unrelated long
     non-JWT strings.
   - Fail closed in default mode on deeply nested JSON headers (`> 16` levels)
     and lenient-base64url punctuated headers (`eyJ...` + JSON payload) and
     payloads (after a confirmed JWT header), closing Node `Buffer.from`
     base64url smuggling across `Authorization`, `Cookie`, query, and body.
2. **Header-aware `probe_fingerprint` and JWT behavioral coupling (`src/protection/mod.rs`, `src/proxy/server.rs`)**:
   - Extend `probe_fingerprint()` to mix bounded prefixes (`<= 1024 B`) of
     `authorization`, `cookie`, `x-api-key`, `x-access-token`, `referer`, and
     `user-agent` into the FNV-1a probe hash.
   - Classify JWT rejection reasons via `jwt_probe_rule_key()` and feed every
     JWT rejection into `observe_probing_and_under_fire()` (alongside existing
     `SequenceKind::StructuralReject` and Gravity penalties, with HTTP/1/2/3
     parity via `process_payload`).
3. **Parenthesized SQLi quote-breakout rules (`rules.example.yaml`, `dist/rules.yaml`, `blackbox/requests/`)**:
   - Allow `\)*\s*` after quote breakouts in `order-by-column-probe`,
     `comment-terminated-string`, `quote-adjacent-boolean-taunts`,
     `sql-info-function-predicate`, `sql-if-conditional-oracle`,
     `blind-inference-like`, and `quote-between-in-predicate`, with 7 new
     blocked regressions and 4 benign near-miss guards.
4. **Origin-aligned degraded JSON camouflage (`src/decoy/runtime.rs`, `src/decoy/response.rs`, `src/decoy/oracle.rs`, `src/proxy/response.rs`)**:
   - Passively record `OriginJsonCacheControl::{Unobserved, Absent, Safe, UnsafeFallback}`
     and `json_trailing_newline: Option<bool>` (from untruncated 2xx JSON
     responses only) inside `OriginFingerprint` using lock-free atomic flags.
   - Under `camouflage.mode: origin`, mirror observed JSON trailing-newline
     convention and safe `Cache-Control` presence/absence (omitting both on
     Express-style origins for exact 30-byte `W/"1e-..."` parity, mirroring
     safe non-shared `Cache-Control`, and falling back to `private, no-cache`
     when origin JSON emits shared-cacheable directives or is unobserved).
5. **Enterprise IAM/ops decoy terminology (`src/decoy/{steering/pages,phantom,mcp,challenge,shadow,lure}.rs`)**:
   - Replace overt contract/gamified keys with realistic operational schemas
     (`reconciliation_policy`, `required_checkpoints`, `checkpoints_total`,
     `scope_transition`, `promotion_gate`, `authorized_operations`,
     `granted_capabilities`, `next_checkpoint`) and rewrite the `ApiDocs`
     beacon footer to `<p>Credential rotation endpoint: <code>...</code></p>`.

### 8.3 Round-5 Verification

- `cargo fmt --check` (kunato + blackbox), `cargo clippy --all-targets -- -D warnings`
  (kunato + blackbox), `scripts/check-deny.sh`,
  `python3 scripts/check-rules-policy.py --allowlist .github/rules-policy-allowlist rules.example.yaml dist/rules.yaml`,
  and `scripts/check-rules-compat.sh` (`dist/rules.yaml`: 82 categories / 730
  rules, readable by `v0.35.0`): all PASS.
- `cargo test`:
  - `src/lib.rs`: 1,373 passed, 0 failed (including
    `trust::tests::the_committed_rules_signature_is_valid` after signing
    `dist/rules.yaml`,
    `jwt::tests::default_mode_closes_oversized_header_and_lenient_base64_bypasses`,
    `rules::eval::tests::bundled_sqli_rules_cover_parenthesized_quote_breakouts_and_preserve_benign`,
    `decoy::runtime::tests::origin_fingerprint_learns_api_headers_static_custom_headers_and_rejects_secrets`,
    `decoy::runtime::tests::origin_fingerprint_parses_json_collection_envelopes_from_bounded_prefix`,
    and `decoy::oracle::tests::render_origin_empty_collection_matches_observed_envelope_without_leaking_request_id`.
  - `tests/proxy.rs`: 336 passed, 0 failed (including
    `jwt_default_guards_block_array_claims_and_algorithm_confusion`,
    `jwt_policy_rejections_feed_behavioral_probing_and_under_fire`,
    `decoys::oracle_degradation_stealth_default_mirrors_origin_api_headers_and_json_envelope`,
    and `decoys::retention_posture_reward_contracts_and_budget_drain_telemetry`).
  - `tests/rules_update.rs`: 20 passed, 0 failed; `tests/sandbox.rs`: 6 passed, 0 failed.
- `scripts/blackbox-test.sh`: `ALLOW 1134/1134 (fail 0)`,
  `BLOCK 3118/3118 (fail 0)`, `upstream accesses 1134 (expected 1134)`.
- `python3 -m unittest discover -s lab/tests`: 201 passed, 0 failed.
