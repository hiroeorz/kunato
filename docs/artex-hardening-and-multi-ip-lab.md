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
