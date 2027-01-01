# AGENTS.md

Guidance for AI coding agents working in this repository.

## Language Policy

- **Chat:** Respond to the user in Japanese.
- **Repository artifacts:** Write everything in English — code, identifiers, comments,
  doc comments, commit messages, README, AGENTS.md, docs, skill definitions, and
  example configurations.

## Project Overview

Kunato is a personal-use Web Application Firewall (WAF) written in Rust. It operates
as a reverse proxy between clients and an upstream HTTP server, evaluates requests
against YAML-defined rules (`BLOCK`, `ALLOW`, `LOG`), supports hot reloading of rules,
is designed for high fault tolerance, and includes automatic DoS / DDoS detection
and mitigation. It targets easy personal deployment: one binary and one YAML
configuration file, with no external services required.

## Tech Stack

- Rust, edition 2024 (requires Rust 1.89+)
- Cargo for build, test, and dependency management
- YAML for configuration

Check `Cargo.toml` before using any crate. Do not add dependencies without
justification; prefer the standard library where practical.

## Repository Layout (planned)

```text
src/
  main.rs          # Entry point: startup, signal handling, graceful shutdown
  cli.rs           # Command-line argument parsing
  error.rs         # Error types
  error_page.rs    # Embedded browser-facing 4xx/5xx pages and mascot
  telemetry.rs     # Logging setup
  tls_roots.rs     # Shared Stage 1 native root CA loader
  admin.rs         # Loopback admin listener: /metrics, /maintenance, /admin-access
  admin_access.rs  # Administrative function matching and open/close overrides
  admin_client.rs  # `kunato metrics`, `kunato maintenance`, `kunato admin-access`
  banner.rs        # `kunato banner`: colored wordmark for install success
  allowed_hosts.rs # Host/authority allowlist enforced before rule evaluation
  client_ip.rs     # Bounded trusted-proxy client identity resolution
  cidr.rs          # IPv4/IPv6 CIDR parsing and matching
  maintenance.rs   # In-memory maintenance switch, page, and embedded artwork
  metrics.rs       # Prometheus counters and gauges
  metrics_table.rs # `kunato metrics`: name/value table rendering
  acme/            # RFC 8555 client, TLS-ALPN-01 resolver, and certificate cache
  graphql.rs       # Bounded GraphQL document analysis for the complexity limit
  form.rs          # Origin-facing multipart and URL-encoded resource limits
  geoip.rs         # Embedded DB-IP Lite country lookup and external MMDB override
  saml.rs          # Bounded SAML decoding and signature-wrapping shape checks
  php.rs           # Opt-in scoped PHP lifecycle and session-cookie mitigations
  upload.rs        # Bounded multipart upload declared-type/content inspection
  request_view.rs  # Borrowed request representation for the rule engine
  decoy/           # Site-scoped local lures, HMAC tokens, bounded correlation
  edr.rs           # Offline authentication-abuse analysis and `kunato edr`
  edr/live.rs      # Prototype resident in-memory EDR state
  snapshot.rs      # Immutable config and runtime snapshots
  yaml/            # In-tree YAML parser and serde deserializer
  config/
    mod.rs         # YAML schema, loading, validation, compilation
    watcher.rs     # File watching and hot reload
  console/         # Collector, UTC history/store, EDR view, runtime, HTTP/SSE server, auth, TLS
  observations.rs  # WAF cumulative/minute measurements and bounded selected detail
  observations/    # Partitioned optional dimensions, rankings, sketches, and runtime state
  rules/           # Category/rule model, matcher, and evaluation engine
  logs/            # `kunato log`: journalctl reader, parsing, filters, attack classes
  query.rs         # Strict bounded query-string parsing shared by the listeners
  proxy/           # Listener, upstream client, forwarding, TLS termination, HTTP/3, WebSocket
  protection/      # DoS / DDoS detection, rate limiting, bans, behavioral signals
  sandbox/         # Landlock filesystem allowlist and seccomp syscall filter
blackbox/          # External black-box test driver (separate crate)
  requests/        # Request lists (blocked.txt / allowed.txt)
lab/               # Isolated WAF lab with fixtures, pinned tools, multi-IP HTTP/1.x relay, and sandbox protocol/agentic/HTTP2/HTTP3/WebSocket/availability/backpressure/load/restart suites
  cases/           # Replay, ffuf discovery, and deterministic mutation cases
  fixtures/        # DVWA bootstrap, OWASP Juice Shop customer seeder, lab-only CVE fixture, and TLS material
  multi_ip_relay.py # Bounded HTTP/1.x rotating-IP and traffic-recording relay (`X-Real-IP`) for ARTEX/Strix lab runs
  strix_watch.py   # Strix `.state/agents.db`, `run.json`, and finding parsers for live/replay watch and HTML timelines
  templates/       # Reviewed Nuclei/ZAP templates and ARTEX/Strix goal templates (incl. Juice Shop)
  tool-runner-*.sh # Bounded wrappers for detached lab scanners
data/
  dbip-country-lite.mmdb.gz # Embedded DB-IP Lite country database (CC BY 4.0)
  README.md                 # Source release, checksum, and attribution
dist/
  rules.yaml       # Managed rule set for daily updates (generated; keep in sync)
  rules.yaml.sha256
examples/
  upstream.rs      # Manual test upstream with access logs
  h3probe.rs       # HTTP/3 lab probe built by prepare
scripts/           # curl installer, dist-rules regeneration, NVD delta fetch, black-box and lab runners, UI smoke test
tests/             # Integration tests (mock upstream, reload scenarios, rules update)
docs/
  DESIGN.md           # Overall design
  ai-pentest-tools.md # Recommended AI pentesting tools and lab readiness status
  attack-coverage.md  # Attack-coverage tracker (covered / partial / gap per attack class)
  attack-session-timeline.md     # Reconstructed AI-attack session example (English, authoritative)
  attack-session-timeline.ja.md  # Japanese version of the same record
  behavioral-detection.md # Behavioral bot and authentication-abuse detection
  behavioral-readiness.md # Deployment and authentication observation checklist
  edr-verification.md # Offline EDR method, evaluation, limits, and operation
  edr-live-verification.md # Live in-memory EDR source prototype evaluation
  edr-detection-candidates.md # Proposed EDR detections, telemetry, and phases
  cve-coverage.md     # Daily CVE intake tracker (one row per reviewed candidate)
  decoy-design.md     # Experimental decoy protocol, scatter extension, restore trail, and evaluations
  decoy-next-generation.md # Architectural review and next-generation anti-AI decoy/labyrinth proposals
  decoy-phase1-stealth.md # Detailed design for Phase 1 stealth upgrade (masked tokens, MIRAGE, camouflage)
  decoy-phase2-phantom.md # Detailed design for Phase 2 Phantom Vulnerabilities (Mirage Oracles)
  decoy-phase3-coupling.md # Detailed design for Phase 3 Asymmetric Defense Coupling (Gravity, Sequence, Admin Lock)
  decoy-phase4-steering.md # Detailed design for Phase 4 Semantic Steering, polymorphic multi-axis trail, and high-CoT artifacts
  decoy-phase5-telemetry.md # Detailed design and verification for Phase 5 AI Adaptivity Telemetry & Console/EDR Integration
  decoy-phase6-shadow-mcp.md # Detailed design for Phase 6 Shadow Reality & Mirage MCP server
  decoy-phase7-multi-agent-defense.md # Detailed design for Phase 7 multi-agent & role-splitting AI defense
  artex-hardening-and-multi-ip-lab.md # Post-Phase 7 ARTEX hardening and multi-IP lab relay design
  engaged-response-dlp.md # Engaged-attacker email response DLP, cross-IP session taint binding, and JWKS realism
  engine-gaps.md      # Engine changes the daily CVE intake could not cover with a rule
  next-version-ai-defense.md # Next-version concept for defending home servers against AI-assisted attacks
  monitoring-console.md # Optional console architecture, access, and implementation status
  monitoring-console-requirements.md # Metrics, real-time, decoy, and UI interaction requirements
  monitoring-console-storage.md # Adopted asynchronous persistence, aggregation, and retention
  monitoring-console-phase1.md # Implemented persistence foundation and its verification contract
  monitoring-console-phase2.md # Implemented counter-based source, minute history, and collector contracts
  monitoring-console-phase3.md # UTC reason-separated aggregation and 30-day expiry
  monitoring-console-phase4.md # Additional source measurements and compact decoy correlation
  monitoring-console-phase5.md # Console runtime, read-only HTTP/SSE delivery, and embedded UI
  monitoring-console-phase6.md # Remote access: source allowlist, authentication, and TLS
  monitoring-console-edr.md # Read-only EDR view, view API, lamp states, finding ring
  monitoring-console-remaining.md # Remaining console and measurement work
  monitoring-console-cadence.md # Measured update costs and proposed one-second live publication
  development.md      # Development, deployment, and operational behavior
  kunato-yaml-config.md # Minimum/full YAML examples and every field with defaults
  rule-updates.md     # Daily rule updates and binary version compatibility
  release-signing.md  # Detached minisign signing: keys, signing, rotation, limits
  signing-key-backup.md # Encrypted backup, storage, restore test, rotation rules
  security-lab-testing-model.md # Lab control/evidence model, verdicts, and diagrams
  security-testing.md # Local attack-tool lab design and verification process
  sandbox-design.md   # Landlock and seccomp design for the proxy and console
  spa-metaframework-design.md # SPA and meta-framework WAF, proxy, decoy, and mirage design
packaging/
  kunato.service              # systemd unit for proxy (`kunato`)
  kunato-console.service      # systemd unit for `kunato console` (`kunato-console`)
  kunato-rules-update.service # systemd oneshot unit for `kunato update-rules --due` (`kunato-updater`)
  kunato-rules-update.timer   # systemd timer driving periodic rule-set checks
ui/
  console-prototype/ # Browser-only monitoring UI with fictional data; no backend
  console-web/       # Embedded read-only console UI served by `kunato console`
rules.example.yaml # Example configuration
deny.toml          # Dependency, license, and advisory policy
```

See `docs/DESIGN.md` for the full architecture. Update this section as the layout
becomes real. Keep module responsibilities separated: configuration, rule
evaluation, proxying, and protection logic must not bleed into each other.

## Attack Coverage Tracking

`docs/attack-coverage.md` tracks which attack classes the bundled rules and
engine mechanisms cover, which are partial, and which are gaps, with the
evidence (rule category names, mechanisms) behind every verdict. Update it
whenever coverage changes:

- new, removed, or renamed categories or rules in `rules.example.yaml` (and the
  regenerated `dist/rules.yaml`),
- new or changed engine capabilities (match fields, decoding, protection,
  protocol limits, response handling),
- a gap closed with a local YAML rule pattern worth documenting,
- a verdict that the black-box suite contradicts.

Keep statuses honest: a bundled rule or built-in mechanism is `Covered`, a
CVE-specific signature or mitigation-only behavior is `Partial`, and absence of
any mechanism is `Gap`. Refresh the snapshot date and re-check the counts after
rule-set updates.

## Configuration Schema

- Configuration and rule files use a YAML subset: block/flow collections,
  plain/quoted/block scalars, comments, explicit `?` mapping keys, flow pairs,
  and multi-line flow/quoted scalars. Anchors, aliases, merge keys, explicit
  tags, directives, multiple documents, and complex mapping keys are rejected,
  as are tabs used for indentation or inside plain scalars and duplicate mapping
  keys. Tabs are allowed in quoted scalars and block scalar content. The
  in-tree parser and deserializer live in `src/yaml/`.
- The YAML config uses a two-level model: `categories` → `rules`. A category's
  `action` and `response` are defaults that individual rules may override.
- `mode` is the global enforcement policy. `blocking` (the default when omitted)
  enforces `BLOCK` actions, behavioral bans, and decoy reuse rejection.
  `detection` records those decisions in the audit log and forwards the traffic;
  `kunato init` writes `mode: blocking` and accepts `--detection` for a
  recording-only rollout. Availability
  controls (rate limits, connection caps, body/form/upload/SAML/GraphQL/PHP
  checks, hardening, country policy, host policy, `admin_access`, and
  maintenance) remain enforced in both modes. Detection
  records are `request.detected`/`response.detected` with `action=BLOCK` and
  `enforced=false`; behavioral flags log `blocked=false`; decoy reuse returns
  `401`. This is a configuration field only, never a managed rule-set field.
- `sandbox` defaults to `{ mode: auto, network: auto, seccomp: auto }`. The
  proxy, console, `update-rules`, and `edr` apply a two-stage Landlock
  (ABI 1–6, incl. ABI 4 TCP port rules and ABI 6 IPC scoping) and single-BPF
  seccomp sandbox before creating the Tokio runtime, dropping post-bind
  capabilities (`CAP_NET_BIND_SERVICE`) between Stage 1 and Stage 2. Static
  `musl` builds default to a profile-scoped syscall `allowlist` (blocking
  `socket(AF_UNIX, ...)`); `glibc` builds default to a hardened `denylist`.
  `mode: off` skips confinement and policy path checks entirely; `mode: require`
  requires Landlock FS + seccomp; `network: require` requires ABI 4+ (and
  rejects `mode: off`). Changes require a restart, and reloads are preflighted
  inside `lock_reload()` with a single `PreparedSpec::read`. See
  `docs/sandbox-design.md`.
- `host` is the primary public host name and the only required setting for a
  normal single-site deployment. It seeds `allowed_hosts`, ACME domains, the
  generated decoy site, the remote console host list, the default
  `/var/lib/kunato/rules/rules.yaml`, and the rule updater. A configuration with
  only `host` uses the defaults for everything else; without `host`, defaults
  that need a public origin stay off.
- Rules can also come from `rules_file` (managed, refreshed externally by
  `kunato update-rules --due` / `kunato-rules-update.timer`, default
  `/var/lib/kunato/rules/rules.yaml` when `host` is set; read-only to the proxy)
  and `overrides_file` (local exceptions plus `disabled_rules`). Evaluation
  order is overrides → inline categories → rules file; the external files are
  categories-only. Every relative path in `kunato.yaml` resolves against the
  config file's directory. ACME stores `account/account.key` separately from
  `certs/{cert.pem,cert.meta.json}` so a remote console never reads
  `account.key`. When `host` is set, `rules_update` defaults to the project
  rules URL and checksum and is enabled; a missing default rules file starts
  empty until the first download, while an existing but empty or blank managed
  file is rejected (a blank `overrides_file` is allowed).
- Categories carry a `phase` (`request` by default, or `response`). Response-phase
  rules match upstream status, response headers, and the response body prefix
  (`limits.max_response_body_bytes`); `status`, `response_headers`, and the
  `response_body` target are rejected in request-phase categories.
- `limits.max_body_bytes` defaults to 8 MiB. `limits.body_inspection: strict`
  (the default) evaluates the inspected prefix first: a matching ALLOW forwards
  the request, a matching BLOCK uses its response, and otherwise an over-limit
  body is rejected with `413` when body rules, a GraphQL endpoint, or upload
  inspection need it. `stream` inspects the prefix and forwards the rest, and
  logs a warning while body rules or upload inspection are enabled.
- `limits.upload_inspection` defaults to `strict`: multipart file parts are
  checked against their declared type (or safe filename extension) and rejected
  with `403` when executable, script, or markup content hides behind an image,
  PDF, office, media, or font claim, or when the part does not start with the
  claimed format's signature (JPEG, PNG, GIF, AVIF/HEIC, PDF, ZIP/OOXML/ODF, OLE/RTF,
  media containers, and fonts; unverifiable types such as `image/jxl` are not
  signature-checked) or contains a PHP short tag that looks like code.
  Non-multipart `POST`/`PUT`/`PATCH` requests whose `Content-Type` or path names
  an executable or script have their raw body scanned for the same markers.
  `strict` also covers generic and explicitly executable claims; `mismatch`
  inspects safe claims only, and `off` disables both checks. It runs before rule
  evaluation, so `ALLOW` does not bypass it.
- `limits.upload_expansion` defaults to enabled: uploaded gzip and ZIP archives
  (`.tar.gz`, `.zip`, `.jar`, OOXML/ODF) are decompressed up to `max_bytes`
  (64 MiB) per archive and `max_total_bytes` (64 MiB) across the request, with
  `max_entries` (4096) ZIP entries per archive. An archive that expands past
  either bound is rejected with `413`; a detected archive that cannot be parsed
  is rejected with `400`. Detection uses the leading gzip magic or a valid ZIP
  end-of-central-directory record, so a renamed part or a self-extracting prefix
  is still checked. Nested archives are not expanded.
- `limits.form` defaults to enabled: decoded multipart and URL-encoded bodies
  must be complete and pass field/part/header/name/nesting/complexity limits
  before ALLOW or forwarding. This also applies in body `stream` mode;
  explicitly disable the form guard to stream larger forms, accepting
  incomplete inspection. `php` is an opt-in, explicitly host/path-scoped profile
  that always applies form limits in scope, optionally rejects multipart or
  upload-progress fields, and validates only configured PHP session response
  cookies before body reads and response ALLOW. Neither mechanism replaces PHP
  security updates.
- `limits.graphql.block_introspection` defaults to enabled.
  `limits.json.max_keys` defaults to `1024`.
  `limits.hardening.duplicate_parameters` (sensitive names only until `strict:
  true`) and `limits.hardening.cache_deception` (with fail-closed
  `exempt_prefixes` defaulting to common SPA/static build directories plus clean
  root static assets) are enabled by default;
  `duplicate_parameters.signing_parameters` (default `_hash`) marks signed
  queries whose aliases, duplicate scalars, empty names, or forms over 1000
  pairs are rejected. NDJSON (`application/x-ndjson`, `application/ndjson`,
  `application/jsonl`, multi-line `text/plain`) and Next.js/SvelteKit Flight
  `text/plain` bodies are accepted without relaxing strict fail-closed JSON
  validation. SSRF
  and redirect policies stay opt-in because they need deployment-specific host
  lists. Truncated bodies skip body-shape hardening, so `max_body_bytes` does
  not become an upload limit.
- Proxy response handling streams `text/event-stream` (exempt from fixed
  `timeouts.response_body` while `connection_idle` remains active),
  `text/x-component`, `text/vnd.turbo-stream.html`, and 2xx static JS/CSS/media
  assets without buffering, permits uncompressed `206 Partial Content` for
  `application/pdf`, and unconditionally strips internal Next.js/Vercel routing
  headers (`X-Middleware-Subrequest`, `X-Matched-Path`, `X-Invoke-Path`, etc.)
  before forwarding.
- `limits.saml` defaults to `strict`: a `SAMLResponse`/`SAMLRequest` in a form or
  JSON body is base64-decoded (and DEFLATE-inflated for the redirect binding)
  and structurally checked before rules run. `strict` rejects malformed or
  oversized messages, DTDs, duplicate IDs, signature references that do not name
  their enclosing element, and assertions outside the response; `log` records
  findings only. `max_decoded_bytes` is a request-wide budget, at most four
  messages are inspected per request, and a hinted JSON body this build cannot
  parse fails closed in `strict` mode. `multi_assertion` defaults to `block`;
  `unsigned` defaults to `log` and can be raised to `block` when every identity
  provider signs. XML signature verification remains with the service provider.
- `limits.response_dlp` is enabled by default with `credit_card` (blocks
  unmasked PANs), `email` (`scope: tiered`: masks bulk emails for unengaged
  non-operators and blocks confirmed attackers), and `user_directory`
  (`scope: tiered`, `min_records: 100`: detects bulk user-directory JSON arrays
  on HTTP responses and WebSocket server-to-client frames by record count and
  user-shaped fields, masks `email`/`username`/`role`/tokens/login metadata to
  `"***"` for unengaged non-operators, and blocks confirmed attackers). Operators (`protection.allowlist` or per-client
  `admin_access open`) are exempt by default; `mode: log`,
  `mode: off`, `scope: engaged`, `scope: all`, `exclude_paths`, and global
  `mode: detection` behave as documented in `docs/development.md`.
- `host` is always allowed. `allowed_hosts` adds other Host/authority names;
  when either is set, a missing, malformed, duplicate, or unlisted Host
  (HTTP/1.1) or `:authority` (HTTP/2 / HTTP/3) is rejected with `400`/`421`
  before rule evaluation, and `ALLOW` rules cannot bypass it. Even when both are
  omitted, an HTTP/1.x request with neither a Host field nor an absolute-form
  authority is rejected with `400`, so rule evaluation and the forwarded request
  cannot disagree about the origin virtual host. A leading `*.` matches
  subdomains but not the apex; an entry without a port matches any port; IPv4 and
  bracketed IPv6 literals are accepted. An empty `allowed_hosts` list or null
  value is invalid; omit both fields to disable the check. `kunato init` selects
  the first concrete `--acme-domain`/`--allowed-host` as `host` and writes only
  the remaining names under `allowed_hosts`.
- `geoip` replaces the embedded DB-IP Lite country database with an external
  MMDB or `.mmdb.gz` (`database`) and optionally makes load failure fatal
  (`strict`). `geoip.policy` is a global admission filter (`only` or `block`,
  `unknown`, `exempt`, `action: block|log`); an admitted request still passes
  through all rules and detection, and a rejected request stops before body
  inspection. Country codes are available to `country` match conditions and
  event records; `country` cannot be combined with an effective `ALLOW`.
  The data is CC BY 4.0 and must retain the DB-IP attribution in the console
  and README files.
- `client_ip` optionally declares `trusted_proxies` (1..64 IPs/CIDRs) and an
  identity `header` (default `x-forwarded-for`). Only trusted direct peers may
  supply identity; their header is required, bounded to 4096 bytes/16 addresses,
  and invalid or entirely trusted chains get `400` before body reads and ALLOW.
  XFF is walked from right to left to the first untrusted address. Other
  supported headers (`x-real-ip`, `cf-connecting-ip`, `true-client-ip`) require
  one address. Resolved IPs key request limits, rules, behavioral signals, bans,
  and request allowlists; transport connection caps exempt configured
  `trusted_proxies` peers from `max_connections_per_ip` while keeping the global
  `max_connections` cap enforced. Upstream XFF
  contains only the resolved IP. The policy remains active without protection.
- `content_routes` declares authoring endpoints (for example CMS article
  editors) whose request body is authored content rather than parameters. Body
  targets are skipped for matching requests; path, query, cookie, header,
  form/upload, GraphQL, DoS, and response checks remain active. The path must
  match every decoded and normalized form, methods default to all and use
  uppercase tokens (an empty list is rejected), and up to 64 entries are
  accepted. See `docs/development.md`, "Content routes"; the exemption is a
  local policy and must not be used for public parameter endpoints.
- `admin_access` is enabled by default with built-in presets and declares named
  administrative functions (path regex groups) plus a default state: `default:
  open` (the shipped default) or `default: close` for fail-closed operation. Matching uses any decoded/normalized form
  of the path, with servlet matrix parameters (`;jsessionid=...`) stripped for
  both paths and exclusions (the inverse of `content_routes`); a closed request
  gets `404`
  before body reads and never enters the rule engine, while an open request
  still runs the full inspection and rule pipeline. `open` and `close` commands
  create in-memory overrides, optionally scoped to one client address or one
  function, that expire automatically (`default_ttl` / `max_ttl`), are bounded
  by `max_overrides`, and follow the most recent matching command. `presets:
  true` (the default) loads built-in functions for WordPress, Rails, Laravel,
  generic `/admin` panels (including REST and meta-framework data routes),
  Node.js admin (`nodejs-admin`), headless CMS (`headless-cms-admin`),
  phpMyAdmin, Adminer, Tomcat/JBoss consoles, Solr,
  Spring Actuator, Nextcloud, Ghost, and TYPO3; a `functions` entry with the
  same name replaces a preset, and `presets: false` starts from only declared
  functions. A function's optional `exclude` patterns keep matching public
  forms (for example `admin-ajax.php` or Actuator health) outside the gate. The
  loopback admin listener exposes `GET /admin-access` and
  `PUT /admin-access/open|close`, and `kunato admin-access status|open|close`
  is the CLI. `enabled` requires at least one effective function, function
  names are `[A-Za-z0-9._-]{1,64}`, and a disabled `admin` listener prevents
  open/close commands while the configured default still applies; Kunato warns
  at startup and on reload (recover by changing `default` or disabling
  `admin_access` and reloading).
- `decoys` owns explicit per-site paths and serves embedded fictional
  configuration files plus a local fake API. The primary `host` is always
  allowed; additional site origins and aliases must be accepted by `host` or
  `allowed_hosts`. Decoys run after
  maintenance and `admin_access`, and are inactive when
  protection is disabled. Issuance, verification, inspection scratch, and logs
  are bounded; local fallback paths never reach the upstream. Upstream error
  responses whose small HTML/JSON/plain body explicitly reports a missing route
  (for example Express `500 Unexpected path: ...`, `Cannot GET /...`, or
  `404 page not found`) are treated as semantic 404s when `ghost.upstream_404`
  is enabled: matching lures are served, otherwise the site's camouflage 404 is
  returned for any method instead of leaking the upstream error body. The shipped and
  generated configurations enable the dotenv, git-config, and wordpress-backup
  presets with `on_reuse: MIRAGE`, `token_ttl: 2h`, `camouflage.mode: origin`,
  `phantom.enabled: true`, `coupling.enabled: true` (`gravity` + `sequence`
  active; `lock_admin_access` opt-in alongside `admin_access`), and
  `steering.enabled: true` (`world: auto`, `posture: retention`, `branching: 3`,
  Surface Deflection, high-density technical artifacts, milestones, and
  deterrence). When `host` is
  set, omitting the block enables this full policy and generates one `default`
  site at `https://<host>` with sink `/_decoy/api/v1/storage/list`; without
  `host`, an omitted block stays disabled. Omitting `on_reuse` uses `MIRAGE`,
  omitting `camouflage.mode` uses `origin`, and omitting `phantom`, `coupling`,
  or `steering` enables them.
  `MIRAGE` records verified credential reuse while replying with a plausible
  read-only `200` on the sink and `403 insufficient_scope` on export; `phantom`
  adds stateless zero-eval, zero-body-read Mirage Oracles (JWT auth-bypass
  ladder minting purpose-`0x22` staging grants, SQLi differential, bounded SSTI
  arithmetic and sandbox rejections, and IDOR metadata lookups) exclusively on
  the owned API routes; `coupling` turns active decoy engagement (beacon,
  restore-trail `hop >= 2`, verified Bearer/X-Api-Key reuse, or Phantom Oracle
  probes — never passive occurrences, single lures, docs, hops `< 2`, or
  webhook `POST`s) into origin-only soft Gravity throttling (`429`, static
  assets exempt, zero ban violations), one deduplicated
  `SequenceKind::DecoyEngagement` dimension per `sequence.short_window` (cannot
  cross default `min_dimensions: 2` alone), and optional bounded `admin_access`
  auto-lockdown on CORS-immune reuse/Phantom probes (isolated from manual
  `max_overrides`, never overriding `protection.allowlist` or manual `--client`
  open overrides); `BLOCK` changes qualified Bearer/X-Api-Key presentations on
  the owned API to `403` (or `401` under `mode: detection`). Credentials use
  site-prefixed masked Base62 tokens (`<prefix><43 Base62>`) plus standing
  HS256 JWTs. Other token occurrences remain passive unless `on_occurrence:
  BLOCK` is opted in. Without `coupling`, decoys add no source bans or Sequence
  scores. Keys survive valid reloads and reset on restart. See
  `docs/development.md`, "Experimental decoys", `docs/decoy-design.md`,
  `docs/decoy-phase1-stealth.md`, `docs/decoy-phase2-phantom.md`,
  `docs/decoy-phase3-coupling.md`, `docs/decoy-phase4-steering.md`, and
  `docs/decoy-phase5-telemetry.md`, `docs/decoy-phase6-shadow-mcp.md`, and
  `docs/decoy-phase7-multi-agent-defense.md` for
  the token protocol, adaptivity telemetry, Mirage MCP, Shadow Reality,
  multi-agent defense, and limits. Phase 5 adds fixed-memory (`MAX_DECOY_SESSIONS = 128`, top 32
  exported per snapshot) adaptivity session tracking (`AdaptivityTier`:
  `blind`/`scripted`/`adaptive`), Prometheus
  `kunato_decoy_adaptivity_total{tier}`, v4 `AdditionalMeasurements.decoy_activity`,
  SQLite schema v5 `decoy_sessions` (`<= 2,048` rows / `<= 2 MiB`, 30d
  retention), read-only `GET /api/v1/deception`, Console Active Deception
  Timeline UI, and the 5th LOG-only EDR detector (`adaptive_recon_session`).
  Phase 6 adds a stateless zero-execution Mirage MCP (JSON-RPC 2.0) server at
  `<sink-parent>/mcp` (default enabled; 404-ghost discovery for
  `/.well-known/mcp.json`, `agent-card.json`, `/llms.txt`, and root `/mcp` so
  real origin MCP services stay intact; `kunato_decoy_mcp_total{kind}`) plus
  default-enabled Shadow Reality (`decoys.shadow.enabled: true`,
  `kunato_decoy_shadow_total{stage}`) isolating confirmed CORS-immune engaged
  attackers and cross-IP decoy-credential holders on `admin_access` routes into
  a stateless HMAC-masked (`ksh1_`) mirror admin flow (`login -> mfa ->
  dashboard -> pocket shell / mirror SQL`) while clean visitors keep reaching
  the real admin interface, with zero upstream traffic, zero `Set-Cookie`, zero
  OS/DB execution, and strict protection for `protection.allowlist`, `mode:
  detection`, and manual `--client` open overrides.
  Phase 7 adds multi-agent and role-splitting AI defenses: single-window
  Fast-Path Coupling (`decoys.coupling.sequence.{fast_ban, fast_ban_blocks}`),
  Two-Tier Dynamic Gravity (`decoys.coupling.gravity.{confirmed_requests_per_second,
  confirmed_burst, mutation_cost, block_penalty, tarpit_min_delay,
  tarpit_max_delay, tarpit_grace_requests, tarpit_max_concurrent}` with
  404-ghost decoy exemption and bounded concurrency-capped stealth tarpit
  delays), stateless zero-execution WAF Oracle Degradation
  (`decoys.coupling.oracle_degradation.{enabled, min_blocks, mode,
  breadcrumb_headers}` — `breadcrumb_headers` defaults to `false` under
  `camouflage.mode: origin` while mirroring passively observed upstream API
  headers, verified static custom headers, `ETag` style, static non-credentialed
  wildcard CORS on secret-free blocks, and 2xx JSON collection envelopes),
  SPA `200 text/html` soft-404 ghost discovery for strictly non-HTML machine
  discovery/specification routes (`decoys.ghost.spa_soft_404`, including root
  `POST /mcp` takeover over SPA `200 text/html` or non-JSON `405`, plus
  `ErrorLog`, `OidcDiscovery`, `Jwks`, `SourceMap`, `Npmrc`, and
  `Preset::NodeEnv`), passive upstream stack detection (`OriginStack`: PHP/Apache
  vs Node/Next.js/Nuxt/SvelteKit/SPA) adapting decoys, Phantom Oracles, Shadow
  Reality, Mirage MCP, and protocol-aware Oracle Degradation (`RscFlight`,
  `SvelteKitData`, `Json`, `Html`), stealth error
  pages (`error_page.{mode,
  stealth_for_engaged}`) and anti-Planner wire `Retry-After` obfuscation /
  capped `probe_extension` (`protection.ban.{obfuscate_retry_after,
  retry_after_min, retry_after_max, probe_extension}`), origin-route decoy
  credential escalation (`EngagementSignal::OriginCredentialReuse`), cross-IP
  session cookie and `Authorization: Bearer` token tainting
  (`protection.behavior.session.{taint_ttl, taint_fast_ban_blocks,
  track_bearer, propagate_decoy_coupling}`, `SequenceKind::SessionTaint` with
  head-level cross-IP Tier-2 decoy coupling inheritance), iterative WAF
  evasion-probing detection
  (`protection.behavior.probing`, `kunato_behavior_probing_flags_total`), and
  distributed route-level under-fire protection
  (`protection.behavior.under_fire`, `kunato_behavior_under_fire_flags_total`).
- `protection.behavior` enables per-source behavioral detection over upstream
  responses: enumeration (`404` ratio, counted upstream `5xx` via
  `count_server_errors` defaulting to true, SPA `200 text/html` root-shell
  soft-404 via `detect_spa_soft_404`, and distinct paths), authentication
  failures (`401`/`403` on classic and SPA/meta-framework login/token/session/MFA/SSO paths), scraping (exempting SPA static assets and framework prefetch data routes), and
  sequence continuity, plus a global authentication-failure log for distributed
  attempts. Enumeration, authentication, global authentication, and sequence
  default to `action: BLOCK`; scraping is enabled with `action: LOG` so
  legitimate crawlers are not banned. Under `mode: detection`, `BLOCK` records
  the flag without banning or blocking authentication paths.
  `behavior.auth.success` (opt-in) names per-endpoint success methods and
  terminal statuses (200–399) for the EDR success-after-failures and
  campaign-success findings; it never scores, flags, or bans, and requires
  `auth.enabled` or `global_auth.enabled`. Unconfigured endpoints have no
  success telemetry, and the analyzer reports that as a missing-telemetry note.
  `behavior.session` (enabled by default) hashes configured cookies, confirms a country
  baseline from `Set-Cookie` or repeated same-country requests, and adds a
  low-weight `session-country-mismatch` evidence to the **current source IP's**
  sequence score; it never blocks the session or its original IP. A single
  mismatch cannot cross the default `sequence.min_dimensions: 2`; the shipped
  sequence action is `BLOCK`. State is bounded and in-memory. It is disabled by
  `protection.enabled: false` and `--disable-protection`, and
  `protection.allowlist` (not an `ALLOW` rule) exempts a source. See
  `docs/behavioral-detection.md`.
- `console` is enabled by default on `127.0.0.1:9091` with EDR and RDAP
  enrichment enabled; `console.enabled: false` disables the console and its
  subfeatures. `console.edr` runs the hourly EDR analysis in the console process
  and feeds the read-only EDR view at `GET /api/v1/edr`. Detector lamps are
  `detected`, `quiet`, or `unknown`; missing failure or success telemetry
  (including an unconfigured `protection.behavior.auth.success`) is `unknown`,
  never clear. The latest report and a 7-day/256-record finding ring live in
  `edr-state.json` (state version 2, version 1 accepted). Country labels come
  from the configured GeoIP database and are geolocation, not attribution.
  Findings remain LOG-only and the view never changes the WAF.
- `tls.acme` enables automatic certificates through ACME with TLS-ALPN-01
  challenges; it replaces `tls.cert_file`/`tls.key_file`, is validated at load
  time (no wildcards, no IPs), and is applied at startup like the rest of the
  `tls` block. Issued material is cached under `tls.acme.cache_dir` (default
  `/var/lib/kunato/acme`, mode 0600 files in a 0700 directory).
- Evaluation order is document order; `enabled: false` disables a category or rule.
- Write rules in the compact style shown in `docs/development.md`: `name` on one
  line and a flow-style `match` mapping on the next, falling back to block style
  only for larger match mappings.
- `dist/rules.yaml` is the artifact every install with `rules_update` downloads
  every day, and `main` publishes the newest rule set to installs of every
  release. Rules in `rules.example.yaml` (and therefore in the generated
  `dist/rules.yaml`) must stay inside the rule-set format of the newest release:
  a new field, match target, action, or phase makes every installed release
  reject the whole candidate and freeze its updates, so it needs a release
  rather than a rule update. `scripts/check-rules-compat.sh` is the gate (it
  builds the newest tag and validates the published file with it); see
  `docs/rule-updates.md` for the mechanism and `docs/development.md`, "Rule set
  format compatibility", for the policy.
- `docs/kunato-yaml-config.md` is the source of truth for the YAML field
  reference. When adding, removing, renaming, or changing the default of a
  configuration field, update its minimum example, complete example, and table
  in the same change. Keep `README.md`, `README.ja.md`, and `rules.example.yaml`
  consistent with the new defaults.

## Commands

```sh
cargo build                      # Debug build
cargo build --release            # Release build
cargo run -- --config rules.yaml # Run locally
cargo test                       # Run all tests
cargo fmt                        # Format code
cargo clippy --all-targets -- -D warnings  # Lint; warnings are errors
./scripts/check-deny.sh          # Dependency, license, advisory, and source audit (read-only-safe)
./scripts/check-unit-hardening.sh  # systemd unit hardening and exposure score
cargo fmt --manifest-path blackbox/Cargo.toml
cargo clippy --manifest-path blackbox/Cargo.toml --all-targets -- -D warnings
./scripts/blackbox-test.sh       # End-to-end black-box test with colored report
./scripts/security-lab.sh prepare             # Prepare pinned lab images and fixtures
./scripts/security-lab.sh run --sandbox-suite all  # Isolated WAF sandbox suites with evidence
./scripts/security-lab.sh run --sandbox-suite protocol  # Raw protocol and WebSocket cases
./scripts/security-lab.sh run --sandbox-suite agentic   # Deterministic agentic TTP chain
./scripts/security-lab.sh run --sandbox-suite slow     # Bounded slow-HTTP availability
./scripts/security-lab.sh run --sandbox-suite load     # k6 mixed load with recovery
./scripts/security-lab.sh shell                        # Persistent manual attack shell
./scripts/security-lab.sh pentest                      # Receipt fixture behind Kunato for an external attacker
./scripts/check-rules-compat.sh  # Published rules vs. the newest release binary
./scripts/check-dbip-freshness.sh # Embedded DB-IP Lite freshness check (<= 45 days)
./scripts/ui-smoke.sh            # Console UI module load-order and namespace check
git config core.hooksPath .githooks # Enable repository pre-commit and pre-push hooks
./scripts/release.sh X.Y.Z       # Cut a release: bump, commit, tag, and push
./scripts/generate-signing-keys.sh  # Create the release and rules signing keys
./scripts/sign-artifact.sh KEY FILE # Detached minisign signature (FILE.minisig)
./scripts/sign-release.sh vX.Y.Z # Required after release.sh: sign and upload install.sh + SHA256SUMS
```

### Release procedure

`./scripts/release.sh X.Y.Z` only pushes the tag and lets the release workflow
publish binaries and the rule set. It does **not** sign the release assets.
After the Release workflow finishes, run the manual signing step on the machine
that holds the release key:

```sh
./scripts/sign-release.sh vX.Y.Z
```

This uploads `install.sh.minisig` and `SHA256SUMS.minisig`. The command verifies
the release workflow's build provenance for `SHA256SUMS` with
`gh attestation verify` and refuses to sign an unattested checksum file;
`--allow-unattested` is only for a historical release. They are mandatory:
`kunato upgrade` verifies both before running the installer as root, and a
release without them fails with `release download request returned 404`.
Confirm the release assets include both signatures before announcing the release
as complete. The command needs the release key (`~/.config/kunato/keys/release.key`
or `KUNATO_RELEASE_KEY`), `minisign`, an authenticated `gh`, and the pushed tag.

Before finishing any task, always run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`,
`./scripts/check-deny.sh`, and `cargo test`, in that order. The wrapper runs
`cargo deny check` with a writable temporary advisory database, so it also works when
`$CARGO_HOME` is read-only; use it instead of invoking `cargo deny check` directly.
When touching `blackbox/`, run its `cargo fmt` and `cargo clippy` variants as well.
The repository pins its Rust version in `rust-toolchain.toml` (shared with GitHub
Actions workflows) and ships `.githooks/pre-commit` and `.githooks/pre-push`
(`git config core.hooksPath .githooks`).
If a command is unavailable or fails for environmental reasons, report it instead of
ignoring it. The dependency policy lives in `deny.toml`; do not loosen it without an
explicit reason.

## Design Invariants

1. **Rule evaluation order:** Rules are grouped into categories and evaluated in
   document order — categories in the order they appear, then rules within each
   category. Categories have a `phase` (`request` by default, or `response`);
   the two phases are evaluated independently and in document order within each
   phase. A rule's `action` and `response` override the category defaults, and
   every rule must resolve to an effective action at load time (a `threshold`
   category instead scores matching rules and applies the category action once
   the threshold is reached). `ALLOW` stops
   evaluation within its phase (`request`: forward; `response`: pass the upstream
   response through unchanged); `BLOCK` responds and stops; `LOG` records the
   match and continues evaluation. Under the global `mode: detection`, a
   `BLOCK` match is recorded as a detection and evaluation continues; this
   changes enforcement only, never the rule's configured action or order. If no
   rule matches, the request or response is passed through. Match conditions are combined with logical AND, while list
   values are ORed within a field.
2. **Hot reload safety:** A new configuration must be parsed and validated before it
   replaces the active one. Apply it atomically. If it is invalid, keep the last
   known good configuration and log the error.
3. **Request path robustness:** Never panic while handling a request. Avoid
   `unwrap()` / `expect()` in request-handling paths. All client input is untrusted.
4. **Bounded resources:** Bound queues, buffers, and per-source state. Compile
   regexes once at load time and guard against pathological patterns (ReDoS).
5. **Fault tolerance first:** Upstream timeouts, malformed requests, and reload
   failures must degrade gracefully, never crash the process.
6. **DoS / DDoS mitigation is automatic:** Detection and throttling operate without
   manual intervention and stay independent of user-defined rules.
7. **Simple deployment:** Keep the deployment surface minimal — one binary and one
   configuration file. Do not require a database, external services, or runtime
   dependencies.

## Testing Guidelines

- Add unit tests alongside the modules they cover.
- Add integration tests using a mock upstream HTTP server.
- Required scenarios include: rule precedence, each action type, invalid
  configuration reload retaining previous rules, and rate-limit behavior.
- Keep tests deterministic; avoid network access to external hosts.
- CVE coverage in `blackbox/requests/`: only add requests for vulnerabilities
  with a CVSS base score of 7.0 or higher, and only when the attack is
  reproducible with an HTTP request.

## Commit Conventions

- Write commit messages in English, in the imperative mood (e.g. `Add YAML rule loader`).
- Only commit when the user explicitly asks.
- Do not commit secrets or credentials.

## Do Not

- Do not write comments, documentation, or identifiers in Japanese.
- Do not add unnecessary comments; prefer self-explanatory code.
- Do not introduce a dependency or framework without checking `Cargo.toml` first.
- Do not weaken the design invariants above for convenience.
