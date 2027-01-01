# Kunato YAML configuration reference

Kunato uses one YAML file. Defaults are applied before validation, so a normal
single-site deployment only needs the public host name. The full example below
is a working configuration; every field is listed in the tables that follow.

## Minimum configuration

```yaml
host: example.com
```

This starts a blocking WAF on `[::]:443` (dual-stack, with an IPv4 fallback when
the dual-stack bind is unavailable), forwards to
`http://127.0.0.1:8080`, obtains certificates through ACME for `example.com`,
enables the default decoy policy and generated `https://example.com` site,
enables behavioral protection, runs the console on `127.0.0.1:9091`, and keeps
`/var/lib/kunato/rules.yaml` current.

Add a field only to override a default. Common overrides:

```yaml
host: example.com

# Force IPv4-only instead of the dual-stack default.
listen: 0.0.0.0:443

# Receive ACME expiry notices; domains default to [host].
tls:
  acme:
    contact: admin@example.com

# Additional names or IPs. host is always allowed.
allowed_hosts:
  - www.example.com
  - 172.238.31.29

# Optional upstream override.
upstream: http://127.0.0.1:3000
```

When `host` is absent, defaults that need a public origin stay off: ACME, the
generated decoy site, the default `allowed_hosts`, the default managed rule file,
and the rule updater. Fully explicit and test configurations can omit `host`.

## Complete example

Create the referenced `overrides_file` before enabling it. The default
`/var/lib/kunato/rules.yaml` may be created later by the updater; a missing
default rules file is treated as empty at startup. This example validates with
`kunato --config FILE --validate`.

```yaml
host: example.com
listen: "[::]:443"
upstream: http://127.0.0.1:8080
mode: blocking

error_page:
  mode: branded
  stealth_for_engaged: true

sandbox:
  mode: auto

allowed_hosts:
  - www.example.com
  - 127.0.0.1

client_ip:
  trusted_proxies: [10.0.0.10/32]
  header: x-forwarded-for

geoip:
  database: /var/lib/kunato/dbip-country-lite.mmdb
  strict: false
  policy:
    only: [JP]
    unknown: block
    action: log
    exempt: [127.0.0.1/32, '::1/128']
    # block: [KP]   # use exactly one of only/block

content_routes:
  - path: ^/admin/posts(?:/|$)
    methods: [POST, PUT, PATCH]

categories:
  - name: local-policy
    description: Local request rules
    enabled: true
    phase: request
    action: BLOCK
    response: { status: 403, body: "blocked\n" }
    rules:
      - name: block-legacy-admin
        description: Block the old administrative UI
        enabled: true
        action: BLOCK
        response: { status: 404 }
        limit: { requests: 30, window: 1m }
        match:
          path: ['^/old-admin(/|$)']
          method: [GET, POST]
  - name: response-policy
    description: Response-side logging
    enabled: true
    phase: response
    action: LOG
    rules:
      - name: log-server-errors
        match: { status: [500, 502, 503, 504] }

rules_file: /var/lib/kunato/rules.yaml
# overrides_file: /etc/kunato/overrides.yaml   # create it before enabling

rules_update:
  enabled: true
  url: https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml
  checksum_url: https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml.sha256
  allow_unsigned: false
  interval: 24h
  jitter_percent: 10
  max_bytes: 1048576

timeouts:
  header_read: 10s
  body_read: 30s
  upstream_connect: 5s
  upstream_response: 30s
  response_body: 5m
  shutdown_grace: 10s
  connection_idle: 60s
  websocket_idle: 10m

limits:
  max_path_bytes: 8192
  max_header_bytes: 32768
  max_headers: 100
  max_body_bytes: 8388608
  websocket_message_bytes: 1048576
  max_response_body_bytes: 1048576
  body_inspection: strict
  upload_inspection: strict
  upload_expansion:
    enabled: true
    max_bytes: 67108864
    max_total_bytes: 67108864
    max_entries: 4096
  upload_image:
    max_width: 16384
    max_height: 16384
    max_pixels: 64000000
  max_concurrent_streams: 100
  graphql:
    enabled: true
    paths: [/graphql]
    max_depth: 20
    max_fields: 1000
    block_introspection: true
  jwt:
    enabled: true
    allowed_algorithms: [RS256, ES256]
    require_exp: true
    allowed_issuers: [https://issuer.example.com]
    allowed_audiences: [kunato]
    leeway: 60s
    scalar_identity_claims: true
    algorithm_confusion: true
  hardening:
    ssrf:
      internal_hosts: [localhost, 127.0.0.1]
      internal_suffixes: [.internal, .local]
    duplicate_parameters:
      enabled: true
      strict: false
      json_keys: true
      allow_parameters: [tag]
      signing_parameters: [_hash]
    cache_deception:
      enabled: true
      static_suffixes: [.css, .js, .png]
      auth_cookies: [session, auth]
      exempt_prefixes: [/_next/static/, /_nuxt/, /_app/, /assets/, /static/]
    redirects:
      allowed_hosts: [example.com]
      parameters: [next, return_to]
    sql_concat: true
  form:
    enabled: true
    max_parts: 64
    max_headers_per_part: 16
    max_part_header_bytes: 8192
    max_field_name_bytes: 1024
    max_nesting_depth: 16
    max_fields: 1000
    max_empty_files: 16
    max_complexity: 4096
  json:
    max_keys: 1024
  saml:
    mode: strict
    max_decoded_bytes: 1048576
    multi_assertion: block
    unsigned: log
  response_dlp:
    credit_card:
      mode: block
      bulk_threshold: 5
      min_luhn_ratio: 0.7
      exclude_paths: []
    email:
      mode: block
      scope: tiered
      exempt_operators: true
      min_unique: 5
      include_probing: true
      include_sqlite_dump: true
      exclude_paths: []
      drip:
        enabled: true
        window: 15m
        source_min_unique: 10
        route_min_unique: 30
        route_min_sources: 3
        route_duration: 15m
    user_directory:
      mode: block
      scope: tiered
      exempt_operators: true
      min_records: 100
      include_probing: true
      exclude_paths: []

protection:
  enabled: true
  allowlist: [127.0.0.1/32]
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
    obfuscate_retry_after: true
    retry_after_min: 30s
    retry_after_max: 90s
    probe_extension: 15s
  behavior:
    enabled: true
    window: 60s
    min_requests: 30
    enumeration:
      enabled: true
      action: BLOCK
      not_found_ratio: 0.5
      distinct_paths: 40
      detect_spa_soft_404: true
      count_server_errors: true
    auth:
      enabled: true
      action: BLOCK
      min_failures: 20
      paths: ['(?i)^/admin/login$']
      success:
        - path: '(?i)^/admin/login$'
          methods: [POST]
          statuses: [302]
    global_auth:
      enabled: true
      window: 60s
      min_failures: 100
      action: BLOCK
      ban: 60s
    scraping:
      enabled: true
      action: LOG
      min_requests: 40
      distinct_paths: 40
    session:
      enabled: true
      cookies: [session, _session_id, JSESSIONID, PHPSESSID, connect.sid, token, __session, nuxt-session, next-auth.session-token, __Secure-next-auth.session-token, authjs.session-token, __Secure-authjs.session-token, better-auth.session_token]
      baseline_min_observations: 2
      baseline_ttl: 720h
      max_tracked: 10000
      taint_ttl: 15m
      taint_fast_ban_blocks: 3
      track_bearer: true
      propagate_decoy_coupling: true
      retroactive_taint_window: 5m
    sequence:
      enabled: true
      action: BLOCK
      short_window: 10m
      long_window: 24h
      half_life: 6h
      threshold: 12
      min_windows: 2
      min_dimensions: 2
      ban: 5m
    probing:
      enabled: true
      action: BLOCK
      window: 2m
      min_blocks: 8
      min_rules: 2
      ban: 2m
    under_fire:
      enabled: true
      action: BLOCK
      window: 5m
      min_blocks: 8
      min_sources: 2
      ban: 2m

admin:
  enabled: true
  listen: 127.0.0.1:9090

console:
  enabled: true
  listen: 127.0.0.1:9091
  source: 127.0.0.1:9090
  instance: local-waf
  storage_dir: /var/lib/kunato/console
  max_bytes: 1073741824
  event_retention: 168h
  allowed_clients: []
  allowed_hosts: []
  auth:
    enabled: false
    token_file: /var/lib/kunato/console/console-token
  # tls:
  #   cert_file: /var/lib/kunato/acme/cert.pem
  #   key_file: /var/lib/kunato/acme/key.pem   # omit for a combined bundle
  edr:
    enabled: true
    window: 1h
    baseline: 168h
  ip_info:
    asn_database: /var/lib/kunato/dbip-asn-lite.mmdb.gz
    rdap:
      enabled: true
      timeout: 4s
      cache_ttl: 24h
      cache_entries: 256

admin_access:
  enabled: true
  default: open
  presets: true
  default_ttl: 10m
  max_ttl: 1h
  max_overrides: 64
  functions:
    - name: custom-admin
      paths: ['^/admin(/|$)']
      exclude: ['^/admin/health$']

tls:
  # Static certificates are an alternative to ACME:
  # cert_file: /etc/kunato/tls/cert.pem
  # key_file: /etc/kunato/tls/key.pem
  acme:
    enabled: true
    domains: [example.com, www.example.com]
    contact: admin@example.com
    staging: false
    directory: https://acme-v02.api.letsencrypt.org/directory
    cache_dir: /var/lib/kunato/acme
    allowed_origins: [https://example.com]
    profile: shortlived
    key_type: p384

http3:
  enabled: true
  listen: "[::]:443"

response_headers:
  remove: [server, x-powered-by]
  set:
    server: kunato
    x-content-type-options: nosniff

php:
  enabled: true
  hosts: [example.com]
  paths: [/app]
  block_multipart: false
  block_upload_progress: true
  upload_progress_names: [PHP_SESSION_UPLOAD_PROGRESS]
  session_cookies: [PHPSESSID]
  max_session_id_bytes: 256
  session_id_pattern: '^[A-Za-z0-9,-]+$'

decoys:
  enabled: true
  token_ttl: 2h
  on_reuse: MIRAGE
  on_occurrence: LOG
  camouflage:
    mode: origin
    not_found:
      style: html
      # content_type: text/html; charset=utf-8   # only with style: custom
      # body: "<h1>Not Found</h1>"               # only with style: custom
  default_site: default
  families: [env, vcs, backup, cloud, ssh, ci, history, debug, api-docs]
  ghost: { upstream_404: true, rule_404: true, spa_soft_404: true }
  discovery: { robots: true, sitemap: true, security_txt: true }
  ladder: true
  trail: { enabled: true, landing: 40 }
  phantom:
    enabled: true
    jwt: true
    sqli: true
    ssti: true
    idor: true
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 2
      burst: 4
      confirmed_requests_per_second: 0.2
      confirmed_burst: 2
      mutation_cost: 2
      block_penalty: 2
      exempt_static: true
      tarpit_min_delay: 250ms
      tarpit_max_delay: 1200ms
      tarpit_grace_requests: 0
      tarpit_max_concurrent: 32
    sequence:
      enabled: true
      weight: 4
      fast_ban: true
      fast_ban_blocks: 4
    lock_admin_access: { enabled: false, scope: source, ttl: 30m }
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: false
      on_probing: true
  steering:
    enabled: true
    world: auto
    posture: retention
    branching: 3
    surface_deflection: true
    high_cot_artifacts: true
    milestones: true
    deterrence: true
  mcp:
    enabled: true
    discovery: true
    ghost_root: true
    expose_root: false
  shadow:
    enabled: true
    require_cors_immune: true
    intercept_open_admin: true
    console: true
    sql: true
  issuance: { per_minute: 120, burst: 24, per_source_per_minute: 20, per_source_burst: 8 }
  verification: { per_second: 256, burst: 256 }
  observation: { body: true }
  sites:
    - name: default
      origin: https://example.com
      sink: /_decoy/api/v1/storage/list
      token_prefix: sk_live_
      presets: [dotenv, git-config, wordpress-backup]
      disabled_paths: []
      aliases: [www.example.com]
      paths:
        - { path: /internal/notes.txt, template: notes }
```

## Top-level settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `host` | none | Primary public host name. It seeds `allowed_hosts`, ACME domains, the generated decoy site, the remote console host list, the default `rules_file`, and the rule updater. |
| `listen` | `"[::]:443"` | TCP address and port for the main listener. The default binds dual-stack and falls back to `0.0.0.0:443` when a dual-stack IPv6 socket cannot be created or bound; set `0.0.0.0:443` to force IPv4. IPv6 literals must be quoted. |
| `upstream` | `http://127.0.0.1:8080` | Base URL of the upstream HTTP server. |
| `mode` | `blocking` | `blocking` enforces `BLOCK` actions and behavioral bans; `detection` records them and forwards traffic. Availability controls stay enforced in both modes. |
| `error_page.mode` | `branded` | `branded` serves Kunato's mascot HTML error page to browser clients; `stealth` serves minimal brand-free HTML without `Kunato`, repository links, or `/__kunato/error.png` (and hides `/__kunato/error.png` globally). |
| `error_page.stealth_for_engaged` | `true` | Automatically switches HTML error pages to stealth and hides `/__kunato/error.png` for decoy-engaged or currently banned sources even when `error_page.mode` is `branded`. |
| `sandbox` | `mode: auto` | In-process Landlock/seccomp sandbox. Omitted means `mode: auto`. See the sandbox table below. |
| `allowed_hosts` | `host` only | Additional Host names and IP literals. The primary `host` is always accepted. An explicit empty list or null is invalid. |
| `client_ip` | absent | Trusted-proxy client identity resolution. See the client-IP table below. |
| `geoip` | embedded DB-IP Lite | Country database and admission policy. See the GeoIP table below. |
| `content_routes` | `[]` | Routes whose request body is authored content, not parameters. Body-targeting rules are skipped; every other check remains. |
| `categories` | `[]` | Inline rule categories. External sources are evaluated around this list; see rule precedence. |
| `rules_file` | `/var/lib/kunato/rules.yaml` when `host` is set; otherwise none | Managed categories-only rule file. A missing default file starts empty until the updater creates it; an existing but empty or blank managed file is rejected so a truncated set cannot silently disable the rules. Enabled `ALLOW` categories or rules in `rules_file` are rejected at load/reload time. A blank `overrides_file` is allowed. |
| `overrides_file` | none | Categories-only local exceptions and `disabled_rules`, evaluated before every other source. The file must exist when configured. |
| `rules_update` | enabled with project URLs when `host` is set; disabled when omitted without `host` | Daily managed-rule refresh. See the rule update table below. |
| `timeouts` | see below | Listener, upstream, and tunnel timeouts. |
| `limits` | see below | Protocol, body, form, upload, GraphQL, JWT, hardening, and SAML limits. |
| `protection` | enabled | Rate limits, connection caps, bans, and behavioral detection. |
| `admin` | enabled, `127.0.0.1:9090` | Loopback listener for metrics, maintenance, and admin-access commands. |
| `console` | enabled, `127.0.0.1:9091` | Read-only monitoring console process. |
| `admin_access` | enabled with presets, `default: open` | Named administrative functions and time-limited open/close overrides. |
| `tls` | ACME for `host` | Listener TLS. Omitted with `host` means ACME; static certificates are an alternative. |
| `http3` | enabled when TLS is configured | HTTP/3 over QUIC. Explicit `enabled: false` disables it. |
| `response_headers` | empty | Remove or replace response headers on upstream and WAF responses. |
| `php` | off until `hosts` or `paths` is set | PHP lifecycle and session-cookie checks. |
| `decoys` | enabled when `host` is set | Local deception, generated site, Phantom Oracles, coupling, and steering. |

## Sandbox

`kunato` (proxy), `kunato console`, `kunato update-rules`, and `kunato edr`
apply a two-stage Landlock (ABI 1–6) and single-BPF seccomp sandbox before
creating the Tokio runtime. The whole block is optional; omitting it uses
`auto` for every field.

| Setting | Default | Meaning |
| --- | --- | --- |
| `sandbox.mode` | `auto` | `auto` applies each mechanism the kernel and service manager allow, warning when one is unavailable. `require` fails startup unless Landlock FS and seccomp are both active (and single-thread verification passes). `off` skips confinement, policy path validation, and directory preparation completely; systemd hardening remains. |
| `sandbox.network` | `auto` | `auto` applies Landlock ABI 4+ TCP `BIND_TCP` / `CONNECT_TCP` port rules when supported (Linux 6.7+). `require` fails startup unless ABI 4+ TCP port rules are active (cannot be combined with `mode: off`). `off` disables Landlock TCP port rules while keeping filesystem and ABI 6 IPC scoping. |
| `sandbox.seccomp` | `auto` | `auto` selects a strict profile syscall `allowlist` on static `musl` release builds (blocking `socket(AF_UNIX, ...)`) and a hardened `denylist` on dynamically linked `glibc` builds. `allowlist` and `denylist` override the choice explicitly. |

Stage 1 confines initialization while one-shot inputs (manual TLS private keys,
native root CA certificates, `console-token`, and listening sockets) are loaded
and bound. Before the Tokio runtime starts, Kunato drops `CAP_NET_BIND_SERVICE`
(and all other capabilities for non-root runs), stacks Stage 2 without the
one-shot paths, sets `PR_SET_DUMPABLE(0)`, and installs a single seccomp filter
that also locks out `landlock_*`, `seccomp`, `capset`, `listen`, `PROT_EXEC`
mappings, namespace `clone` flags, and `prctl(PR_SET_DUMPABLE, ...)`.

All relative paths in `kunato.yaml` resolve against `kunato.yaml`'s parent
directory. Default state directories are separated under `/var/lib/kunato/`
(`rules/rules.yaml`, `acme/account/`, `acme/certs/`, `console/`), and managed
rule updates run outside the proxy via `kunato update-rules --due`
(`kunato-rules-update.timer`), leaving the proxy read-only on `rules/`.

`sandbox` is evaluated at startup. Changing `sandbox` fields, moving a
reloadable directory (`rules_file`, `overrides_file`, `geoip.database`) outside
the active domain, switching `upstream` from an IP literal to a hostname when
DNS was excluded, or changing `upstream` to an unlisted TCP port (under ABI 4+)
requires a restart. Restart-only `tls` path edits warn without blocking rule
reloads. `kunato --validate` probes Landlock/seccomp support, prints Stage 2
summaries, and fails when `mode: require` or `network: require` is not met.

Landlock ABI 4 filters TCP ports only and does not replace an IP-level egress
firewall. See [sandbox-design.md](sandbox-design.md) for the threat model,
state/user isolation matrix, optional `nftables` snippet, and residual risks.

## Timeouts

| Setting | Default | Meaning |
| --- | --- | --- |
| `timeouts.header_read` | `10s` | Time allowed to read a request head. |
| `timeouts.body_read` | `30s` | Time allowed to read a request body. |
| `timeouts.upstream_connect` | `5s` | TCP/TLS connection timeout to the upstream. |
| `timeouts.upstream_response` | `30s` | Time allowed for the upstream response head. |
| `timeouts.response_body` | `5m` | Total time allowed for the response body across HTTP/1.1, HTTP/2, and HTTP/3 streams. Server-Sent Events (`text/event-stream`) are exempt from this fixed total duration while `timeouts.connection_idle` remains active. |
| `timeouts.shutdown_grace` | `10s` | Grace period for in-flight work during shutdown. |
| `timeouts.connection_idle` | `60s` | Idle keep-alive connection lifetime. |
| `timeouts.websocket_idle` | `10m` | Idle WebSocket tunnel lifetime. |

## Limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `limits.max_path_bytes` | `8192` | Maximum request target/path length. |
| `limits.max_header_bytes` | `32768` | Maximum combined request header bytes. |
| `limits.max_headers` | `100` | Maximum request header fields. |
| `limits.max_body_bytes` | `8388608` (8 MiB) | Request body inspection limit. |
| `limits.websocket_message_bytes` | `1048576` (1 MiB) | Maximum inspected WebSocket message. |
| `limits.max_response_body_bytes` | `1048576` (1 MiB) | Response body prefix available to response rules. |
| `limits.body_inspection` | `strict` | `strict` rejects over-limit bodies that must be inspected; `stream` inspects the prefix and forwards the rest. |
| `limits.upload_inspection` | `strict` | `off`, `mismatch`, or `strict` multipart/script upload content checks. |
| `limits.upload_expansion.enabled` | `true` | Decompress gzip/ZIP uploads for inspection. |
| `limits.upload_expansion.max_bytes` | `67108864` (64 MiB) | Expanded bytes allowed per archive. |
| `limits.upload_expansion.max_total_bytes` | `67108864` (64 MiB) | Expanded bytes allowed across one request. |
| `limits.upload_expansion.max_entries` | `4096` | ZIP entries inspected per archive. |
| `limits.upload_image.max_width` | `16384` | Maximum declared image width in pixels; `0` disables the bound. |
| `limits.upload_image.max_height` | `16384` | Maximum declared image height in pixels; `0` disables the bound. |
| `limits.upload_image.max_pixels` | `64000000` | Maximum declared total image pixels; `0` disables the bound. |
| `limits.max_concurrent_streams` | `100` | Maximum concurrent HTTP/2 / HTTP/3 streams per connection. |
| `limits.graphql.enabled` | `true` | Enable GraphQL document analysis. |
| `limits.graphql.paths` | `[]` | Extra exact GraphQL endpoint paths; `/graphql`, `/api/graphql`, and `/gql` are recognized automatically. |
| `limits.graphql.max_depth` | `20` | Maximum selection depth. |
| `limits.graphql.max_fields` | `1000` | Maximum expanded field selections. |
| `limits.graphql.block_introspection` | `true` | Reject `__schema` and `__type` queries. |
| `limits.jwt.enabled` | `false`; enabled when `allowed_algorithms` is non-empty | Enable explicit JWT algorithm/claim pinning; explicit `false` disables pinning without turning off the independent default guards below. |
| `limits.jwt.allowed_algorithms` | `[]` | Accepted JWT `alg` values; required when explicit pinning is enabled. |
| `limits.jwt.require_exp` | `false` | Require an `exp` claim. |
| `limits.jwt.allowed_issuers` | `[]` | Accepted `iss` values. |
| `limits.jwt.allowed_audiences` | `[]` | Accepted `aud` values. |
| `limits.jwt.leeway` | `60s` | Clock skew allowance for time claims. |
| `limits.jwt.scalar_identity_claims` | `true` | Reject JWT payloads whose standard scalar claims (`sub`, `iss`, `jti`, `exp`, `nbf`, `iat`, `auth_time`) or singular identity claims (e.g., `id`, `data.id`, `user_id`, `role`, `email`) carry JSON arrays/objects or NoSQL `$` query operators; preserves OIDC multi-value claims (`aud`, `roles`, `groups`, `firebase.identities`). |
| `limits.jwt.algorithm_confusion` | `true` | Cache origin-served PEM/JWKS public keys to reject `HS256`/`HS384`/`HS512` JWTs signed with an origin public key, and reject symmetric HMAC JWTs when the upstream origin has been observed issuing asymmetric JWTs (`RS*`/`PS*`/`ES*`/`EdDSA`) without issuing symmetric HMAC JWTs. |
| `limits.hardening.ssrf.enabled` | enabled when a host or suffix is listed | Reject SSRF-shaped internal destinations; explicit `false` disables it. |
| `limits.hardening.ssrf.internal_hosts` | `[]` | Exact internal host names to protect. |
| `limits.hardening.ssrf.internal_suffixes` | `[]` | Internal suffixes; a leading dot is optional. |
| `limits.hardening.duplicate_parameters.enabled` | `true` | Reject conflicting duplicate query/form parameters. Signed queries with a configured signing parameter also reject PHP-normalized aliases, conflicting duplicate scalar names, empty names, and forms over 1000 pairs, even when this switch is false. |
| `limits.hardening.duplicate_parameters.strict` | `false` | Check every name; the default checks privilege, identity, redirect, and `_hash` names only. |
| `limits.hardening.duplicate_parameters.json_keys` | `true` | Also inspect duplicate JSON keys. |
| `limits.hardening.duplicate_parameters.allow_parameters` | `[]` | Parameter names allowed to repeat. |
| `limits.hardening.duplicate_parameters.signing_parameters` | `[_hash]` | Parameter names that mark a signed query; accepts custom UriSigner hash parameter names. |
| `limits.hardening.cache_deception.enabled` | `true` | Reject cache-deception path/cookie shapes. |
| `limits.hardening.cache_deception.static_suffixes` | `[]` | Static suffixes; empty uses the built-in list. |
| `limits.hardening.cache_deception.auth_cookies` | `[]` | Authentication cookies; empty uses the built-in list. |
| `limits.hardening.cache_deception.exempt_prefixes` | built-in SPA/static prefixes | Path prefixes (up to 64, starting and ending with `/`) exempted from cache-deception checks when every decoded and normalized path form has no `..`, `;`, or encoded separators. Omit to use built-in prefixes (`/_next/static/`, `/_nuxt/`, `/_app/`, `/_astro/`, `/_build/`, `/assets/`, `/static/`, `/build/`, `/dist/`, `/public/`, `/chunks/`, `/js/`, `/css/`, `/images/`, `/img/`, `/fonts/`, `/media/`); set `[]` to disable prefix exemptions. Exact clean root static files (`/favicon.ico`, `/robots.txt`, `/sitemap.xml`, `/manifest.json`, `/main.js`, `/sw.js`, etc.) remain exempt. |
| `limits.hardening.redirects.enabled` | enabled when an allowed host is listed | Validate redirect targets; explicit `false` disables it. |
| `limits.hardening.redirects.allowed_hosts` | `[]` | Hosts accepted as redirect targets. |
| `limits.hardening.redirects.parameters` | `[]` | Redirect parameter names; empty uses the built-in list. |
| `limits.hardening.sql_concat` | `true` | Built-in `sql-injection/quote-concat-expression` guard blocking SQL quote-breakout `\|\|` concatenation expressions (`'\|\|'%'\|\|'`, `'\|\|(1+1)\|\|'`, `'\|\|char(37)\|\|'`, `' \|\| true \|\| '`), SQLite `==` pipe tautologies (`'\|\|(1==1)`), and comment-terminated `\|\|` breakouts across path, query, body, cookies, headers, and WebSocket frames (respects `ALLOW`, `content_routes`, `mode: detection`, and `disabled_rules`). |
| `limits.form.enabled` | `true` | Validate decoded multipart and URL-encoded forms. |
| `limits.form.max_parts` | `64` | Maximum multipart parts. |
| `limits.form.max_headers_per_part` | `16` | Maximum headers per part. |
| `limits.form.max_part_header_bytes` | `8192` | Maximum header bytes per part. |
| `limits.form.max_field_name_bytes` | `1024` | Maximum field-name bytes. |
| `limits.form.max_nesting_depth` | `16` | Maximum decoded nesting depth. |
| `limits.form.max_fields` | `1000` | Maximum decoded fields. |
| `limits.form.max_empty_files` | `16` | Maximum empty file parts. |
| `limits.form.max_complexity` | `4096` | Maximum aggregate form complexity. |
| `limits.json.max_keys` | `1024` | Maximum member keys in any JSON object; `0` disables the check. |
| `limits.saml.mode` | `strict` | `off`, `log`, or `strict` SAML structural inspection. |
| `limits.saml.max_decoded_bytes` | `1048576` (1 MiB) | Request-wide decoded SAML budget. |
| `limits.saml.multi_assertion` | `block` | `log` or `block` for multiple assertions with different subjects. |
| `limits.saml.unsigned` | `log` | `log` or `block` for an unsigned SAML response. |
| `limits.response_dlp.credit_card.mode` | `block` | `block`, `log`, or `off` for response-phase unmasked credit-card PAN detection (`response-dlp/credit-card-pan`). |
| `limits.response_dlp.credit_card.bulk_threshold` | `5` | Minimum distinct IIN/BIN + Luhn valid PANs required for unlabeled bulk-dump detection, `1..=1000`. |
| `limits.response_dlp.credit_card.min_luhn_ratio` | `0.7` | Minimum ratio of Luhn-valid PAN occurrences over IIN-matching 13–19 digit candidates for bulk detection, `0.1..=1.0`. |
| `limits.response_dlp.credit_card.exclude_paths` | `[]` | Regex path patterns (up to 64) excluded from credit-card DLP when every decoded/normalized path form matches (for example documentation pages listing test cards). |
| `limits.response_dlp.email.mode` | `block` | `block`, `log`, or `off` for response-phase bulk email exfiltration detection (`response-dlp/email-bulk-exfiltration`). |
| `limits.response_dlp.email.scope` | `tiered` | `tiered` (default: three-tier policy — operators are auto-exempt when `exempt_operators: true`, unengaged non-operators receive bulk textual/structured/HTML responses with emails masked to `<first>***@***.invalid` including chunked streaming redaction past `max_response_body_bytes` while binary SQLite dumps still block, and confirmed attackers are blocked / oracle-degraded), `engaged` (block confirmed attackers only; pass unengaged responses unmodified), or `all` (block every non-operator client). |
| `limits.response_dlp.email.exempt_operators` | `true` | Automatically exempt operator clients matched by `protection.allowlist` or an active per-client manual `kunato admin-access open --client <ip>` override (never broad non-client `open` or `default: open`). |
| `limits.response_dlp.email.min_unique` | `5` | Minimum distinct case-insensitive email addresses required to trigger bulk email DLP, `1..=1000`. Single-user profile responses stay allowed for stealth. |
| `limits.response_dlp.email.include_probing` | `true` | When `scope: engaged`, also treat sources confirmed by `behavior.probing` / `behavior.under_fire` (and non-decoy tainted sessions) as eligible for email DLP. |
| `limits.response_dlp.email.include_sqlite_dump` | `true` | When enabled, inspect binary `SQLite format 3\0` database dump responses for embedded email addresses (`kind=sqlite_dump`) even though they contain NUL bytes. |
| `limits.response_dlp.email.exclude_paths` | `[]` | Regex path patterns (up to 64) excluded from email DLP when every decoded/normalized path form matches. |
| `limits.response_dlp.email.drip.enabled` | `true` | Track cumulative distinct email addresses across repeated low-volume responses (1–4 emails per response) to defeat slow IDOR loops, small-page walks, cross-IP JWT dripping, and distributed scraping. |
| `limits.response_dlp.email.drip.window` | `15m` | Sliding budget window (`10s..=24h`) for per-IP, per-session, and normalized-route cumulative unique email counts. |
| `limits.response_dlp.email.drip.source_min_unique` | `10` | Cumulative distinct case-insensitive email addresses returned to one IP or one session credential (cookie/Bearer) within `window` before subsequent email responses are masked (Tier 2) or blocked (Tier 3); `0` disables per-source/session budgets, `0..=1000`. Repeated responses carrying the same single email (such as `/api/me`) stay at count `1`. |
| `limits.response_dlp.email.drip.route_min_unique` | `30` | Cumulative distinct email addresses returned across a normalized route pattern (such as `/api/users/:id`) within `window` before tripping the distributed route circuit breaker; `0` disables the route breaker, `0..=5000`. |
| `limits.response_dlp.email.drip.route_min_sources` | `3` | Minimum distinct client IPs required alongside `route_min_unique` to trip the route circuit breaker, `1..=1000`. |
| `limits.response_dlp.email.drip.route_duration` | `15m` | Duration (`10s..=24h`) a tripped route circuit breaker remains active, forcing masking (Tier 2) or blocking (Tier 3) on every non-operator email response on that route pattern. |
| `limits.response_dlp.user_directory.mode` | `block` | `block`, `log`, or `off` for response-phase bulk user-directory JSON detection on HTTP responses and WebSocket server-to-client frames (`response-dlp/user-directory-bulk`). |
| `limits.response_dlp.user_directory.scope` | `tiered` | `tiered` (default: operators exempt when `exempt_operators: true`, unengaged non-operators receive JSON responses with user records masked, and confirmed attackers are blocked), `engaged` (block confirmed attackers only), or `all` (block every non-operator client). |
| `limits.response_dlp.user_directory.exempt_operators` | `true` | Automatically exempt operator clients matched by `protection.allowlist` or an active per-client manual `kunato admin-access open --client <ip>` override. |
| `limits.response_dlp.user_directory.min_records` | `100` | Minimum number of user-shaped JSON objects in one array to trigger bulk user-directory DLP, `2..=10000`. User-shaped objects contain at least two normalized fields from a user-directory set (`email`, `username`, `password`, `role`, `deluxeToken`, `lastLoginIp`, `totpSecret`, names, phone, and related names). Truncated prefixes are scanned incrementally; masking fails closed to a block when the full body cannot be rewritten. |
| `limits.response_dlp.user_directory.include_probing` | `true` | When `scope: engaged`, also treat sources confirmed by `behavior.probing` / `behavior.under_fire` and non-decoy tainted sessions as eligible for user-directory DLP. |
| `limits.response_dlp.user_directory.exclude_paths` | `[]` | Regex path patterns (up to 64) excluded from user-directory DLP when every decoded/normalized path form matches. |

## Protection

| Setting | Default | Meaning |
| --- | --- | --- |
| `protection.enabled` | `true` | Enable rate limits, connection caps, bans, and behavioral detection. |
| `protection.allowlist` | `[]` | Source CIDRs exempt from protection. This is not a rule `ALLOW`. |
| `protection.max_connections_per_ip` | `32` | Concurrent connections per direct transport peer; peers matched by `client_ip.trusted_proxies` are exempt from the per-IP cap while `protection.max_connections` still applies globally. |
| `protection.max_connections` | `1024` | Concurrent connections overall. |
| `protection.requests_per_second` | `20` | Per-source token refill rate. |
| `protection.burst` | `60` | Per-source token bucket capacity. |
| `protection.global_requests_per_second` | `2000` | Global request-rate budget. |
| `protection.max_tracked_ips` | `100000` | Bounded source-state table size. |
| `protection.aggregate_ipv6_prefix` | `64` | IPv6 prefix used for source aggregation. |
| `protection.ban.violations` | `5` | Violations before a ban. |
| `protection.ban.window` | `10s` | Violation counting window. |
| `protection.ban.duration` | `60s` | Initial ban duration. |
| `protection.ban.max_duration` | `1h` | Maximum escalated ban duration. |
| `protection.ban.obfuscate_retry_after` | `true` | Emit a deterministic jittered wire `Retry-After` inside `[retry_after_min, retry_after_max]` on banned `429` responses while keeping exact remaining ban time in internal logs. |
| `protection.ban.retry_after_min` | `30s` | Minimum obfuscated wire `Retry-After` duration. |
| `protection.ban.retry_after_max` | `90s` | Maximum obfuscated wire `Retry-After` duration (must be `>= retry_after_min`). |
| `protection.ban.probe_extension` | `15s` | Sliding ban extension applied (at most once per 30s cooldown, capped at `ban_started + max_duration`) when a banned source repeatedly polls during its ban (`0s` disables). |
| `protection.behavior.enabled` | `true` | Per-source and global behavioral observation. |
| `protection.behavior.window` | `60s` | Behavior window. |
| `protection.behavior.min_requests` | `30` | Minimum requests before enumeration scoring. |
| `protection.behavior.enumeration.enabled` | `true` | Enable missing-path and server-error enumeration detection. |
| `protection.behavior.enumeration.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.enumeration.not_found_ratio` | `0.5` | Missing/failure response ratio threshold (404, counted 5xx, and SPA soft-404). |
| `protection.behavior.enumeration.distinct_paths` | `40` | Distinct missing/failure path threshold. |
| `protection.behavior.enumeration.detect_spa_soft_404` | `true` | Count repeated `200 text/html` responses matching the passively observed root `/` SPA shell across distinct non-root paths as soft-404 enumeration. |
| `protection.behavior.enumeration.count_server_errors` | `true` | Count upstream `5xx` responses on non-static paths as missing-path enumeration evidence; disable when a broken upstream emits many 500s across many distinct paths. |
| `protection.behavior.auth.enabled` | `true` | Enable authentication-failure detection. |
| `protection.behavior.auth.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.auth.min_failures` | `20` | Failure threshold. |
| `protection.behavior.auth.paths` | built-in patterns | Custom authentication path regexes; omitted uses login/token/session/MFA/SSO patterns. |
| `protection.behavior.auth.success` | `[]` | Optional success observations: `path`, `methods` (default `[POST]`), and terminal `statuses`. Used by EDR success detectors. |
| `protection.behavior.global_auth.enabled` | `true` | Distributed authentication-failure tracking. |
| `protection.behavior.global_auth.window` | `60s` | Global failure window. |
| `protection.behavior.global_auth.min_failures` | `100` | Distributed failure threshold. |
| `protection.behavior.global_auth.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.global_auth.ban` | `60s` | Global authentication block duration. |
| `protection.behavior.scraping.enabled` | `true` | Enable 200-only path-walk detection. |
| `protection.behavior.scraping.action` | `LOG` | `LOG` by default so legitimate crawlers are not banned. |
| `protection.behavior.scraping.min_requests` | `40` | Minimum 200 responses. |
| `protection.behavior.scraping.distinct_paths` | `40` | Distinct 200 paths. |
| `protection.behavior.session.enabled` | `true` | Bounded session country tracking; contributes sequence evidence only. |
| `protection.behavior.session.cookies` | 13 built-in cookies (`session`, `_session_id`, `JSESSIONID`, `PHPSESSID`, `connect.sid`, `token`, `__session`, `nuxt-session`, NextAuth/Auth.js, BetterAuth) | Cookies hashed for the session baseline and cross-IP tainting. |
| `protection.behavior.session.baseline_min_observations` | `2` | Request-side baseline observations. |
| `protection.behavior.session.baseline_ttl` | `30d` (`720h`) | Baseline lifetime. |
| `protection.behavior.session.max_tracked` | `10000` | Bounded session table. |
| `protection.behavior.session.taint_ttl` | `15m` | Cross-IP session taint lifetime after a source using the session triggers Tier-2 decoy engagement, a probing/sequence/under-fire ban, a JWT forgery/array-claim policy rejection, or a response-DLP block (`0s` disables). Contributes `SessionTaint` (`weight: 4`) sequence evidence to other IPs presenting that cookie or bearer token without GeoIP. |
| `protection.behavior.session.taint_fast_ban_blocks` | `3` | Total non-rate-limited WAF rule blocks across all IPs carrying an already-tainted session cookie or bearer token before the offending IP is immediately fast-banned inside window 1 (`0` disables fast-ban while keeping `SessionTaint` scoring), 0..100. |
| `protection.behavior.session.track_bearer` | `true` | Also hash `Authorization: Bearer <token>` headers (domain-separated SHA-256, raw token never retained or logged) for cross-IP session tainting and fast-banning on token-authenticated APIs. |
| `protection.behavior.session.propagate_decoy_coupling` | `true` | Inherit Tier-2 CORS-immune decoy coupling (Gravity, Oracle Degradation, and Shadow eligibility) at request head when a rotated IP presents a decoy-tainted cookie or bearer token. |
| `protection.behavior.session.retroactive_taint_window` | `5m` | Lookback window (`0s..=1h`, `0s` disables) for retroactively tainting up to 4 recently seen authenticated sessions from an IP when that IP is later confirmed as an attacker on an unauthenticated request (Tier-2 decoy engagement, `probing`/`under-fire`/`sequence` ban, or JWT policy violation). |
| `protection.behavior.sequence.enabled` | `true` | Cross-window continuity scoring. |
| `protection.behavior.sequence.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.sequence.short_window` | `10m` | Short evidence window. |
| `protection.behavior.sequence.long_window` | `24h` | Long score lifetime. |
| `protection.behavior.sequence.half_life` | `6h` | Score decay half-life. |
| `protection.behavior.sequence.threshold` | `12` | Score required for action. |
| `protection.behavior.sequence.min_windows` | `2` | Minimum active short windows. |
| `protection.behavior.sequence.min_dimensions` | `2` | Minimum distinct evidence kinds. |
| `protection.behavior.sequence.ban` | `5m` | Ban duration after a sequence block. |
| `protection.behavior.probing.enabled` | `true` | Iterative WAF evasion-probing detector (distinct blocked payloads/rules per source). |
| `protection.behavior.probing.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.probing.window` | `2m` | Rolling evasion-probing window. |
| `protection.behavior.probing.min_blocks` | `8` | Distinct blocked request fingerprints required alongside `min_rules` (or `2 * min_blocks` on a single rule). |
| `protection.behavior.probing.min_rules` | `2` | Minimum distinct WAF rules hit inside `window`. |
| `protection.behavior.probing.ban` | `2m` | Initial ban duration when probing triggers. |
| `protection.behavior.under_fire.enabled` | `true` | Route-scoped distributed fuzzing guard across distinct attacking sources. |
| `protection.behavior.under_fire.action` | `BLOCK` | `LOG` or `BLOCK`. |
| `protection.behavior.under_fire.window` | `5m` | Per-route block counting window. |
| `protection.behavior.under_fire.min_blocks` | `8` | Total non-rate-limited `RuleBlock`s on the same canonical path required to mark the route under fire. |
| `protection.behavior.under_fire.min_sources` | `2` | Minimum distinct attacking IPs required on the same canonical path. |
| `protection.behavior.under_fire.ban` | `2m` | Ban applied to offending IPs triggering a `RuleBlock` on an under-fire route (clean visitors remain unaffected). |

## Console

| Setting | Default | Meaning |
| --- | --- | --- |
| `console.enabled` | `true` | Run the console when `kunato console` starts. Disabling it also disables EDR and RDAP. |
| `console.listen` | `127.0.0.1:9091` | Console listener. Port `0` is for tests. |
| `console.source` | `admin.listen` (`127.0.0.1:9090`) | Loopback admin snapshot source; must be loopback with a nonzero port. |
| `console.instance` | `local-waf` | History scope name; changing it starts a new scope. |
| `console.storage_dir` | `/var/lib/kunato/console` | Private SQLite directory. |
| `console.max_bytes` | `1073741824` (1 GiB) | Database plus rollback journal budget. |
| `console.event_retention` | `168h` (7 days) | Selected event detail retention; statistics use 30 days. |
| `console.allowed_clients` | `[]` | Client CIDRs; empty allows loopback peers only. Required for a non-loopback listener. |
| `console.allowed_hosts` | `[]`; `host` is added for a remote listener | Console Host allowlist. |
| `console.auth.enabled` | `false` on loopback; auto `true` for a remote listener | Operator token authentication. |
| `console.auth.token_file` | `<storage_dir>/console-token` | Token file; created with mode 0600. |
| `console.tls` | absent on loopback; derived for a remote listener | Console HTTPS. |
| `console.tls.cert_file` | required when `console.tls` is present | PEM chain or combined key-and-chain bundle. |
| `console.tls.key_file` | none | Separate PEM key; omit when the key is in `cert_file`. |
| `console.edr.enabled` | `true` | Hourly in-memory authentication-abuse analysis. |
| `console.edr.window` | `1h` | EDR detection window, 1 minute..24 hours. |
| `console.edr.baseline` | `168h` | Baseline retained before the window, at most 30 days. |
| `console.ip_info.asn_database` | embedded | External DB-IP ASN Lite MMDB or `.mmdb.gz`; invalid data falls back. |
| `console.ip_info.rdap.enabled` | `true` | Query the authoritative RIR for a selected source. |
| `console.ip_info.rdap.timeout` | `4s` | RDAP request timeout, 1..15 seconds. |
| `console.ip_info.rdap.cache_ttl` | `24h` | Positive record cache lifetime. |
| `console.ip_info.rdap.cache_entries` | `256` | Bounded in-memory RDAP cache. |

## Admin and admin access

| Setting | Default | Meaning |
| --- | --- | --- |
| `admin.enabled` | `true` | Run the loopback admin listener. |
| `admin.listen` | `127.0.0.1:9090` | Admin listener address; must be loopback. |
| `admin_access.enabled` | `true` | Enable the administrative-function gate; `default: open` keeps normal access. |
| `admin_access.default` | `open` | `open` or `close` when no override matches. |
| `admin_access.presets` | `true` | Load built-in presets for common admin panels (WordPress, Rails, Laravel, generic/REST/meta-framework `/admin` routes, `nodejs-admin`, `headless-cms-admin`, phpMyAdmin, Adminer, Tomcat/JBoss, Solr, Spring Actuator, Nextcloud, Ghost, TYPO3). |
| `admin_access.default_ttl` | `10m` | Default override lifetime. |
| `admin_access.max_ttl` | `1h` | Maximum override lifetime. |
| `admin_access.max_overrides` | `64` | Bounded override table. |
| `admin_access.functions` | `[]` | Additional named functions. |
| `admin_access.functions[].name` | required | Unique function name. |
| `admin_access.functions[].paths` | required | Path regexes that open the gate. |
| `admin_access.functions[].exclude` | `[]` | Path regexes that stay outside the gate. |

## TLS, ACME, and HTTP/3

| Setting | Default | Meaning |
| --- | --- | --- |
| `tls` | ACME for `host` | Omitted with `host` enables ACME. Static `cert_file`/`key_file` is the alternative. |
| `tls.cert_file` | none | PEM certificate chain for static TLS. |
| `tls.key_file` | none | PEM private key; required with `cert_file`. |
| `tls.acme.enabled` | `true` when the ACME block is present | Enable ACME. |
| `tls.acme.domains` | `[host]` | Certificate names; every name must resolve to this server. |
| `tls.acme.contact` | none | ACME account contact email. |
| `tls.acme.staging` | `false` | Use the Let's Encrypt staging directory. |
| `tls.acme.directory` | Let's Encrypt production | Explicit ACME directory URL; mutually exclusive with `staging: true`. |
| `tls.acme.cache_dir` | `/var/lib/kunato/acme` | Private certificate cache directory. |
| `tls.acme.allowed_origins` | `[]` | Additional HTTPS origins allowed for ACME responses. |
| `tls.acme.profile` | none | Optional ACME certificate profile. |
| `tls.acme.key_type` | `p384` | `p384` or `p256` leaf key type. |
| `http3.enabled` | enabled when `tls` is present; otherwise disabled | Enable HTTP/3 over QUIC. A missing TLS block keeps it off; explicit `false` disables it with TLS. |
| `http3.listen` | main listener | Optional UDP listener address. |

## Response headers, PHP, and client identity

| Setting | Default | Meaning |
| --- | --- | --- |
| `response_headers.remove` | `[server, x-powered-by]` | Response header names to remove. |
| `response_headers.set` | `{}` | Response headers to set or replace. |
| `php.enabled` | enabled when `hosts` or `paths` is set | Enable the scoped PHP profile; explicit `false` disables it. |
| `php.hosts` | none | Host names where the PHP profile applies. |
| `php.paths` | `[]` | Normalized absolute path prefixes where the profile applies. |
| `php.block_multipart` | `false` | Reject multipart requests in scope. |
| `php.block_upload_progress` | `true` | Reject PHP upload-progress fields. |
| `php.upload_progress_names` | `[PHP_SESSION_UPLOAD_PROGRESS]` | Upload-progress field names. |
| `php.session_cookies` | `[PHPSESSID]` | Session cookies validated on responses. |
| `php.max_session_id_bytes` | `256` | Maximum session ID length. |
| `php.session_id_pattern` | `^[A-Za-z0-9,-]+$` | Accepted session ID bytes. |
| `client_ip.trusted_proxies` | none | Trusted proxy IPs/CIDRs; required when the block is present. |
| `client_ip.header` | `x-forwarded-for` | Identity header supplied by trusted peers. |

## GeoIP and content routes

| Setting | Default | Meaning |
| --- | --- | --- |
| `geoip.database` | embedded DB-IP Lite | External MMDB or `.mmdb.gz`. |
| `geoip.strict` | `false` | Fail loading when an external database is unusable. |
| `geoip.policy` | none | Optional country admission policy. |
| `geoip.policy.only` | none | Admit only these countries; exactly one of `only`/`block` is required. |
| `geoip.policy.block` | none | Reject these countries; exactly one of `only`/`block` is required. |
| `geoip.policy.unknown` | `block` with `only`; `allow` with `block` | Action for an address without a country record. |
| `geoip.policy.action` | `block` | `block` or `log` for a policy rejection. |
| `geoip.policy.exempt` | `[]` | CIDRs exempt from the country policy. |
| `content_routes[].path` | required | Anchored path regex. |
| `content_routes[].methods` | all methods | Methods whose bodies are authored content. |

## Rule updates

| Setting | Default | Meaning |
| --- | --- | --- |
| `rules_update.enabled` | `true` with `host`; `false` when omitted without `host` | Enable the daily updater. Set `false` to disable it. |
| `rules_update.url` | `https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml` | Rule-set download URL; HTTPS or loopback HTTP. |
| `rules_update.checksum_url` | `https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml.sha256` | SHA256 checksum URL. |
| `rules_update.allow_unsigned` | `false` | Required opt-in for a loopback plain-HTTP mirror. |
| `rules_update.interval` | `24h` | Check interval. |
| `rules_update.jitter_percent` | `10` | Randomize the next check by ±10% (maximum 50). |
| `rules_update.max_bytes` | `1048576` (1 MiB) | Download size limit. |

## Decoys

| Setting | Default | Meaning |
| --- | --- | --- |
| `decoys.enabled` | `true` with `host`; omitted without `host` stays disabled | Enable local deception. |
| `decoys.token_ttl` | `2h` | Credential validity window, 1m..24h. |
| `decoys.on_reuse` | `MIRAGE` | `LOG`, `BLOCK`, or `MIRAGE` for a valid token used outside the sink. |
| `decoys.on_occurrence` | `LOG` | `LOG` or `BLOCK` for an ordinary token occurrence. |
| `decoys.camouflage.mode` | `origin` | `strict` (forced proxy headers, `no-store`, configured `site.origin`/`doc_root`) or `origin` (harmonized headers, validators, request-consistent validated `Host`/scheme on `default_site`/alias lures, passive upstream `Server`/`X-Powered-By`/HTML stack detection for PHP/Apache and Node/Next.js/Nuxt/SvelteKit/SPA origins, stack-consistent `/app` vs `/var/www/html` doc root, security/static-custom-header/`ETag`/JSON-envelope fingerprinting). |
| `decoys.camouflage.not_found.style` | `html` with `origin`; `plain` with `strict` | `plain`, `html`, `json`, or `custom` fallback for trap/file routes. |
| `decoys.camouflage.not_found.content_type` | none | Required with `style: custom`. |
| `decoys.camouflage.not_found.body` | none | Required with `style: custom`; at most 4096 bytes. |
| `decoys.default_site` | generated site name | Site used when no origin or alias matches a well-formed Host. |
| `decoys.families` | all nine | `env`, `vcs`, `backup`, `cloud`, `ssh`, `ci`, `history`, `debug`, `api-docs`. |
| `decoys.ghost.upstream_404` | `true` | Replace an upstream 404, or a bounded non-404 error body that explicitly reports a missing route (for example Express `500 Unexpected path: ...`, `Cannot GET /...`, or `404 page not found`), with a matching family/discovery lure or the site's camouflage 404 for any method. |
| `decoys.ghost.rule_404` | `true` | Replace a 404 produced by the WAF's own rule response. |
| `decoys.ghost.spa_soft_404` | `true` | Treat an upstream `200 OK` with an HTML `Content-Type` (`text/html` or `application/xhtml+xml`) as a soft-404 strictly for non-HTML machine-readable discovery and specification routes (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/.well-known/mcp.json`, `/.well-known/agent-card.json`, `/llms.txt`, `openapi.json`/`swagger.json`/`openapi.yaml`/`swagger.yaml`, `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `*.js.map`/`*.mjs.map`, `debug.log`/`error.log`/`laravel.log`, `.npmrc`, `*.sql`, well-known SSH private keys), and allow root `POST /mcp` (`Content-Type: application/json`) Mirage MCP takeover over SPA `200 text/html` or non-JSON `405` fallbacks; never overrides real JSON/XML/plain-text responses or HTML pages such as `/docs`. |
| `decoys.discovery.robots` | `true` | Synthesize `/robots.txt` when the upstream returns 404. |
| `decoys.discovery.sitemap` | `true` | Synthesize `/sitemap.xml` when the upstream returns 404. |
| `decoys.discovery.security_txt` | `true` | Synthesize `/.well-known/security.txt` when the upstream returns 404. |
| `decoys.ladder` | `true` | Serve fake API docs, export, webhook, and beacon routes. |
| `decoys.trail.enabled` | `true` | Serve the signed multi-hop restore trail. |
| `decoys.trail.landing` | `40` | Hop that serves the conclusion document, 4..120. |
| `decoys.phantom.enabled` | `true` | Enable Phantom Oracles. |
| `decoys.phantom.jwt` | `true` | JWT auth-bypass oracle. |
| `decoys.phantom.sqli` | `true` | SQLi differential oracle. |
| `decoys.phantom.ssti` | `true` | Bounded SSTI oracle. |
| `decoys.phantom.idor` | `true` | IDOR metadata oracle. |
| `decoys.coupling.enabled` | `true` | Turn active decoy engagement into origin-only throttling and sequence evidence. |
| `decoys.coupling.engagement_ttl` | `15m` | Engagement lifetime, 1m..24h. |
| `decoys.coupling.gravity.enabled` | `true` | Soft `429` throttling for engaged sources on origin paths (owned decoy routes and ghost-decoy candidates stay exempt). |
| `decoys.coupling.gravity.requests_per_second` | `2` | Tier-1 engaged-source rate, 0.1..100. |
| `decoys.coupling.gravity.burst` | `4` | Tier-1 engaged-source bucket, 1..100. |
| `decoys.coupling.gravity.confirmed_requests_per_second` | `min(0.2, requests_per_second)` | Tighter Tier-2 origin refill rate for CORS-immune engaged sources (`CredentialReuse`, `OriginCredentialReuse`, `PhantomOracle`, `MirageMcp`, `ShadowReality`), 0.05..100. |
| `decoys.coupling.gravity.confirmed_burst` | `min(2, burst)` | Tighter Tier-2 origin burst cap for CORS-immune engaged sources, 1..100. |
| `decoys.coupling.gravity.mutation_cost` | `2` | Extra Gravity token cost for mutating origin methods (`POST`, `PUT`, `PATCH`, `DELETE`), 1..10 (clamped to effective burst). |
| `decoys.coupling.gravity.block_penalty` | `2` | Extra Gravity tokens deducted on real-origin `RuleBlock` or `StructuralReject` (clamped at `-burst`), 0..10. |
| `decoys.coupling.gravity.exempt_static` | `true` | Exempt static `GET`/`HEAD` requests. |
| `decoys.coupling.gravity.tarpit_min_delay` | `250ms` | Minimum bounded stealth tarpit delay applied to over-budget origin requests from engaged sources (`0s` disables delays), 0..`tarpit_max_delay`. |
| `decoys.coupling.gravity.tarpit_max_delay` | `1200ms` | Maximum bounded stealth tarpit delay (jittered per request between min and max), 0..10s. |
| `decoys.coupling.gravity.tarpit_grace_requests` | `0` | Consecutive over-budget origin requests absorbed with the bounded tarpit delay before falling back to `429` (`0` is fail-closed: applies the bounded delay before returning `429` without forwarding extra requests to upstream), 0..20. |
| `decoys.coupling.gravity.tarpit_max_concurrent` | `32` | Global concurrency cap for active tarpit sleeps (per-source concurrency is also capped at 2); overflow falls back immediately to `429` to prevent connection exhaustion, 0..1024. |
| `decoys.coupling.sequence.enabled` | `true` | Feed one deduplicated sequence dimension per short window. |
| `decoys.coupling.sequence.weight` | `4` | Continuity weight, 0.5..12. |
| `decoys.coupling.sequence.fast_ban` | `true` | Allow Tier-2 CORS-immune engaged sources to bypass `sequence.min_windows` once `fast_ban_blocks` real-origin rule/structural blocks occur in window 1. |
| `decoys.coupling.sequence.fast_ban_blocks` | `4` | Minimum real-origin `RuleBlock`/`StructuralReject` hits needed for single-window fast-path coupling, 1..100. |
| `decoys.coupling.lock_admin_access.enabled` | `false` | Opt-in automatic `admin_access` lockdown. |
| `decoys.coupling.lock_admin_access.scope` | `source` | `source` or `global`. |
| `decoys.coupling.lock_admin_access.ttl` | `30m` | Lockdown lifetime, 1m..4h. |
| `decoys.coupling.oracle_degradation.enabled` | `true` | Replace repeated non-rate-limited real-origin `RuleBlock` `403`s (and response-phase rule blocks) for confirmed Tier-2 CORS-immune attackers — or probing-confirmed sources when `on_probing` is enabled — with zero-execution application-like responses. |
| `decoys.coupling.oracle_degradation.min_blocks` | `2` | Minimum real-origin `RuleBlock`/`StructuralReject` hits before oracle degradation activates, 1..100. |
| `decoys.coupling.oracle_degradation.mode` | `camouflage` | `camouflage` (deterministic `200`/`422` JSON/HTML) or `shadow` (`200` `elevation_required` Shadow/MCP handoff). |
| `decoys.coupling.oracle_degradation.breadcrumb_headers` | `false` | Opt-in operational breadcrumb headers (`X-Ops-Gateway`, `X-Diagnostic-Console`, `X-Api-Schema`) and synthetic `X-Request-Id`/`request_id` markers on degraded responses. Defaults to `false` so degraded responses under `camouflage.mode: origin` mirror only observed origin headers and JSON envelopes; `X-Request-Id` is still mirrored automatically whenever the real origin emits it. |
| `decoys.coupling.oracle_degradation.on_probing` | `true` | Also activate oracle degradation once a source is confirmed by `behavior.probing` or `behavior.under_fire` and reaches `min_blocks`, even before decoy credential reuse. |
| `decoys.steering.enabled` | `true` | Enable Semantic Steering and polymorphic trails. |
| `decoys.steering.world` | `auto` | `auto`, `restore-drill`, `ci-release`, `cms-sync`, or `billing-webhook`. |
| `decoys.steering.posture` | `retention` | `retention` (budget/dwell-time drain; defers SIEM warnings and recirculates Shadow privilege attempts) or `deterrence` (earlier SIEM/audit discrepancy notices). |
| `decoys.steering.branching` | `3` | Trail branching factor, 2..4. |
| `decoys.steering.surface_deflection` | `true` | Add read-only mirror/internal workspace framing. |
| `decoys.steering.high_cot_artifacts` | `true` | Interleave technical artifacts across trail hops. |
| `decoys.steering.milestones` | `true` | Emit intermediate milestones. |
| `decoys.steering.deterrence` | `true` | Attach audit/SIEM discrepancy metadata. |
| `decoys.mcp.enabled` | `true` | Enable the stateless Mirage MCP (JSON-RPC 2.0) server on `<sink-parent>/mcp`. |
| `decoys.mcp.discovery` | `true` | Synthesize `/.well-known/mcp.json`, `/.well-known/agent-card.json`, and `/llms.txt` when the upstream returns 404. |
| `decoys.mcp.ghost_root` | `true` | Answer `/mcp` locally when the upstream returns 404 (never overrides a real origin `/mcp` server). |
| `decoys.mcp.expose_root` | `false` | Own `/mcp` directly before forwarding instead of waiting for an upstream 404. |
| `decoys.shadow.enabled` | `true` | Enable Shadow Reality parallel mirror admin world for confirmed attackers and decoy-credential holders (clean visitors reach the real admin). |
| `decoys.shadow.require_cors_immune` | `true` | Require CORS-immune active engagement (`CredentialReuse`, `PhantomOracle`, or `MirageMcp`) before Shadow capture. |
| `decoys.shadow.intercept_open_admin` | `true` | Intercept qualified attackers on `admin_access` routes even when `admin_access.default` is `open` (never overrides allowlist or manual `--client` open). |
| `decoys.shadow.console` | `true` | Enable the stateless pocket diagnostics shell inside Shadow Reality (zero OS execution). |
| `decoys.shadow.sql` | `true` | Enable the stateless mirror SQL inspector inside Shadow Reality (zero database execution). |
| `decoys.issuance.per_minute` | `120` | Global token refill rate. |
| `decoys.issuance.burst` | `24` | Global token bucket. |
| `decoys.issuance.per_source_per_minute` | `20` | Source token refill rate. |
| `decoys.issuance.per_source_burst` | `8` | Source token bucket. |
| `decoys.verification.per_second` | `256` | Global HMAC verification rate. |
| `decoys.verification.burst` | `256` | HMAC verification bucket. |
| `decoys.observation.body` | `true` | Inspect at most an 8 KiB request body prefix. |
| `decoys.sites` | generated from `host` | One generated `default` site when omitted; otherwise 1..16 sites. |
| `decoys.sites[].name` | required | Unique 1..64 byte site name. |
| `decoys.sites[].origin` | required | HTTPS origin without credentials, query, fragment, or non-root path. Portless origins match any request port (matching `allowed_hosts`); explicit non-443 ports match that port only. |
| `decoys.sites[].sink` | required | Exact non-root local fake-API path. |
| `decoys.sites[].aliases` | `[]` | Up to 16 additional authorities routed to the site (same port-matching semantics as `origin`). |
| `decoys.sites[].token_prefix` | derived | Optional 4..16 character credential prefix. |
| `decoys.sites[].presets` | `[]`; generated site uses three | `dotenv`, `node-env`, `git-config`, `wordpress-backup`, `spring-env`. |
| `decoys.sites[].disabled_paths` | `[]` | Preset paths to remove. |
| `decoys.sites[].paths` | `[]` | Local entries that replace a preset at the same path. |
| `decoys.sites[].paths[].path` | required | Exact non-root absolute trap path. |
| `decoys.sites[].paths[].template` | required | Built-in lure template name (for example `dotenv`, `git-config`, `wp-config`, `spring-env`, `error-log`, `oidc-discovery`, `npmrc`, `jwks`, `source-map`, or `notes`). |

## Categories and rules

| Setting | Default | Meaning |
| --- | --- | --- |
| `categories[].name` | required | Category name. |
| `categories[].description` | none | Optional description. |
| `categories[].enabled` | `true` | Disable the category without deleting it. |
| `categories[].phase` | `request` | `request` or `response`. |
| `categories[].action` | none | Default action for rules; must resolve to `BLOCK`, `ALLOW`, or `LOG`. |
| `categories[].response` | `403` with no body | Default response for `BLOCK`. |
| `categories[].threshold` | none | Score threshold mode; matching rules add one point. |
| `categories[].rules` | `[]` | Rules in evaluation order. |
| `rules[].name` | required | Unique rule name. |
| `rules[].description` | none | Optional description. |
| `rules[].enabled` | `true` | Disable the rule without deleting it. |
| `rules[].action` | inherits category | `BLOCK`, `ALLOW`, or `LOG`. |
| `rules[].response` | inherits category | Response override for `BLOCK`. |
| `rules[].limit` | none | Per-source rate limit; `requests` required, `window` default `60s`. |
| `rules[].match` | required | Conditions combined with AND; list values are ORed within one field. |
| `match.path` | none | Path regex or list. |
| `match.method` | none | HTTP method or list. |
| `match.source_ip` | none | Source CIDR or list. |
| `match.country` | none | ISO country code or list. |
| `match.headers` | none | Header name/value map; values may be lists. |
| `match.cookies` | none | Cookie name/value map; values may be lists. |
| `match.in` | none | Targets for `regex`: `path`, `query`, `headers`, `cookies`, `body`, `form`, `upload`, etc. |
| `match.regex` | none | Regex or list applied to the selected targets. |
| `match.status` | none | Response status code/class or list; response phase only. |
| `match.response_headers` | none | Response header map; response phase only. |
| `response.status` | `403` | Status code for a `BLOCK` response. |
| `response.body` | none | Optional response body. |

## Precedence and notes

- Rule sources are evaluated as `overrides_file` → inline `categories` →
  `rules_file`. Within a category, rules run in document order.
- `ALLOW` stops evaluation in its phase; `BLOCK` responds and stops; `LOG`
  records and continues. Under `mode: detection`, `BLOCK` is recorded and
  evaluation continues. `ALLOW` `headers`, `cookies`, `response_headers`, and
  `regex` patterns must be anchored at both ends (`^...$`); `ALLOW` `path`
  patterns must be anchored at the start (`^`).
- `host` is always in `allowed_hosts`. Add only extra names and IPs to
  `allowed_hosts`.
- `tls.acme` and static `cert_file`/`key_file` are mutually exclusive.
- `console.enabled: false` also disables console EDR and RDAP.
- A remote console listener requires `allowed_clients`; authentication, TLS, and
  the console host list are filled from `host` and the main TLS settings when
  omitted.
- The default managed rule file is treated as empty until the updater creates
  it. An explicitly configured missing rule or overrides file is an error.
