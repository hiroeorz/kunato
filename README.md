# Kunato

[![CI](https://github.com/hiroeorz/kunato/actions/workflows/ci.yml/badge.svg)](https://github.com/hiroeorz/kunato/actions/workflows/ci.yml)

**English** | [日本語](README.ja.md)

**A self-hosted, single-binary Web Application Firewall (WAF) written in Rust — built for personal servers and small deployments.**

![Kunato-chan, the project mascot: a chibi character holding a shield](./kunato-chan-200x200.png)

Kunato sits in front of your web application as a reverse proxy, inspects requests and responses against categorized YAML rules (**BLOCK**, **ALLOW**, **LOG**), mitigates DoS / DDoS and brute-force traffic automatically, and stays current through daily CVE-driven rule updates.

> **Status:** Early development. The configuration format and public interfaces are
> not yet stable and may change without notice.

---

## Concept: Why Kunato?

Traditional WAF setups often require either paid cloud services or a complex stack of web server modules, external certificate managers, log parsers, and cron jobs. Kunato is designed around a simpler premise: **protecting a personal or self-hosted web server should take one binary and one YAML file.**

| Pillar | What it means in practice |
| --- | --- |
| **Anti-AI Deception** | Decoys and MIRAGE turn reconnaissance and credential reuse into dead ends: fictional credentials, Phantom Oracles, a Mirage MCP server, and Shadow Reality's mirror admin realm absorb automated and AI-assisted attackers, waste their tokens, and keep clean visitors on the real site. |
| **One Binary, Zero External Services** | Reverse proxy, WAF rule engine, automatic Let's Encrypt (ACME) TLS, DoS / DDoS protection, daily rule updater, and operator CLI ship in a single static Rust binary. No database, no Redis, no `certbot`, and no cron job. |
| **Hands-Off Daily Protection** | The bundled rule set updates automatically once a day with signatures for newly exploited CVEs, while built-in rate limiting, connection budgets, and behavioral detection handle floods and probing out of the box. |
| **Readable YAML & Hot Reload** | Rules are organized into clear categories (`sql-injection`, `xss`, `response-leaks`, etc.) with `ALLOW`, `BLOCK`, and `LOG` actions. Changes reload on the fly without restarting or dropping connections. |
| **Fail-Safe by Design** | All buffers and per-IP states are bounded, regexes are compiled once at load time with ReDoS guards, and invalid reloads or failed updates always keep the last known good configuration active. |

![Kunato overview: client requests pass through the inspection engine, malicious traffic such as SQL injection, XSS, path traversal, and DDoS is blocked, allowed requests are forwarded to the upstream server, and rules are refreshed daily from CVE data](./KunatoFlow.png)

## Features

### Anti-AI Deception
- **Decoys and MIRAGE (experimental)** — Local configuration lures carry fictional HTTP API credentials and discovery documents whose reuse is correlated across source addresses. On verified reuse, MIRAGE serves a plausible read-only response and records the reuse. Phantom Oracles, a Mirage MCP server, agentic discovery lures, ghost 404s (including semantic route-missing errors such as Express `500 Unexpected path:` responses, which are answered as decoy 404s instead of leaking the upstream error page), Two-Tier Asymmetric Defense Coupling (Fast-Path single-window banning, origin-only dynamic Gravity, stateless WAF Oracle Degradation with cross-worker breadcrumbs, and cross-IP decoy credential propagation), semantic steering, and Shadow Reality's mirror admin realm and virtual diagnostics shell for confirmed attackers or decoy-credential holders absorb automated and multi-worker AI attackers, waste their tokens without executing real actions, and keep clean visitors on the real site. Decoys are enabled by default when `host` is set; set `decoys: { enabled: false }` to turn them off. See the [configuration reference](docs/kunato-yaml-config.md#decoys).

### Reverse Proxy, TLS & Protocols
- **Reverse proxy** — Sits between browsers/apps and your HTTP server, forwarding traffic while inspecting every request.
- **Host allowlist** — Rejects requests whose Host or `:authority` is missing, malformed, or not allowed with `400`/`421` before rules run. The primary `host` is declared once; `allowed_hosts` adds other names or IPs.
- **TLS 1.3 termination & HTTP/1.1, HTTP/2, HTTP/3** — Terminates **TLS 1.3 only** (TLS 1.2 and older are disabled) and is **post-quantum ready for everything except public Web PKI certificates**: `aws-lc-rs` prefers hybrid post-quantum key exchange (`X25519MLKEM768`, with transparent `X25519` fallback) alongside TLS 1.3 AEAD encryption across HTTP/2 (ALPN), HTTP/3 over QUIC, HTTP/1.1, the monitoring console, and outbound HTTPS, and also accepts static FIPS 204 `ML-DSA-44/65/87` certificates for private CAs. Cleartext h2c (prior knowledge) is supported when TLS is disabled; upstream requests are sent over HTTP/1.1.
- **Automatic TLS certificates** — Obtains and renews Let's Encrypt certificates directly over the ACME protocol (TLS-ALPN-01 on the HTTPS port) using **ECDSA P-384 (`secp384r1`)** leaf keys by default (`tls.acme.key_type: p384 | p256`) and optional ACME certificate profiles (`tls.acme.profile`). No external tools such as certbot, no cron job, and no deploy hooks: list your domains under `tls.acme` and Kunato handles issuance, renewal, and in-place rotation, caching the certificate locally between restarts.
- **WebSocket proxying** — Forwards HTTP/1.1 upgrade handshakes to the upstream and tunnels the connection both ways. The handshake passes through the rule engine and protection budgets; idle tunnels are closed automatically.
- **Trusted proxy support** — Explicit proxy IP/CIDR trust resolves client identities behind CDNs and load balancers for rules, request limits, and behavioral bans. See the [deployment checklist](docs/behavioral-readiness.md).

### Threat Detection & Deep Inspection
- **Categorized rule sets** — Rules are grouped into named categories (for example `sql-injection` or `xss`). Each category defines a default action, and individual rules can override it.
- **Blocking by default, detection when requested** — New installations enforce `BLOCK` rules, behavioral bans, and decoy reuse rejection. For a recording-only rollout, generate the configuration with `kunato init --detection` or set `mode: detection`; BLOCK matches are then logged while traffic is forwarded. Review `sudo kunato log --action BLOCK`, add minimal exclusions (a scoped `ALLOW` rule or `overrides_file`), then switch to `mode: blocking`. Availability controls such as rate limits and body limits stay enforced throughout. See [Detection-only rollout](docs/development.md#detection-only-rollout).
- **Daily CVE-driven rule updates** — The updater automatically refreshes the managed rule set once a day with signatures for the latest exploited CVEs, using conditional requests, SHA256 verification, and full validation before an atomic swap.
- **Encoded body inspection** — Bodies compressed with gzip, deflate, brotli, or zstd are decompressed for matching, and request bodies are additionally decoded by content type (`application/x-www-form-urlencoded` and JSON escapes). Forwarded traffic is never modified.
- **Upload content inspection** — Multipart file parts are checked against their declared type, filename extension, and leading bytes: a part that claims an image, PDF, office, media, or font type must start with that format's signature, so source code renamed to `.jpg` or `.pdf` is rejected together with executable, script, or markup content behind a safe claim, PHP short tags, and raw write bodies sent to an executable or script path. `strict` mode also covers generic binary claims.
- **Response inspection** — Response-phase categories match upstream responses on status, headers, and body (up to a size limit) and can block, log, or pass them through. The remainder of oversized responses is streamed uninspected. Response-phase DLP masks bulk user-directory JSON fields (`email`, `username`, `role`, tokens, login metadata) and bulk email addresses on HTTP responses and WebSocket server-to-client frames, and blocks unmasked payment card PANs.
- **Browser error pages & stealth mode** — Selected WAF-generated 4xx/5xx responses show a mascot-led Kunato page with a large status code and a generic explanation when the client accepts HTML; API clients keep plain text, and upstream 404 pages are left untouched. `error_page.stealth_for_engaged: true` (default) automatically strips Kunato branding and hides `/__kunato/error.png` for decoy-engaged or banned sources, and `error_page.mode: stealth` applies stealth error pages globally.
- **Response header rewriting** — Removes `Server` and `X-Powered-By` by default, and can remove or replace other identifying response headers on upstream responses and Kunato's own block/error responses alike.
- **Country lookup** — Official binaries embed the DB-IP Lite country database and expose ISO country codes to `country` match conditions and the monitoring console. `geoip.policy` can admit or reject at the country gate before inspection; admitted traffic still passes through every rule and detection. An external MMDB or `.mmdb.gz` can replace the embedded copy; invalid data falls back safely unless `geoip.strict` is set.

### DoS / DDoS & Behavioral Protection
- **DoS / DDoS detection and mitigation** — Detects abnormal request patterns and automatically throttles or blocks abusive sources.
- **Behavioral abuse detection** — Per-source windows over upstream responses flag iterative missing-path probing (`404`, and by default `5xx` responses such as apps returning 500 on unknown routes), authentication-failure bursts, and `200`-only crawling; `behavior.probing` detects iterative WAF payload fuzzing across distinct rules even when an exploit worker never touches decoys; `behavior.under_fire` mitigates distributed multi-IP fuzzing bursts on the same route without affecting clean visitors; a global window records distributed authentication failures; and a continuity score follows an attacker's progress across requests — including the ones Kunato blocked — before acting. A session signal, enabled by default, hashes configured cookies for both country-mismatch evidence and cross-IP taint propagation (`session.taint_ttl`) without blocking clean visitors, while wire `Retry-After` obfuscation and capped `probe_extension` prevent automated Planners from timing post-ban waves. Probing, under-fire, enumeration, authentication-failure, global-authentication, and sequence defaults block; scraping is enabled with logging so crawlers are not banned, and each signal's `action` is configurable.

### Operations & Reliability
- **YAML rules with hot reload** — Rules are written in YAML. Changes to the rule file are detected at runtime and reloaded on the fly without restarting the process or dropping connections.
- **High fault tolerance** — Keeps serving with the last known good configuration, isolates failures, and avoids disrupting traffic during reloads.
- **In-process two-stage sandbox** — The proxy, console, rule updater (`kunato-rules-update.timer`), and offline EDR apply a two-stage Landlock (ABI 1–6, including TCP port rules and IPC scoping) and single-BPF seccomp sandbox before starting the async runtime, dropping `CAP_NET_BIND_SERVICE` after binding listeners and separating state/accounts across `kunato`, `kunato-console`, and `kunato-updater` so the proxy is read-only on `rules/`. Static `musl` releases use a strict syscall allowlist with `socket(AF_UNIX)` blocked. See the [sandbox design](docs/sandbox-design.md).
- **Monitoring console** — `kunato console` runs as a separate read-only service with a browser UI, live SSE updates, and 30-day UTC history in embedded SQLite. It is enabled by default on loopback with EDR and RDAP enrichment and cannot change rules, maintenance, or access state. Source details include the recorded BGP operator from an embedded DB-IP ASN Lite database; RDAP adds the authoritative registry range, registrant, and abuse contact. Both are leads, not attribution.
- **Guided install** — One `curl | sudo sh` command installs the static binary, the systemd units, the configuration, and the initial rule set on a Linux server.
- **Simple deployment** — One binary and one YAML configuration file. No database, no external services, no complex setup.
- **Rust implementation** — Memory safety and predictable performance in a single static binary with no runtime dependencies.

## How It Works

```text
                 inspect & apply rules
Client ──────►  ┌───────────────────┐  ──────►  Upstream HTTP server
(browser/app)   │  Kunato (WAF)     │
                │  reverse proxy    │  ◄──────  (response)
                └───────────────────┘
```

1. A request arrives at Kunato.
2. If `host` or `allowed_hosts` is configured, the Host / `:authority` is checked first; a missing, malformed, or unlisted name is rejected with `400`/`421`.
3. Categories are evaluated in the order they appear in the configuration, and rules within each category in their order.
4. The first rule whose conditions all match is handled according to its effective action:
   - `ALLOW` — forwards the request and stops evaluation.
   - `BLOCK` — rejects the request immediately (default: `403 Forbidden`).
   - `LOG` — records the match and continues evaluation.
5. If no rule matches, the request is forwarded to the upstream (pass-through).
6. Response-phase categories run on the upstream response the same way. `BLOCK` replaces the upstream response with the configured response; `ALLOW` stops response evaluation and passes the response through unchanged.

With `mode: detection`, a `BLOCK` match is recorded as a detection and evaluation continues; the request or response is forwarded instead of rejected. `ALLOW` and `LOG` keep their usual meaning. `blocking` is the default; generate a recording-only configuration with `kunato init --detection` or set `mode: detection`, and switch back without restarting.

## Getting Started

### 1. Install on a Linux Server

Kunato ships as a single static binary for Linux. On a server with systemd, one
command installs the binary, the units, the configuration, and the initial
rule set, and terminates TLS with an automatically obtained Let's Encrypt
certificate:

```sh
curl -fsSL https://raw.githubusercontent.com/hiroeorz/kunato/main/scripts/install.sh \
  | sudo sh -s -- \
      --upstream http://127.0.0.1:8080 \
      --acme-domain example.com \
      --acme-contact admin@example.com \
      --yes
```

Replace the upstream with the web server Kunato protects, and the domain and
contact with a DNS name that resolves to this server and an address for
Let's Encrypt expiry notices. Automatic certificates need TCP port 443
reachable from the internet, so wildcards and setups behind a TLS-terminating
CDN or proxy must manage certificates manually (see
[Deployment](docs/development.md#deployment) for the full option list).

The installer verifies the release `SHA256SUMS` with its embedded minisign
public key. Install `minisign` on servers that use the `curl | sudo sh` path, or
pass `--allow-unverified` explicitly to accept checksum-only verification over
HTTPS (not recommended). `kunato upgrade` verifies the installer in-process and
does not need the CLI.

The first `--acme-domain` (or the first concrete `--allowed-host`) becomes the
single `host`; that name and any extra `--allowed-host` values are allowed, so
requests with any other Host header are rejected with `421`. If clients reach
Kunato through another name or an IP address (for example a health check), add
it with `--allowed-host` or `allowed_hosts` in `/etc/kunato/kunato.yaml` (see
[Host allowlist](docs/development.md#host-allowlist)).

Local decoys are enabled by default when `host` is set. The generated site uses
`https://<host>` and `default_site` also answers a request that reaches Kunato
by IP or through an unknown Host with that site's lures. Kunato serves fictional
configuration files for sensitive path shapes (for example `/.env.production`,
`/.git/HEAD`, and `/.aws/credentials`), synthesizes `robots.txt`, `sitemap.xml`,
and `/.well-known/security.txt` only when the upstream has no such document, and
replaces a 404 for a sensitive-looking path with a lure. Owned requests never
reach the upstream and ordinary pages are not modified. If no public origin can
be inferred, `kunato init` stops instead of writing a placeholder; pass
`--decoy-origin https://host[:port]`, add `--allowed-host`, or use
`--no-decoys`. Without `host`, an omitted `decoys` block stays disabled (see
[Experimental decoys](docs/kunato-yaml-config.md#decoys)).

The service starts automatically; the first start orders the certificate in
the background, so allow a few seconds before TLS works. `kunato init` writes
`mode: blocking` for a new installation. For a recording-only rollout, use
`kunato init --detection` (or set `mode: detection` in
`/etc/kunato/kunato.yaml`); the watcher applies changes without a restart. A successful
install or `kunato upgrade` ends with a colored logo banner; `--no-banner` on
the installer (or `KUNATO_NO_BANNER`) suppresses it, and `NO_COLOR` prints it
without colors.

### 2. Inspect Status, Logs, and Metrics

Confirm the service is running, inspect traffic and metrics, or validate the
configuration at any time:

```sh
systemctl status kunato
sudo kunato log -n 50
kunato metrics                       # metric table from :9090
kunato metrics | grep kunato_decoy  # lures served, last issued, credential reuse
kunato banner                        # print the logo banner again
sudo kunato validate
```

`kunato_decoy_last_issued_timestamp_seconds` stays `0` until a lure is served;
`kunato_decoy_scatter_total` breaks the count into family, ghost, discovery,
docs, beacon, and webhook responses, and `kunato_decoy_trail_total` counts
restore-trail entry, page, access, and rejected hops. A direct check from the
public origin is:

```sh
curl -sI https://example.com/.env.production | head -n 1   # 200 from the local lure
```

`kunato log` reads the systemd journal and adds structured filters:

```sh
sudo kunato log -f                                  # new entries, real time
sudo kunato log --ip 203.0.113.9 --since '1 hour ago'
sudo kunato log --attack sqli --action BLOCK
sudo kunato log --status 429 --format table         # aggregated 429 events
sudo kunato log --attack cve-2025 --format json | jq .
```

`--attack` accepts the category-based classes listed by
`kunato log --list-attacks`; `--category` and `--rule` select exact names.
Rate-limit and ban rejections are aggregated per source with a `suppressed`
count (a new ban is emitted immediately), so `--ip` remains usable during a
flood without writing one journal line per rejected request.

`kunato metrics` prints one row per metric in a bordered table with the name and
value columns, leaving out the Prometheus `# HELP` and `# TYPE` lines, aligning
values to the right, and adding the local date and time to timestamp gauges;
pass `--listen <ADDR>` when the admin listener uses another loopback address.

`kunato maintenance on` stops forwarding to the upstream and answers every
request with a `503` maintenance page; `kunato maintenance off` restores normal
proxying. The page uses the bundled `maintenance_in_progress.png`, and request
bodies are not forwarded. Both commands talk to the loopback admin listener
(`127.0.0.1:9090` by default; pass `--listen <ADDR>` to change it), and the
switch resets to off when Kunato restarts.

```sh
kunato maintenance on
kunato maintenance off
```

`kunato admin-access` controls declared administrative functions (for example
`/wp-admin`, plugin installation, and file-update pages) with a default state
and time-limited overrides. `admin_access` is enabled by default with built-in presets for
WordPress, Rails, Laravel, generic `/admin` panels, phpMyAdmin, Adminer,
Tomcat/JBoss consoles, Solr, Spring Actuator, Nextcloud, Ghost, and TYPO3, and
starts them `open` by default; set `default: close` to keep them unreachable
unless explicitly opened. The simplest commands apply to every client and
every function:

```sh
kunato admin-access close            # close everything for the default TTL
kunato admin-access open --ttl 10m   # open everything for ten minutes
kunato admin-access open --client 192.168.1.20 --function wordpress-admin --ttl 10m
kunato admin-access status
```

`--client` and `--function` are optional. The most recent matching command
wins, and overrides revert to the configured default when they expire. Closed
requests receive `404` and never reach the upstream; open requests still pass
through the normal WAF rules, and all overrides reset when Kunato restarts.
See [administrative access](docs/development.md#administrative-access) for the
configuration, path matching, and recovery notes.

### 3. Configure and Customize Rules

Edit `/etc/kunato/kunato.yaml`; changes are detected and hot-reloaded without a
restart. The minimum single-site configuration is one line:

```yaml
host: example.com
```

Everything else has production defaults: dual-stack `listen: "[::]:443"` with an
IPv4 fallback, upstream `http://127.0.0.1:8080`, ACME for `host`, the default
decoy site, behavioral protection, a loopback monitoring console, and the
managed rule updater.

Add a field only to override a default, for example:

```yaml
host: example.com

# Optional: extra names/IPs, ACME contact, or an explicit listener.
# allowed_hosts: [www.example.com]
# tls:
#   acme:
#     contact: admin@example.com
# listen: 0.0.0.0:443   # force IPv4-only
```

See the [YAML configuration reference](docs/kunato-yaml-config.md) for every
setting, its default, and a complete example. Rules are evaluated in order:
**`overrides_file`** (if configured) → **inline `categories`** → **`rules_file`**
(the managed set); see the [development guide](docs/development.md) for rule
syntax.

### 4. Upgrade or Uninstall

Upgrading an installed server (Kunato v0.3.2 and later) uses the built-in
command, which reruns the installer published with the target release:

```sh
sudo kunato upgrade                    # upgrade to the latest release
sudo kunato upgrade --version v0.4.0   # pin a specific release
sudo kunato upgrade --dry-run          # print what would run
```

A pinned release older than the running binary is refused unless
`--allow-downgrade` is also given, so a replayed release asset cannot silently
roll the server back.

Existing configurations are kept as-is. Add `host` (or an explicit
`allowed_hosts` list) to enable host checking, or leave both out to keep the
check disabled. Rerunning the installer also upgrades the binary and unit,
keeps the configuration, and restarts the service; `--uninstall` removes them.
See
[Managed Rules and Automatic Updates](#managed-rules-and-automatic-updates) for
what is refreshed after installation, and
[Deployment](docs/development.md#deployment) for installer details and building
from source.

### 5. Try It Locally (From Source)

To test Kunato locally without installing the systemd service, start the
included example upstream server and run Kunato against `rules.example.yaml`:

```sh
cargo run --example upstream -- --listen 127.0.0.1:3000
cargo run -- --config rules.example.yaml
```

Then send requests to `http://127.0.0.1:8080/` (`trusted-sources` is disabled
by default in `rules.example.yaml`, so block rules apply locally).

### 6. Sign Releases and Rules (Maintainers)

Signing is only needed when publishing artifacts: the installed binary verifies
signatures with its embedded keys, so upgrades do not need the `minisign` CLI.

```sh
sudo apt-get update
sudo apt-get install -y minisign
./scripts/generate-signing-keys.sh
```

Paste the printed public keys into `src/trust.rs`, then sign the rule set or a
release asset with `./scripts/sign-artifact.sh KEY FILE`. See
[Release and rules signing](docs/release-signing.md) for key storage, rotation,
and the remaining trust limits.

## CLI at a Glance

| Command | Description |
| --- | --- |
| `kunato --config <PATH>` | Run the WAF reverse proxy server (default: `/etc/kunato/kunato.yaml`). |
| `kunato init --upstream <URL>` | Generate a starter configuration file. |
| `kunato validate` | Validate the configuration, managed `rules_file`, and `overrides_file`. |
| `kunato log [OPTIONS]` | Query and filter Kunato security events from the systemd journal. |
| `kunato metrics` | Display Prometheus metrics from the loopback admin listener (`127.0.0.1:9090`). |
| `kunato maintenance on\|off` | Serve the maintenance page without forwarding, or restore normal proxying. |
| `kunato admin-access status\|open\|close` | List or toggle time-limited access to declared administrative functions. |
| `kunato console --config <PATH>` | Run the read-only monitoring console (enabled by default on loopback; set `console.enabled: false` to disable). |
| `kunato update-rules` | Check for, verify, validate, and apply the latest managed rule set once. |
| `kunato upgrade` | Upgrade the installed binary and systemd unit while preserving configuration. |
| `kunato banner` | Print the colored logo banner to the terminal. |

## Managed Rules and Automatic Updates

The installer enables `rules_update`, so the rule set stays current without
manual work. Every `interval` (default `24h`, randomized by `jitter_percent`,
default 10%) Kunato:

1. sends a conditional request (`If-None-Match` / `If-Modified-Since`) and stops
   immediately on `304 Not Modified`;
2. downloads the rule file and verifies its SHA256 digest against `checksum_url`;
3. parses and fully validates it — regex compilation, ReDoS guards, action
   resolution, size limits — before replacing anything;
4. swaps the file in atomically, and the configuration watcher hot-reloads it.

Any failure (network, checksum mismatch, invalid rules, size limit) leaves the
current rules active; failures are logged and counted in the
`kunato_rules_update_*` metrics, and a rule set that needs a newer build is
counted separately in `kunato_rules_update_incompatible_total` (see
[Rule set format compatibility](docs/development.md#rule-set-format-compatibility)).
The updater fields and defaults are listed in the
[YAML configuration reference](docs/kunato-yaml-config.md#rule-updates), and the
mechanism is described in
[Rule sources and updates](docs/development.md#rule-sources-and-updates).

Updates run automatically, so a manual check is normally unnecessary. To apply
the latest rule set immediately instead of waiting for the next interval, run:

```sh
sudo kunato update-rules
```

This performs a single check and exits, and is the same command the installer
uses for the first download.

Local changes are never overwritten: exemptions and rule disables belong in
`overrides_file` (`/etc/kunato/overrides.yaml` when configured), which is
evaluated before the managed set. The updater writes exactly one file — the
managed rules file — and nothing else.

### Installed files and directories

```text
/
├── usr/
│   └── local/
│       └── bin/
│           └── kunato                         # binary (0755 root:root)
├── etc/
│   ├── systemd/
│   │   └── system/
│   │       ├── kunato.service                 # unit (0644)
│   │       ├── kunato-console.service         # optional unit (0644, disabled)
│   │       └── multi-user.target.wants/
│   │           └── kunato.service -> ../kunato.service
│   └── kunato/                                # settings (0750 root:kunato)
│       ├── kunato.yaml                        # main configuration (0640 root:kunato)
│       ├── overrides.yaml                     # only when configured (0640 root:kunato)
│       └── tls/                               # only with --tls-cert/--tls-key (0750 root:kunato)
│           ├── cert.pem                       # (0640 root:kunato)
│           └── key.pem                        # (0640 root:kunato)
└── var/
    └── lib/
        └── kunato/                            # StateDirectory (0750 kunato:kunato)
            ├── console/                       # console history (0700 kunato; after enabling the console)
            ├── rules.yaml                     # managed rule set (auto-updated)
            └── rules.yaml.update-state        # updater bookkeeping (auto-updated)
```

The monitoring console configuration is enabled by default on loopback. Enable
and start the packaged unit:

```sh
sudo systemctl enable --now kunato-console
```

Then open `http://127.0.0.1:9091/` (or the configured `console.listen`). The
unit is still installed disabled, so this step is required; `console: { enabled:
false }` disables the process if the unit is enabled. After later `console`
changes, apply them with `sudo systemctl restart kunato-console` rather than
another `enable`. See the [monitoring console](docs/monitoring-console.md)
and the [configuration reference](docs/kunato-yaml-config.md#console) for
remote access, authentication, and TLS.

Auto-updated: `/var/lib/kunato/rules.yaml` and its `rules.yaml.update-state`
sidecar (last success timestamp, HTTP validators). Never touched by the updater:
everything under `/etc/kunato/`. The services run as the `kunato` user (created
by the installer, no home directory) and only need write access to
`/var/lib/kunato/`.

## Post-Quantum TLS Status

Kunato's TLS stack (`rustls` + `aws-lc-rs`) already covers every layer of HTTPS post-quantum protection that a server can deploy independently today — everything except public browser-trusted post-quantum certificates, which await Let's Encrypt and browser Merkle Tree Certificate (MTC) rollout:

| Layer | Scope | Status | Details |
| --- | --- | --- | --- |
| **Protocol** | All TLS listeners & outbound HTTPS clients | **Done** | **TLS 1.3 only**; TLS 1.2 and older are compiled out and rejected to prevent downgrade paths. |
| **Key exchange** | HTTPS (HTTP/1.1, HTTP/2), HTTP/3 (QUIC), Console TLS, outbound HTTPS | **Done** | Prefers **`X25519MLKEM768`** (FIPS 203 hybrid) by default against harvest-now, decrypt-later threats; falls back transparently to `X25519` for non-PQC TLS 1.3 peers. |
| **Record encryption** | TLS 1.3 symmetric cipher suites | **Done** | AEAD only (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`). |
| **Static certificates** | Private / internal CAs (`tls.cert_file` / `tls.key_file`) | **Done** | Supports **FIPS 204 `ML-DSA-44/65/87`** certificates end-to-end alongside `X25519MLKEM768` over both HTTPS and HTTP/3 (plus ECDSA, Ed25519, and RSA). |
| **Public Web certificates** | Let's Encrypt (`tls.acme`) | **Waiting on Web PKI** | Issues **ECDSA P-384 (`secp384r1`)** by default (`tls.acme.key_type: p384 \| p256`) and supports `tls.acme.profile` in preparation for Let's Encrypt's Merkle Tree Certificates (targeted for late 2026 staging / 2027 production). |
| **Observability** | Prometheus / `kunato metrics` | **Done** | Fixed-label counters `kunato_tls_handshakes_total{kx_group=...}` and `kunato_tls_handshake_errors_total{reason=...}` track PQC adoption and handshake failures. |

## Attack Coverage

[Attack coverage](docs/attack-coverage.md) tracks which attack classes the
bundled rules and engine mechanisms cover, which are partial, and which are
gaps, with the evidence behind every verdict. It is refreshed whenever the rule
set or the engine changes.

## Security Lab

The local security lab starts a real recording HTTP server and Kunato in
isolated Docker containers, with no published ports or host networking, and
exercises them in a sandbox with the same pinned tools used for real scanning:
goTestWAF, sqlmap, Nuclei against an Apache 2.4.49 CVE-2021-41773 fixture, ffuf,
ZAP, and k6, plus common-injection/API and recent CVE/AI surface cases, raw
HTTP/1.1 framing, HTTP/2 preface, and WebSocket cases.
Every case is sent directly to the origin first, without Kunato, so the test is
valid before the protected result is trusted; each run retains origin receipts,
Kunato logs, resource measurements, and recovery evidence. See
[how the lab tests sandbox suites](docs/security-lab-testing-model.md) for the
topology, control/evidence model, verdicts, and diagrams.

Run the full sandbox suite, or one focused suite at a time:

```sh
scripts/security-lab.sh prepare
scripts/security-lab.sh run --sandbox-suite all
scripts/security-lab.sh run --sandbox-suite common
scripts/security-lab.sh run --sandbox-suite recent
scripts/security-lab.sh run --sandbox-suite response
scripts/security-lab.sh run --sandbox-suite graphql
scripts/security-lab.sh run --sandbox-suite jwt
scripts/security-lab.sh run --sandbox-suite hardening
scripts/security-lab.sh run --sandbox-suite ssrf-xxe
scripts/security-lab.sh run --sandbox-suite credential-stuffing
scripts/security-lab.sh run --sandbox-suite global-auth
scripts/security-lab.sh run --sandbox-suite scraping
scripts/security-lab.sh run --sandbox-suite protocol
scripts/security-lab.sh run --sandbox-suite slow
scripts/security-lab.sh run --sandbox-suite load
```

## Documentation & Development

Every YAML setting, its default, and complete examples live in the
[YAML configuration reference](docs/kunato-yaml-config.md). Running from source,
the black-box test suite, deployment and building from source, DoS / DDoS
protection, and contributing notes live in the
[development guide](docs/development.md).

| Document | Contents |
| --- | --- |
| [YAML Configuration Reference](docs/kunato-yaml-config.md) | Minimum configuration, a complete example, and every setting with its meaning and default. |
| [Development Guide](docs/development.md) | Deployment options, DoS / DDoS protection, black-box testing, and building from source. |
| [Design & Architecture](docs/DESIGN.md) | Concurrency model, request/response lifecycle, body/form/upload inspection policies, and design invariants. |
| [Monitoring Console](docs/monitoring-console.md) | Read-only console: access control, storage and retention, and implementation status. |
| [Attack Coverage](docs/attack-coverage.md) | Living tracker of covered, partial, and gap attack classes across the bundled rules and engine mechanisms. |
| [Rule Updates & Compatibility](docs/rule-updates.md) | How daily rule updates and binary/schema version compatibility work. |
| [Signing Key Backup](docs/signing-key-backup.md) | Encrypted backup, storage, restore test, and rotation rules for the signing keys. |
| [Behavioral Detection](docs/behavioral-detection.md) | Design and configuration of per-source enumeration and authentication-abuse detection. |
| [Behavioral Readiness Checklist](docs/behavioral-readiness.md) | Pre-deployment checklist for trusted proxies and authentication observation. |
| [Security Lab Testing Model](docs/security-lab-testing-model.md) | Isolated container topology, control/evidence model, and verification process. |

## Data attribution

Official Kunato builds embed the DB-IP Lite country and ASN databases. The data
is licensed under the [Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/)
and is attributed as "IP data by [DB-IP](https://db-ip.com/)". The embedded
databases are separate works from Kunato's source code.

The console also embeds the IANA RDAP bootstrap registries to select the
authoritative registry for the default-enabled RDAP lookup
(`console.ip_info.rdap.enabled: false` disables it). Registry responses remain
subject to IANA and registry terms and are cached in memory only.

The monitoring console's world map uses Natural Earth 1:50m country geometry.
Natural Earth is in the public domain and is attributed as "Map geometry:
[Natural Earth](https://www.naturalearthdata.com/) (public domain)."

## License

Kunato is provided "as is", without warranty of any kind, express or implied,
including but not limited to the warranties of merchantability, fitness for a
particular purpose, and non-infringement. In no event shall the authors or
copyright holders be liable for any claim, damages, or other liability, whether
in an action of contract, tort, or otherwise, arising from, out of, or in
connection with the software or the use or other dealings in the software. You
use it at your own risk, and you remain responsible for keeping your applications
updated and securely configured.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.

The embedded DB-IP Lite data remains under CC BY 4.0 and is not relicensed by
the MIT or Apache-2.0 terms above. Attribution is also shown in the monitoring
console footer.
