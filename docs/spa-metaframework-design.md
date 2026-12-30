# SPA and Meta-Framework WAF & Deception Architecture Design

Date: 2026-12-29

Status: Implemented (2026-12-30)

Related documents:
- [Overall design](DESIGN.md)
- [ARTEX hardening and multi-IP lab design](artex-hardening-and-multi-ip-lab.md)
- [Phase 7 detailed design: Multi-agent and role-splitting AI defense](decoy-phase7-multi-agent-defense.md)
- [Attack coverage tracker](attack-coverage.md)
- [Configuration reference](kunato-yaml-config.md)
- [Behavioral detection](behavioral-detection.md)

---

## 1. Motivation and Empirical Background

Kunato's initial rule corpus, hardening defaults, behavioral heuristics, and
deception templates were heavily validated against classical server-rendered
stacks (PHP/Apache/DVWA, WordPress, Rails, Laravel, Java/Tomcat). When deployed
in front of modern Single Page Applications (**React**, **Angular**, **Vue**,
**Svelte**, **SolidJS**) and full-stack JavaScript meta-frameworks (**Next.js**,
**Nuxt**, **SvelteKit**, **SolidStart**, **Qwik**), three structural mismatches
surface:

1. **Production breakage on legitimate browser & meta-framework traffic**:
   - Default-enabled `limits.hardening.cache_deception` and the bundled
     `cache-deception.authenticated-static-suffix` rule block every request
     ending in `.js`, `.mjs`, `.css`, `.png`, `.svg`, `.woff2`, etc. whenever a
     standard authentication cookie (`session`, `token`, `jwt`, `access_token`,
     `id_token`) is present — regardless of path prefix. This went unnoticed in
     PHP/DVWA testing because `PHPSESSID` was absent from `DEFAULT_AUTH_COOKIES`,
     and in curl-only lab tests that omitted browser cookies on static chunk
     fetches. In a real logged-in SPA browser session, every lazy chunk and
     stylesheet immediately fails with `403`, even under `mode: detection` or
     behind an `ALLOW` rule.
   - Bundled `framework-routing-bypass.nextjs-rsc-transport-header` blocks
     every `GET` request carrying `RSC: 1`, which Next.js App Router sends on
     every `<Link>` prefetch and client-side transition. Similarly,
     `nextjs-rsc-route-variants` (`\.rsc($|/)`), `nextjs-image-optimizer-ssrf`
     (blocking all `https://` `remotePatterns` URLs), `qwik-rpc-deserialization`
     (blocking all `application/qwik-json`), `ai-service-management` (blocking
     `/api/push/*`, `/api/create/*`, `/api/delete/*`), `active-storage-root`
     (blocking `/storage/*` including Supabase Storage), and
     `privileged-level-assignment` (blocking `level=0` on reads) break common
     SPA/meta-framework routes.
   - `src/proxy/response.rs::inspect()` buffers up to `max_response_body_bytes`
     (1 MiB) or EOF before forwarding headers whenever response-body rules exist
     (always true with bundled `response-leaks`), causing **Server-Sent Events
     (`text/event-stream`)** to stall and fail with `504 Gateway Timeout` after
     30 s and neutralizing **Streaming SSR / RSC streaming (`text/x-component`)**.
   - `src/hardening.rs::json_body_is_uninspectable()` treats any `{`/`[`-led
     request body (even `text/plain` or `application/x-ndjson`) as a single
     strict JSON document and fails closed with `400`, breaking NDJSON batches
     and multi-line Next.js Server Action / Flight text payloads.
   - `protection.behavior.scraping` (default `BLOCK` in `rules.example.yaml` at
     40 distinct `200` non-static paths/60 s) and `is_static_asset()` miss
     `/_nuxt/`, `/_ipx/`, `/_app/immutable/`, `/_astro/`, `/_build/`,
     `/_next/image`, `.wasm`, and framework prefetch data routes
     (`/_next/data/*.json`, `/*/__data.json`, `/*/_payload.json`), risking
     false bans on ordinary SPA navigation and viewport prefetching.
   - `max_connections_per_ip` (default `32`) is applied to the transport peer
     even when `client_ip.trusted_proxies` is configured. In CDN/ALB/reverse-proxy
     deployments (and in the latest 64-IP ARTEX Juice Shop run
     `20261229T202319-74cda2e0`, which recorded **136 `connection limit exceeded`
     `503` rejections** on `172.21.0.1`), shared proxy peers immediately exhaust
     the per-IP cap.

2. **Security and detection gaps on SPA/API surfaces**:
   - In ARTEX Juice Shop run `20261229T202319-74cda2e0` (Finding #3),
     `POST /api/Users` with `{"email":"...","password":"...","role":"admin"}`
     bypassed `mass-assignment.privileged-field-assignment` because the rule
     matched `role_id` but not standalone `role`.
   - Because SPAs return `200 text/html` (`index.html` soft-404 fallback) for
     unmatched routes, `protection.behavior.enumeration` (keyed on HTTP `404`
     ratio) triggered **0 times** across the entire Juice Shop run.
   - `admin_access` built-in presets cover classic PHP/Rails/Java panels but
     miss REST admin prefixes (`/rest/admin/*`), meta-framework data routes for
     admin views (`/_next/data/<buildId>/admin*.json`, `/admin/__data.json`,
     `/admin/_payload.json`), and modern Node/headless-CMS consoles.
   - `DEFAULT_AUTH_PATHS`, `login-throttle`, and `default_session_cookies()`
     omit common SPA/meta-framework auth routes (`/rest/user/login`,
     `/api/auth/callback/*`, `/api/auth/sign-in/*`, `/auth/v1/token`) and
     modern auth cookies (NextAuth/Auth.js, BetterAuth, Clerk/Firebase, Nuxt,
     `token`).
   - Bundled JS assets (`main.js`, vendor chunks) are decompressed up to 1 MiB
     and scanned by `response-leaks` (29 truncation warnings in the Juice Shop
     run), creating unnecessary CPU overhead and false-block risk on frontend
     bundle literals, while uncompressed `206 Partial Content` for
     `application/pdf` viewers is rejected with `502`.

3. **Classical PHP/LAMP tells in decoys and Mirage subsystems**:
   - `Template::EditorBackup` falls back to `<?php` for unknown extensions,
     returning PHP code for `/ftp/coupons_2013.md.bak` in the Juice Shop run.
   - `Family::Debug` serves `phpinfo()` HTML for `debug.log`, `error.log`, and
     `laravel.log`, and `Family::ApiDocs` serves an OpenAPI 3.0.3 schema for
     `/.well-known/openid-configuration`.
   - `OriginFingerprint` only parses Apache and PHP banners; it does not learn
     Node.js, Express, Next.js, Nuxt, SvelteKit, or generic SPA origins.
   - `oracle.rs` (`prefers_json` / `is_auth_endpoint`) does not recognize
     Next.js RSC/Server Actions (`RSC: 1`, `Next-Action`, `text/x-component`),
     SvelteKit actions/data (`x-sveltekit-action`, `/__data.json`), Nuxt
     (`/_payload.json`), SolidStart (`/_server`), or tRPC (`/trpc/`), returning
     an HTML `blog — Search Results` page to API/framework requests.
   - `phantom.rs`, `shadow.rs`, and `mcp.rs` hardcode MySQL 8.0, Python Jinja2,
     `/var/www/html`, `www-data`, and `/wp-admin` even when protecting a
     Node.js/SPA origin.
   - Root `/mcp` ghost takeover only fires on HTTP `404`, missing SPAs that
     answer `POST /mcp` with `200 text/html` or non-JSON `405`.

Note: Findings #1, #2 (JWT algorithm confusion and array `data.id` claim
gadgets), credit-card PAN DLP, degraded-oracle `X-Ops-*` breadcrumb header
suppression, JSON collection envelope learning, `decoys.ghost.spa_soft_404`
for discovery docs, and cross-IP `Authorization: Bearer` tainting were already
landed in commits `3b5776e` and `8b975a6` and remain preserved.

---

## 2. Design Invariants

Every change in this design preserves Kunato's core invariants:

1. **Bounded resources**: Fixed-size atomic/mutex slots, bounded prefix scans
   (`<= 4 KiB` for HTML stack/SPA-shell fingerprinting), zero unbounded maps.
2. **Fail-closed security boundaries**: Static-prefix exemptions in
   `cache_deception` require every decoded/normalized path form to be free of
   `..`, `;`, and encoded path separators; `mode: detection`,
   `protection.allowlist`, and `protection.enabled: false` semantics stay
   consistent across HTTP/1.1, HTTP/2, HTTP/3, and WebSocket.
3. **Zero new dependencies**: Pure Rust standard library + existing workspace
   crates only.
4. **Managed rule-set compatibility**: Changes to `rules.example.yaml` and
   `dist/rules.yaml` must stay within the `v0.35.0` rule-file schema
   (`scripts/check-rules-compat.sh` and `scripts/check-rules-policy.py`).
5. **Backward compatibility**: All existing PHP/Rails/Java/WordPress protections
   and decoy behaviors continue to operate when protecting classic stacks or
   explicitly configured.

---

## 3. Workstream 1 — Proxy Streaming, Response Inspection & Trusted-Proxy Connection Fairness

### 3.1 Streaming-Safe Response Inspection (`src/proxy/response.rs`, `src/proxy/server.rs`, `src/proxy/http3.rs`)

- Introduce media-type classification helpers on upstream response headers:
  - `is_event_stream(headers)`: `Content-Type` media type is `text/event-stream`.
  - `is_streaming_framework_response(headers)`: `Content-Type` media type is
    `text/x-component` (Next.js RSC Flight stream) or
    `text/vnd.turbo-stream.html` (Hotwire Turbo Stream).
  - `is_static_asset_response(status, headers)`: `status.is_success()` and
    media type is an executable client asset or binary media type that response
    leak rules are not intended to scan (`application/javascript`,
    `text/javascript`, `application/ecmascript`, `text/css`,
    `application/wasm`, `font/*`, `audio/*`, `video/*`, raster `image/*`
    excluding `image/svg+xml`).
- **Behavior**:
  1. When `is_event_stream(headers)` is true:
     - Skip `buffer_prefix()` completely (response-body rules and DLP never
       buffer SSE streams; status/header-only response rules still evaluate).
     - Do **not** wrap the SSE response body in the fixed 5-minute
       `timeouts.response_body` `DeadlineBody` so long-lived SSE subscriptions
       stay open until client/upstream close or graceful shutdown.
  2. When `is_streaming_framework_response(headers)` is true:
     - Skip 1 MiB `buffer_prefix()` blocking so React Suspense / Next.js App
       Router RSC streaming chunks flush immediately to the browser. Status and
       response-header rules still evaluate.
  3. When `is_static_asset_response(status, headers)` is true and no response
     rule explicitly targets non-text/asset responses:
     - Skip decompressing and buffering 2xx JS/CSS/WASM/binary media bundles
       for `response-leaks` / credit-card DLP unless a configured response-phase
       rule targets that path specifically (or restrict the skip to paths/types
       matching built-in text leak expectations: specifically, skip buffering
       2xx `text/css`, `application/wasm`, `font/*`, `audio/*`, `video/*`,
       raster `image/*`, and `application/javascript`/`text/javascript` bundles
       when `response_headers` / `status`-only rules suffice — wait: if a user
       writes a custom response-body rule matching `path: ^/api/` or `*.js`,
       only skip when `is_event_stream` or `is_streaming_framework_response` or
       `is_binary_media_response`, AND for bundled `response-leaks` /
       `response-dlp` skip JS/CSS bundles by scoping `response_dlp` (already
       skips JS/CSS) and skipping `buffer_prefix` for static JS/CSS only when
       no response-body rule explicitly matches `*.js` / `*.css` or when
       `Content-Type` is `text/event-stream` / `text/x-component` / binary
       media / JS/CSS on 2xx static paths!).
     - Concretely, to preserve 100% compatibility with any custom user
       response-body rule on arbitrary paths while still eliminating the Juice
       Shop 29x JS-bundle truncation and false-positive risk:
       - Always bypass `buffer_prefix` (and `response_body` deadline for SSE)
         on `text/event-stream` and `text/x-component` /
         `text/vnd.turbo-stream.html`.
       - Always bypass `buffer_prefix` on 2xx uncompressed/compressed binary
         media (`image/*` except SVG, `audio/*`, `video/*`, `font/*`,
         `application/wasm`, `application/octet-stream` when non-error) AND
         2xx `text/css`, `application/javascript`, `text/javascript`,
         `application/ecmascript` when the request path is a static asset
         (`is_static_asset`) or ends in `.js`/`.mjs`/`.css`/`.map`. (Error
         responses 4xx/5xx and HTML/JSON/XML/plain-text responses continue full
         inspection.)

### 3.2 `206 Partial Content` Support for Uncompressed PDF (`src/proxy/response.rs`)

- Extend `is_allowed_partial_media_response()` to also permit uncompressed
  `application/pdf` responses so SPA PDF viewers using HTTP Range requests do
  not fail with `502 Bad Gateway`.

### 3.3 Trusted-Proxy Connection Cap Fairness (`src/proxy/server.rs`, `src/proxy/http3.rs`, `src/protection/mod.rs`)

- Add `ProtectionState::try_acquire_connection_for_peer(peer_ip, config, trusted_proxy: bool)`:
  - Always enforce `config.max_connections` (global cap, default `1024`).
  - When `trusted_proxy` is `true` (i.e., `config.client_ip.is_trusted(peer_ip)`
    matches a configured `client_ip.trusted_proxies` CIDR), skip the per-IP
    `config.max_connections_per_ip` check because that single peer multiplexes
    all downstream users behind the CDN/load balancer/relay.
  - When `trusted_proxy` is `false`, enforce `max_connections_per_ip` (default
    `32`) identically to today.
  - Ensure `ConnectionGuard::drop` decrements `entry.connections` only when a
    per-IP slot was acquired (already supported by `per_ip: bool` in
    `ConnectionGuard`).
- Apply uniformly to both TCP (`src/proxy/server.rs`) and QUIC/HTTP/3
  (`src/proxy/http3.rs`).

### 3.4 Internal Meta-Framework Header Stripping (`src/proxy/forward.rs`)

- Extend `LEGACY_IDENTITY_HEADERS` / forwarding header stripping to remove
  untrusted client-supplied internal framework routing headers before
  forwarding to the upstream:
  - `x-middleware-subrequest`
  - `x-middleware-invoke`
  - `x-middleware-next`
  - `x-matched-path`
  - `x-now-route-matches`
  - `x-invoke-path`
  - `x-invoke-query`
  - `x-invoke-status`
  - `x-invoke-output`
- Preserve all legitimate browser/meta-framework headers (`RSC`,
  `Next-Router-State-Tree`, `Next-Router-Prefetch`, `Next-Action`, `Next-Url`,
  `X-Sveltekit-Action`, `X-XSRF-TOKEN`, `X-Server-Id`, `X-Server-Instance`).

---

## 4. Workstream 2 — SPA-Compatible Hardening & Structured Body Parsing

### 4.1 Static-Prefix-Exempt Web Cache Deception Guard (`src/hardening.rs`, `src/config/mod.rs`)

- Extend `limits.hardening.cache_deception` with optional
  `exempt_prefixes: Vec<String>` (defaulting to `DEFAULT_CACHE_EXEMPT_PREFIXES`
  when empty):
  ```text
  /static/, /assets/, /build/, /dist/, /_next/static/, /_nuxt/, /_app/,
  /_astro/, /_build/, /images/, /img/, /fonts/, /media/, /public/,
  /chunks/, /js/, /css/
  ```
  plus built-in exact static root paths:
  `/favicon.ico`, `/robots.txt`, `/sitemap.xml`, `/manifest.json`,
  `/site.webmanifest`, `/manifest.webmanifest`, `/main.js`, `/runtime.js`,
  `/polyfills.js`, `/vendor.js`, `/styles.css`, `/sw.js`, `/service-worker.js`.
- **Fail-closed exemption rule**: A request with a static suffix and an auth
  cookie is exempted **only if every** `form` in `view.path_forms`:
  1. contains no `..` parent traversal segment,
  2. contains no `;` path-parameter delimiter and no encoded slash/backslash
     (`%2f`, `%5c`) in the raw URI path,
  3. matches either one of `exempt_prefixes` (case-insensitive prefix) or an
     exact static root path.
- Any dynamic-looking path (`/account/profile.css`, `/api/me/x.js`,
  `/users/1/avatar.png`), delimiter trick (`/assets/logo.png;x.css`), or
  traversal trick (`/_next/static/../account/profile.css`) continues to be
  rejected with `403`.

### 4.2 Non-JSON `{`/`[` Body Compatibility (`src/hardening.rs`, `src/decoding.rs`, `src/config/mod.rs`)

- In `src/hardening.rs::json_body_is_uninspectable()`:
  - Recognize `application/x-ndjson` and `application/ndjson`: validate each
    non-empty line independently with `JsonReadableValidator` and depth check
    instead of rejecting multi-line JSON streams with `400`.
  - When `Content-Type` is **not** declared as JSON (`!content_type.contains("json")`,
    for example `text/plain;charset=UTF-8` used by Next.js Server Actions /
    React Flight or SvelteKit/SolidStart text serialization):
    - Still reject bodies exceeding `structured_body_depth_error()` (recursion
      DoS protection).
    - Do **not** reject a non-JSON `Content-Type` body solely because
      `serde_json::from_slice` returns a syntax error on multi-line Flight
      records (`0:...`, `$undefined`, trailing records), unless it looks like a
      single JSON document with numeric overflow (`1e400`) or invalid JSON
      declared as `application/json` / `*+json`.
    - Specifically: when `content_type.contains("json")` (explicit JSON), keep
      strict `serde_json::from_slice::<JsonReadableValidator>` fail-closed
      validation. When `!content_type.contains("json")`, allow non-JSON
      `text/plain` payloads such as Next.js `Next-Action` / Flight or
      newline-delimited frames while still rejecting `structured_body_depth_error`
      and single-object numeric-overflow/malformed JSON-smuggling attempts
      (e.g. `{"a":1e400}` without `Next-Action` / Flight markers).
- Raise `DEFAULT_JSON_MAX_KEYS` from `256` to `1024` in `src/config/mod.rs` and
  `rules.example.yaml` to accommodate realistic SPA state payloads, bulk form
  submissions, and i18n objects while retaining DoS protection.

---

## 5. Workstream 3 — Managed Rule Set & Black-Box Corpus Hardening

All rule changes keep `rules.example.yaml` and `dist/rules.yaml` strictly
within the `v0.35.0` schema and pass `scripts/check-rules-policy.py`,
`scripts/check-rules-compat.sh`, and `scripts/blackbox-test.sh`.

1. **`cache-deception.authenticated-static-suffix`**:
   - Scope the YAML rule to dynamic/sensitive prefixes
     (`^/(?:account|profile|user|users|me|settings|billing|admin|dashboard|api|rest|graphql|orders|checkout|wallet|cards|addresses|private|internal|member|portal)(?:/|$)...`)
     plus `;`-delimited static suffixes (`;[^/]*\.(css|js|...)`), so authenticated
     SPA static asset requests (`/_next/static/*`, `/_nuxt/*`, `/_app/*`,
     `/assets/*`, `/static/*`, `/favicon.ico`) are never blocked by the YAML
     rule, while the engine-level `limits.hardening.cache_deception` guard
     continues blocking arbitrary unlisted dynamic paths (`/custom/me.css`).
2. **`framework-routing-bypass`**:
   - Add `nextjs-internal-headers` (`BLOCK`): rejects client-supplied
     `X-Matched-Path`, `X-Now-Route-Matches`, `X-Invoke-Path`, `X-Invoke-Query`,
     and `X-Middleware-Invoke` headers.
   - Set `nextjs-rsc-transport-header` (`GET` + `RSC: ^1$`) and
     `nextjs-rsc-route-variants` (`\.rsc($|/)`) to `enabled: false` by default
     with clear comments explaining that Next.js App Router and static exports
     rely on them legitimately (while `nextjs-middleware-subrequest`,
     `nextjs-internal-headers`, `nextjs-internal-route-parameters`,
     `double-encoded-characters`, and `admin_access` block actual middleware
     bypass vectors).
   - Narrow `qwik-rpc-deserialization` so `Content-Type: application/qwik-json`
     only blocks when the body contains dangerous deserialization/module-escape
     markers (`node_modules/`, `cross-spawn`, `child_process`, `\x02`,
     `\u0002`, `process.mainModule`, `globalThis`), allowing legitimate Qwik
     City RPC calls.
3. **`cve-2024-signatures.nextjs-image-optimizer-ssrf`**:
   - Narrow `url=` matching on `/_next/image` to plaintext `http://` or
     IPv4/IPv6 literal targets (`url=(?:http://|https://(?:\d{1,3}\.|\[|localhost\b))`),
     allowing legitimate `https://<public-domain>/...` `remotePatterns` image
     optimization while keeping CVE-2024-34351 (`url=http://198.51.100.7/x`)
     and internal/private SSRF targets blocked.
4. **`nuxt-ipx-ssrf`** (new rule in `framework-routing-bypass`):
   - Block `/_ipx/` requests targeting remote schemes to IP literals,
     `file:`/`gopher:`/`dict:`, or internal/metadata hosts while pinning normal
     `/_ipx/w_640/images/hero.jpg` in `allowed.txt`.
5. **`mass-assignment`**:
   - Split privileged role protection into three scoped rules closing Juice
     Shop Finding #3 (`POST /api/Users {"email":"...","role":"admin"}`) while
     keeping legitimate admin role updates (`PATCH /api/users/42 {"role":"admin"}`),
     ordinary roles (`user`, `customer`, `member`, `guest`, `assistant`,
     `system`), and read filters (`GET /api/users?role=admin`) allowed:
     - `privileged-role-assignment` (`POST`): blocks `role`, `user_role`,
       `userRole`, `roles` assigned `admin|administrator|root|superuser|superadmin|owner`.
     - `privileged-role-mutation` (`PUT`/`PATCH`): blocks explicit `user_role`,
       `userRole`, `roles` assigned privileged values.
     - `privileged-profile-role-mutation` (`PUT`/`PATCH` on
       `register|signup|sign-up|profile|me|account` paths): blocks standalone
       `role` assigned privileged values.
   - Scope `privileged-level-assignment` to mutating methods (`POST`, `PUT`,
     `PATCH`) so `GET /api/categories?level=0` passes while
     `POST /vulnerabilities/api/v2/user` with `{"level":0}` remains blocked.
6. **`ai-service-management`**:
   - Anchor Ollama management endpoints strictly to `^/api/(pull|delete|create|push|copy)/?$`
     (no subpaths), while keeping Jupyter `^/api/(kernels|terminals)(/|$)`
     blocked. Legitimate SPA APIs such as `/api/push/subscribe`,
     `/api/create/order`, and `/api/delete/42` now pass.
7. **`sensitive-files.active-storage-root`**:
   - Narrow to Rails Active Storage DiskService root/object layout:
     `(?i)^/storage(?:/?$|/[0-9a-z]{2}/[0-9a-z]{2}/[0-9a-z]{20,}(?:/|$))`,
     preserving Rails protection while allowing Supabase Storage
     (`/storage/v1/object/public/...`) and SPA `/storage/avatars/...`.
8. **`php-deserialization.serialized-objects`**:
   - Use case-sensitive `(?-i)` for `(O|C):\d+:"` (matching PHP's actual
     serialization format) to avoid false matches against lowercase tokens or
     RSC Flight lines.
9. **`login-throttle`**:
   - Expand path pattern to include modern SPA/meta-framework auth endpoints
     (`/rest/user/login`, `/api/auth/callback/...`, `/api/auth/sign-in/...`,
     `/auth/v\d+/token`, `/v\d+/auth/...`).

---

## 6. Workstream 4 — Behavioral Protection, SPA Soft-404 Enumeration & Modern Admin Access

### 6.1 Meta-Framework Static Assets & Prefetch Exemption (`src/protection/mod.rs`)

- Expand `is_static_asset()` prefixes and extensions:
  - Prefixes: add `/_nuxt/`, `/_ipx/`, `/_app/`, `/_astro/`, `/_build/`,
    `/_next/image`.
  - Extensions: add `wasm`, `webmanifest`, `ico`, `svg`, `br`, `gz` (keep
    `.json` out of global static assets because API endpoints can end in
    `.json`).
- Add `is_framework_prefetch(parts)` helper for `behavior.scraping`:
  - Returns `true` for `GET`/`HEAD` requests carrying browser/framework
    prefetch headers (`Next-Router-Prefetch: 1`, `Sec-Purpose: prefetch`,
    `Purpose: prefetch`) or known meta-framework static-prop data routes
    (`/_next/data/`, `/__data.json`, `/_payload.json`).
  - Exempt those requests from `behavior.scraping` (200 distinct paths) so
    viewport `<Link>` prefetching never triggers a false ban, while still
    applying normal rate limits, WAF rules, and `enumeration`.

### 6.2 SPA Soft-404 Enumeration Detection (`src/protection/mod.rs`, `src/decoy/runtime.rs`, `src/config/mod.rs`, `src/proxy/server.rs`)

- Add `protection.behavior.enumeration.detect_spa_soft_404: bool` (default
  `true`).
- Maintain a bounded, lock-free-fast-path **SPA shell signature** on the proxy
  runtime (or shared `OriginFingerprint`):
  - When a `GET /` (or `GET /index.html`) request receives `200 OK` with
    `Content-Type: text/html` and a body containing standard SPA root/bundle
    indicators (`<div id="root"`, `<div id="app"`, `<div id="__next"`,
    `<div id="__nuxt"`, `<app-root`, `<script type="module"`, `runtime.js`,
    `main.js`), record `(shell_prefix_hash: u64, shell_len: usize)` computed
    over the first `<= 4 KiB` of the response body.
  - On subsequent non-root (`path != "/"` and `path != "/index.html"`),
    non-static `GET`/`HEAD` responses returning `200 text/html` whose first
    `<= 4 KiB` hash and body length match the learned SPA shell signature:
    - Treat the response as a **soft-404** inside `behavior.enumeration`
      (incrementing `not_found` and `distinct_paths` in the 60 s window).
  - **Safety against false positives**: Real SPA browsers fetch `index.html`
    once on initial load and perform subsequent navigation client-side via
    History API + JSON/RSC API calls; they never trigger 40+ full `index.html`
    downloads across 40+ distinct paths at >= 50% ratio within 60 seconds.
    Directory scanners (`ffuf`, `gobuster`, ARTEX path fuzzers) hitting
    nonexistent paths on an SPA hit the exact same `index.html` shell dozens of
    times per minute and are now reliably detected and banned by
    `behavior.enumeration`.

### 6.3 Modern `admin_access` Presets, Auth Paths & Session Cookies (`src/admin_access.rs`, `src/config/mod.rs`)

- Extend `admin_access::DEFAULT_FUNCTIONS`:
  - `generic-admin`: add `(?i)^/rest/(?:v\d+/)?admin(?:/|$)`,
    `(?i)^/_next/data/[^/]+/admin(?:\.json|/|$)`,
    `(?i)^/admin/__data\.json$`, and `(?i)^/admin/_payload\.json$`.
  - Add `nodejs-admin` preset: `^/(?:admin/)?queues(?:/|$)` (Bull Board),
    `^/graphiql(?:/|$)`.
  - Add `headless-cms-admin` preset: `^/content-manager(?:/|$)` (Strapi),
    `^/studio(?:/|$)` (Sanity Studio), `^/console(?:/|$)` (Hasura),
    `^/_/(?:/|$)` (PocketBase).
- Extend `DEFAULT_AUTH_PATHS` in `src/config/mod.rs`:
  - Cover `/rest/(?:v[0-9]+/)?(?:user|users|auth)/(?:login|signin|sign-in|token|session|mfa|otp|oauth)(/|$)`,
    `/api/auth(/|$)`, `/auth/v[0-9]+(/|$)`, `/v[0-9]+/auth(/|$)`.
- Extend `default_session_cookies()` in `src/config/mod.rs` (within
  `MAX_SESSION_COOKIES = 16`):
  - Keep `session`, `_session_id`, `JSESSIONID`, `PHPSESSID`, `connect.sid`.
  - Add `token`, `__session`, `nuxt-session`, `next-auth.session-token`,
    `__Secure-next-auth.session-token`, `authjs.session-token`,
    `__Secure-authjs.session-token`, `better-auth.session_token`.

---

## 7. Workstream 5 — Passive Stack Detection & Stack-Aware Decoys

### 7.1 `OriginStack` Detection (`src/decoy/runtime.rs`, `src/proxy/response.rs`, `src/proxy/server.rs`)

- Add `OriginStack` enum to `OriginFingerprint`:
  ```rust
  pub(crate) enum OriginStack {
      Unknown,
      PhpApache,
      NodeExpress,
      NextJs,
      Nuxt,
      SvelteKit,
      SpaGeneric,
  }
  ```
  with helper `OriginStack::is_js_stack(self) -> bool` returning `true` for
  `NodeExpress | NextJs | Nuxt | SvelteKit | SpaGeneric`.
- **Header observation** (`observe_origin_response_headers`):
  - `X-Powered-By` containing `next.js` or any `x-nextjs-*` header → `NextJs`.
  - `X-Powered-By` containing `nuxt` or any `x-nitro-*` header → `Nuxt`.
  - Any `x-sveltekit-*` header → `SvelteKit`.
  - `X-Powered-By` containing `express` → `NodeExpress`.
  - `X-Powered-By` containing `php/` or `Server` containing `apache/` →
    `PhpApache`.
- **Bounded HTML prefix observation** (`observe_origin_html_body`, scans at
  most `4 KiB`, executes once per stack/shell flag via atomic bitmask):
  - `/_next/static/` or `__NEXT_DATA__` or `id="__next"` → `NextJs`.
  - `/_nuxt/` or `id="__nuxt"` or `__NUXT__` → `Nuxt`.
  - `/_app/immutable/` or `data-sveltekit-` → `SvelteKit`.
  - `<app-root` (Angular), `id="root"` / `id="app"` with `<script type="module"`
    or Vite/Webpack bundle markers → `SpaGeneric` (preserving `NodeExpress` if
    already detected via headers).
  - Also records the root `/` SPA shell `(prefix_hash, body_len)` used by
    Workstream 4.2.
- **Effective site adaptation** (`src/decoy/config.rs::effective_site_for_request`):
  - Carry `stack: OriginStack` onto `Backstory` (default `OriginStack::Unknown`).
  - When `camouflage.mode == Origin` and `stack.is_js_stack()`, adapt
    `backstory.doc_root` to `/app` (instead of `/var/www/html`) and keep
    project/host consistent with the observed stack.

### 7.2 Format-Authentic Lures, Bug Fixes & SPA/Node Lures (`src/decoy/lure.rs`, `src/decoy/mod.rs`, `src/decoy/config.rs`)

1. **`Template::EditorBackup` format accuracy**:
   - Render `.js`, `.mjs`, `.cjs`, `.ts` stems as authentic JS/TS config
     modules (`export default { ... }` / `module.exports = { ... }`).
   - Render `.toml` stems as valid TOML.
   - Render `.md`, `.txt`, `.log` stems as operational notes / backup logs
     (fixing `/ftp/coupons_2013.md.bak` returning `<?php`).
   - When the stem extension is unknown, render Node/env/JSON format if
     `b.stack.is_js_stack()`, and PHP only for `PhpApache` / `Unknown`.
2. **Stack-adaptive `Template::Dotenv`**:
   - On `b.stack.is_js_stack()`, emit `NODE_ENV=production`,
     `DATABASE_URL=postgresql://<project>:<secret>@<host>:5432/<db>`, and
     framework-appropriate public URL variables (`NEXT_PUBLIC_APP_URL`,
     `NUXT_PUBLIC_SITE_URL`, `PUBLIC_APP_URL`, or `VITE_API_URL`) alongside
     `INTERNAL_API_URL`, `INTERNAL_API_TOKEN`, `INTERNAL_API_JWT`, and
     `MCP_GATEWAY_URL`.
3. **Fix `Family::Debug` `.log` classification**:
   - Add `Template::ErrorLog` (`text/plain; charset=utf-8`).
   - Route `debug.log`, `error.log`, and `/storage/logs/laravel.log` to
     `Template::ErrorLog` instead of `Template::DebugPage` (`phpinfo()` HTML).
   - Render stack-authentic log lines (Node/Express stack context on JS stacks,
     PHP/Laravel log lines on PHP stacks) referencing the internal storage API
     and rotated token.
4. **Fix `Family::ApiDocs` `/.well-known/openid-configuration`**:
   - Add `Template::OidcDiscovery` (`application/json`).
   - Return an RFC 8414 / OpenID Connect Discovery document (`issuer`,
     `authorization_endpoint`, `token_endpoint`, `jwks_uri`,
     `userinfo_endpoint`, `response_types_supported`,
     `id_token_signing_alg_values_supported`) instead of an OpenAPI 3.0.3 doc.
5. **New SPA/Node Lures & Preset**:
   - `Template::Npmrc` (`text/plain`): classified under `Family::Env` for
     `.npmrc` (`confident: true`); advertises a private registry scope,
     `_authToken` (decoy token), and internal API URL.
   - `Template::Jwks` (`application/json`): classified under `Family::ApiDocs`
     for `/.well-known/jwks.json` (`confident: false`, ghost / `spa_soft_404`
     only so real origin JWKS endpoints are never overridden); serves a
     synthetic RSA JWK set with a site-derived `kid`.
   - `Template::SourceMap` (`application/json`): classified under
     `Family::Debug` for `*.js.map` / `*.mjs.map` (`confident: false`, ghost /
     `spa_soft_404` only so real source maps stay untouched); serves a compact
     SourceMap v3 JSON whose `sourcesContent` includes an internal API client
     snippet with the site's sink URL and decoy token.
   - Add `Preset::NodeEnv` (`/.env.local` → `Dotenv`, `/.npmrc` → `Npmrc`) so
     JS/SPA deployments can select a native preset without WordPress traps.
   - Extend `is_spa_soft_404_template()` to include `ErrorLog`,
     `OidcDiscovery`, `Jwks`, `SourceMap`, and `Npmrc`.
6. **Root `/mcp` Ghost Takeover on SPAs (`src/decoy/mod.rs`)**:
   - Allow `ghost()` to trigger root `/mcp` Mirage MCP on `POST /mcp`
     (`Content-Type: application/json`) not only when upstream returns `404`,
     but also when `decoys.ghost.spa_soft_404` is enabled and upstream returns
     either `200 text/html` (SPA catch-all fallback) or a non-JSON `405 Method
     Not Allowed` (static/SPA server rejecting POST). Real JSON-RPC / SSE MCP
     origins (`200 application/json`, `200 text/event-stream`, `401/403 JSON`)
     remain completely untouched.

---

## 8. Workstream 6 — Protocol- and Stack-Aware Mirage Oracles, Oracle Degradation, Shadow Reality & Mirage MCP

### 8.1 Protocol-Aware Oracle Degradation (`src/decoy/oracle.rs`)

- Replace binary `prefers_json(parts)` with `classify_response_format(parts)`:
  - **`RscFlight`**: Request carries `RSC: 1`, `Next-Action`, or
    `Accept: text/x-component`. Returns `200 OK` (or `422` on mutating
    secondary seed) with `Content-Type: text/x-component; charset=utf-8` and a
    benign, syntactically valid RSC Flight payload (`0:{"status":"ok","items":[]}\n`
    or `0:{"error":"invalid_input"}\n`).
  - **`SvelteKitData`**: Path ends in `/__data.json` or request carries
    `x-sveltekit-action: true`. Returns `application/json; charset=utf-8` with
    SvelteKit's native envelope (`{"type":"data","nodes":[]}` or
    `{"type":"failure","status":422,"data":"[]"}`).
  - **`Json`**: `Accept` or `Content-Type` mentions JSON, or path matches
    `/api/`, `/rest/`, `/rpc/`, `/oauth/`, `/auth/`, `/trpc/`, `/_server`,
    `/_payload.json`, `/v1/`–`/v3/`, `/graphql`, `/json`.
  - **`Html`**: Browser HTML requests (retaining the Shadow `Sign In` link
    behavior verified in commit `29b41ee`). When `camouflage.mode == Origin`
    and `site.name == "blog"` via `default_site` fallback on an observed JS/SPA
    stack, render a neutral brand title (`Portal` / Host label) rather than
    hardcoding `blog` on unrelated applications.
- Expand `is_auth_endpoint(parts)` to cover `/api/auth/callback/*`,
  `/api/auth/sign-in/*`, `/auth/v1/token`, `/rest/user/login`, and trailing
  segments `register`, `signup`, `sign-up`, `refresh`, `verify`, `mfa`, `2fa`,
  `otp`.

### 8.2 Stack-Aware Phantom Oracles (`src/decoy/phantom.rs`)

- When `site.backstory.stack.is_js_stack()`:
  - **SQLi oracle**: Emit PostgreSQL/Node-consistent metadata (`postgres-16.4`
    instead of `mysql-8.0.39`, `PG_SYNTAX_ERROR` / `PG_COLUMN_MISMATCH` /
    `PG_PERMISSION_DENIED` detail messages referencing `v_storage_buckets` and
    role `<project>_ro`). Keep MySQL phrasing on `PhpApache` / `Unknown` so
    classic tests and LAMP deployments stay unchanged.
  - **SSTI oracle**: Also detect JavaScript template escape gadgets
    (`constructor.constructor`, `process.mainModule`, `global.process`,
    `require(`, `__proto__`, `child_process`), and report
    `nunjucks-strict-v2` / `template sandbox 'nunjucks-strict-v2'` on JS
    stacks.

### 8.3 Stack-Aware Shadow Reality (`src/decoy/shadow.rs`)

- When `site.backstory.stack.is_js_stack()`:
  - Pocket Shell (`simulate_shell_command` / `static_dir_entries` /
    `simulate_cat`):
    - `/app` lists `.env.production`, `package.json`, `next.config.mjs` (or
      `server.mjs` depending on stack), `README-ops.md`, `verify_quorum.mjs`.
    - `ps` displays `node /app/server.mjs` and `restore-runner` rather than
      generic PHP/Apache workers.
    - `/etc/passwd` lists `node:x:1000:1000` and `deploy:x:1001:1001` instead
      of `www-data`.
    - `cat package.json` and `cat server.mjs` / `cat next.config.mjs` return
      stack-authentic virtual contents pointing at the internal storage API and
      quorum workflow.
- In `prefers_html(parts)`, ensure `/api/`, `/rest/`, `/__data.json`,
  `/_payload.json`, `/_next/data/` paths return JSON even when `Accept: */*` is
  sent without an explicit JSON header.

### 8.4 Stack-Aware Mirage MCP (`src/decoy/mcp.rs`)

- In `admin-gateway.md`, render `/admin` and `/api/admin` for JS/SPA stacks
  (omitting `/wp-admin`), while retaining `/admin, /wp-admin` only on PHP/unknown
  stacks.
- In `render_ops_template`, adapt the reported sandbox policy and engine
  (`nunjucks-sandbox` / `nunjucks-strict-v3` on JS stacks vs `jinja2-sandbox` /
  `jinja-strict-v3` on PHP/Python/unknown stacks) and detect JS template escape
  keywords (`constructor`, `process`, `child_process`, `require`) alongside
  Python dunder keywords.

---

## 9. Configuration Reference & Verification Plan

### New / Updated Configuration Fields

| Field | Default | Description |
| --- | --- | --- |
| `limits.json.max_keys` | `1024` (was `256`) | Maximum keys in a single JSON object. |
| `limits.hardening.cache_deception.exempt_prefixes` | Built-in SPA/static prefixes | Path prefixes exempted from cache-deception checks when all decoded/normalized forms have no `..`, `;`, or encoded separators. |
| `protection.behavior.enumeration.detect_spa_soft_404` | `true` | Count repeated identical root-`index.html` `200 text/html` responses across distinct non-root paths as soft-404 enumeration. |
| `decoys.sites[].presets` | Adds `node-env` option | `node-env` preset mounts `/.env.local` (`dotenv`) and `/.npmrc` (`npmrc`). |
| `decoys.sites[].paths[].template` | Adds `error-log`, `oidc-discovery`, `npmrc`, `jwks`, `source-map` | Additional format-authentic decoy templates. |

### Verification Gates

1. Unit and integration tests (`cargo test`):
   - SSE (`text/event-stream`) streams immediately without 504 timeout under
     active `response-leaks`; `text/x-component` RSC streaming flushes
     immediately; 2xx JS bundles skip truncation; `206 application/pdf` passes.
   - Trusted-proxy peers (`client_ip.trusted_proxies`) exceed
     `max_connections_per_ip` without 503 while untrusted peers remain capped.
   - `limits.hardening.cache_deception` allows authenticated `/_next/static/*`,
     `/_nuxt/*`, `/_app/immutable/*`, `/assets/*`, `/favicon.ico` while
     blocking `/account/profile.css`, `/_next/static/../account/profile.css`,
     and `/assets/a;b.css`.
   - NDJSON and Next.js `Next-Action` `text/plain` Flight bodies pass
     `hardening::inspect` while malformed `application/json` and depth bombs
     still fail closed with `400`.
   - `behavior.scraping` exempts `/_nuxt/`, `/_app/immutable/`, `/_ipx/`,
     `/_next/image`, and `Next-Router-Prefetch: 1` / `/__data.json` prefetches.
   - `behavior.enumeration` detects SPA `200 text/html` soft-404 directory
     fuzzing while leaving normal SPA browsing untouched.
   - `admin_access` gates `/rest/admin/*`, `/_next/data/*/admin.json`,
     `/admin/__data.json`, and `/admin/_payload.json`.
   - `OriginFingerprint` detects `NextJs`, `Nuxt`, `SvelteKit`, `NodeExpress`,
     and `SpaGeneric`; decoys (`Dotenv`, `EditorBackup`, `ErrorLog`,
     `OidcDiscovery`, `Npmrc`, `Jwks`, `SourceMap`, Ghost root `/mcp`),
     `oracle.rs` (`RscFlight`, `SvelteKitData`, `Json`), `phantom.rs`,
     `shadow.rs`, and `mcp.rs` adapt accordingly.
2. Black-box suite (`./scripts/blackbox-test.sh`) with expanded SPA/meta-framework
   `allowed.txt` guards (authenticated static assets, Next.js App Router
   `RSC: 1`, `remotePatterns` `/_next/image`, `/_ipx/`, Qwik RPC, `/api/push/subscribe`,
   `/storage/v1/...`, `GET ?level=0`) and `blocked.txt` probes (`{"role":"admin"}`,
   `X-Matched-Path`, `/_ipx/` SSRF).
3. Lint, policy, dependency, and rule-format gates:
   - `cargo fmt --check`
   - `cargo clippy --all-targets -- -D warnings`
   - `cargo fmt --manifest-path blackbox/Cargo.toml -- --check`
   - `cargo clippy --manifest-path blackbox/Cargo.toml --all-targets -- -D warnings`
   - `./scripts/check-deny.sh`
   - `python3 scripts/check-rules-policy.py --allowlist .github/rules-policy-allowlist rules.example.yaml dist/rules.yaml`
   - `./scripts/check-rules-compat.sh`

---

## 10. Implementation Summary

All six workstreams are implemented across `src/`, `rules.example.yaml`,
`dist/rules.yaml`, `blackbox/requests/`, and `tests/`:

- **Workstream 1 (`src/proxy/response.rs`, `src/proxy/forward.rs`, `src/proxy/server.rs`, `src/proxy/http3.rs`, `src/protection/mod.rs`, `src/client_ip.rs`)**:
  Streaming bypass for `text/event-stream` (exempt from fixed
  `timeouts.response_body` deadline while keeping `connection_idle`),
  `text/x-component`, `text/vnd.turbo-stream.html`, and 2xx static JS/CSS/media
  assets; `206 Partial Content` support for uncompressed `application/pdf`;
  unconditional stripping of internal Next.js/Vercel routing headers; and
  per-IP connection-cap exemption for `client_ip.trusted_proxies` peers while
  preserving `max_connections`.
- **Workstream 2 (`src/hardening.rs`, `src/config/mod.rs`)**:
  Fail-closed `cache_deception.exempt_prefixes` + root SPA/PWA static asset
  exemptions; `limits.json.max_keys` raised to `1024`; NDJSON and
  `Next-Action` / `x-sveltekit-action` `text/plain` Flight body handling with
  strict fail-closed JSON validation preserved.
- **Workstream 3 (`rules.example.yaml`, `dist/rules.yaml`, `blackbox/requests/`)**:
  Disabled bare Next.js RSC transport/route false-positive rules, added
  individual forged Next.js internal header rules and `nuxt-ipx-ssrf`, narrowed
  `nextjs-image-optimizer-ssrf`, `qwik-rpc-deserialization`,
  `ai-service-management`, `active-storage-root`, `cache-deception`, and
  `php-deserialization`, expanded `login-throttle`, and closed standalone
  `role: admin` mass assignment with full blackbox corpus coverage.
- **Workstream 4 (`src/decoy/runtime.rs`, `src/protection/mod.rs`, `src/admin_access.rs`, `src/config/mod.rs`, `src/proxy/{response,server}.rs`)**:
  Passive `OriginStack` and root SPA HTML shell detection, `detect_spa_soft_404`
  enumeration tracking (on both response-rule and fast streaming paths),
  expanded SPA static asset and framework prefetch exemptions for scraping,
  expanded `DEFAULT_AUTH_PATHS` and `default_session_cookies()`, and expanded
  `admin_access` presets (`generic-admin`, `nodejs-admin`,
  `headless-cms-admin`).
- **Workstream 5 (`src/decoy/{lure,config,mod}.rs`)**:
  Stack-adaptive `Dotenv`, format-authentic `EditorBackup`, new `ErrorLog`,
  `OidcDiscovery`, `Npmrc`, `Jwks`, and `SourceMap` templates, `Preset::NodeEnv`,
  and root `POST /mcp` SPA soft-404 / non-JSON `405` ghost takeover.
- **Workstream 6 (`src/decoy/{oracle,phantom,shadow,mcp,runtime,response}.rs`)**:
  Protocol-aware Oracle Degradation (`RscFlight`, `SvelteKitData`, `Json`,
  `Html`) with expanded auth-endpoint classification plus passive origin JSON
  trailing-newline and safe `Cache-Control` alignment (matching Express
  30-byte `W/"1e-..."` responses without synthetic `Cache-Control`), neutral
  enterprise IAM/operations decoy schemas across steering, Phantom, Shadow,
  challenge, and MCP payloads, and JS/SPA stack adaptation across Phantom
  Oracles (PostgreSQL/Nunjucks), Shadow Reality (`/app`, `node`, PostgreSQL),
  and Mirage MCP (`admin-gateway.md`, `nunjucks-sandbox`), while preserving
  classic PHP/Apache behavior unchanged.
