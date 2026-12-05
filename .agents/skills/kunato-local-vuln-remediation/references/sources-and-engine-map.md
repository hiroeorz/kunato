# Advisory sources, remediation matrix, and Kunato engine map

Reference companion for `kunato-local-vuln-remediation`. Read on demand during
Step 1 (source collection), Step 2 (triage), and Step 4 (engine source changes).

## 1. Curated 14-day advisory sources

Check NVD first via `scripts/fetch-cve-delta.sh --since <14-days-ago>`, then
cross-check direct vendor and ecosystem advisories because package and server
advisories frequently publish days before NVD enrichment.

| Ecosystem / Component | Primary sources to check | WAF-relevant focus |
| --- | --- | --- |
| Cross-ecosystem feeds | NVD API 2.0 (`scripts/fetch-cve-delta.sh --since`), CISA KEV, FIRST EPSS, `CVEProject/cvelistV5`, OSV.dev, GitHub Advisory Database, Exploit-DB, Nuclei templates, `nomi-sec/PoC-in-GitHub` | `AV:N` HTTP-reproducible exploits, active exploitation (KEV), concrete PoC shapes |
| Apache httpd | `httpd.apache.org/security/vulnerabilities_24.html`, `announce@httpd.apache.org`, `oss-security` | `mod_proxy` / `mod_rewrite` SSRF & ACL bypass, path/encoding confusion, HTTP/1.1 & HTTP/2 smuggling, header/range DoS |
| Apache Tomcat | `tomcat.apache.org/security-11.html`, `security-10.html`, `security-9.html`, GHSA `maven` | Partial PUT / JSP upload RCE, servlet matrix-parameter (`;`) and path normalization bypasses, AJP/HTTP2/WebSocket framing, manager/console exposure, session deserialization |
| Nginx | `nginx.org/en/security_advisories.html`, F5 K000 articles, `nginx-announce`, `oss-security` | HTTP/2 & HTTP/3/QUIC framing DoS, `ngx_http_*` header/range/mp4/resolver flaws, alias/off-by-slash/merge-slashes traversal, proxy header injection |
| Other web servers & proxies | Caddy, Envoy, HAProxy, Jetty, Netty, Undertow, IIS security advisories | Request smuggling (CL/TE, H2 downgrade, trailer abuse), host/authority confusion, HTTP/2 rapid-reset/continuation floods |
| PHP & frameworks | `php.net` security releases, GHSA `composer`, Packagist & FriendsOfPHP advisories, Laravel & Symfony advisories, WordPress core (and KEV/actively exploited plugins only) | PHP-CGI argument injection, multipart/form/upload-progress & session quirks, phar/object deserialization, debug bars (Telescope/Ignition/Debugbar), file upload & LFI/filter chains |
| Ruby & Rails | `ruby-lang.org` security news, RubySec `ruby-advisory-db`, Rails security announcements, Rack, Puma, Devise releases, GHSA `rubygems` | Rack multipart/query/header parsing & DoS, Puma request smuggling / keep-alive / header parsing, Marshal & `!ruby/` YAML deserialization, Active Storage / Action Dispatch path & SSRF flaws |
| Java & JVM | GHSA `maven`, Spring Security advisories, Apache project advisories (Struts, Shiro, Commons, CXF, OFBiz, Solr), Jackson / Log4j | SpEL/OGNL/EL expression injection, Actuator exposure, Java serialization (`rO0AB`) & JNDI/LDAP/RMI gadgets, SAML/XML XXE & signature wrapping, matrix-parameter auth bypasses |
| Python & frameworks | Python security announcements, Django security releases, GHSA `pip`, Flask/Werkzeug/FastAPI/Starlette/Gunicorn/Uvicorn/aiohttp/Tornado advisories | ASGI/WSGI request smuggling (Gunicorn/Uvicorn/Waitress), multipart/form DoS (Starlette/Django), pickle & `!!python/` YAML deserialization, SSTI (Jinja2), path traversal & SSRF, `DEBUG` leaks |
| Node.js & Frontend | Node.js security releases (`llhttp`, `undici`, HTTP server), GHSA `npm`, Next.js, Nuxt, Vite, SvelteKit releases | HTTP parser smuggling (`llhttp`), Next.js middleware/RSC/image-optimizer bypasses, prototype pollution (`__proto__`), dev-server file read (`/@fs`, `/__nextjs*`, `/__nuxt_devtools__`) |
| Linux (HTTP-reachable surface only) | `oss-security`, Red Hat / SUSE / Debian (DSA) / Ubuntu (USN) CSAF and security trackers | **Only HTTP-reachable targets**: distro web servers, CGI/FastCGI/`mod_*`, upload/body-parsed system libraries (libxml2, ImageMagick, Ghostscript, zlib/gzip/zip bombs, glibc `iconv` filter chains), container/web management APIs. Exclude kernel local privilege escalation, SSH, SMB, mail, and desktop/browser bugs. |
| AI & notebook services | Gradio, Open WebUI, Flowise, vLLM, Ollama, Jupyter release notes & GHSA (`pip`/`npm`) | Unauthenticated model/kernel management endpoints, arbitrary file read/traversal, SSRF (`proxy_url`), pickle/deserialization, command injection |

## 2. Rule vs. engine remediation decision matrix

| Attack / Vulnerability Characteristic | Track | Where to fix | Release / Compat Impact |
| --- | --- | --- | --- |
| Stable URL path, query, header, cookie, or text body signature expressible with existing matchers | **Track 1 (Rule-only)** | `rules.example.yaml` -> `dist/rules.yaml` + `blocked.txt` / `allowed.txt` | Immediate via daily rule set; must pass `scripts/check-rules-compat.sh` and `check-rules-policy.py`. |
| Response-body or response-header leak expressible with existing response-phase matchers | **Track 1 (Rule-only)** | `rules.example.yaml` (`phase: response`) + integration test in `tests/proxy.rs` | Immediate via daily rule set; document blackbox request-only limitation in `docs/cve-coverage.md`. |
| HTTP/1.1, HTTP/2, HTTP/3, or WebSocket framing/smuggling/header/trailer anomaly | **Track 2 (Engine)** | `src/proxy/` and/or `src/hardening.rs` + unit & `tests/proxy.rs` tests | No rule-schema change; `dist/rules.yaml` stays compatible. Ships to installs in next binary release. |
| Encoding, double-encoding, backslash, dot-segment, unicode, or servlet matrix-parameter bypass | **Track 2 (Engine)** | `src/decoding.rs`, `src/request_view.rs`, `src/hardening.rs`, or `src/admin_access.rs` | No rule-schema change; existing rules gain stronger normalization automatically. |
| Multipart/URL-encoded form complexity, PHP session/upload quirks, archive/zip/gzip bombs, polyglot/file-magic spoofing | **Track 2 (Engine)** | `src/form.rs`, `src/upload.rs`, `src/php.rs` | No rule-schema change; enforced before `ALLOW` and forwarding. |
| Structured protocol/format exploits (SAML XML/XSW/XXE, GraphQL depth/batch/alias DoS, JWT header/alg tricks, strict query parsing) | **Track 2 (Engine)** | `src/saml.rs`, `src/graphql.rs`, `src/jwt.rs`, `src/query.rs` | No rule-schema change; bounded inspection with explicit limits. |
| Host/`:authority` spoofing, XFF/proxy-chain spoofing, or new admin-console preset | **Track 2 (Engine)** | `src/allowed_hosts.rs`, `src/client_ip.rs`, `src/admin_access.rs` | No rule-schema change; keep existing user configs valid. |
| Needs a brand-new YAML rule field, `in` target, action, or phase | **Track 3 (Engine + new construct)** | `src/config/mod.rs`, `src/rules/`, `scripts/check-rules-policy.py`, `docs/development.md` | **Do NOT use the new construct in `rules.example.yaml` / `dist/rules.yaml` until a `v*` release tag ships.** |
| Post-auth business logic, TLS-internal/client-only/local-only flaw, or unstable request shape with unacceptable FP risk | **Track 4 (Out of scope / Watch)** | `docs/cve-coverage.md` (`out-of-scope` / `comment-only` / `watch`) | No rule or engine hack; note vendor patch status honestly. |

## 3. Kunato source module map

Use this map in Step 4 to keep changes inside the owning module:

- **HTTP/1.1 & HTTP/2 listener, request pipeline, body reading, forwarding, responses**:
  - `src/proxy/server.rs` — main request/response pipeline, limits, header checks
  - `src/proxy/body.rs` — bounded request-body buffering and streaming
  - `src/proxy/forward.rs` — upstream forwarding, hop-by-hop headers, XFF rewriting
  - `src/proxy/response.rs` — response buffering, response-phase inspection, error responses
  - `src/proxy/tls.rs` — TLS termination settings
- **HTTP/3 and WebSocket protocol defenses**:
  - `src/proxy/http3.rs`, `src/proxy/h3_limits.rs` — HTTP/3 / QUIC handling and bounds
  - `src/proxy/websocket.rs` — WebSocket upgrade validation and frame/message limits
- **Protocol hardening, host & client identity, query parsing**:
  - `src/hardening.rs` — protocol anomaly, smuggling, and normalization guards
  - `src/allowed_hosts.rs` — Host / `:authority` validation and allowlist
  - `src/client_ip.rs`, `src/cidr.rs` — trusted proxy headers (`X-Forwarded-For`, `X-Real-IP`, etc.)
  - `src/query.rs` — strict bounded query-string parsing
- **Decoding, normalization, and rule matching**:
  - `src/decoding.rs` — percent/URL/HTML/Unicode decoding, path normalization, multipart flattening
  - `src/request_view.rs` — borrowed request views exposed to rule evaluation
  - `src/rules/matcher.rs`, `src/rules/eval.rs` — rule matchers, evaluation order, actions
  - `src/config/mod.rs`, `src/config/watcher.rs` — YAML config schema, validation, compilation, hot reload
  - `src/yaml/` — in-tree YAML parser and serde deserializer
- **Format- and stack-specific structural guards**:
  - `src/form.rs` — multipart and URL-encoded form complexity/nesting/part limits
  - `src/upload.rs` — file-signature/polyglot inspection and bounded gzip/ZIP decompression
  - `src/php.rs` — opt-in scoped PHP lifecycle, upload-progress, and session-cookie checks
  - `src/graphql.rs` — bounded GraphQL complexity/depth/batching analysis
  - `src/saml.rs` — SAML base64/DEFLATE decoding and XML signature-wrapping checks
  - `src/jwt.rs` — JWT structural parsing and inspection helpers
  - `src/admin_access.rs` — built-in admin-panel presets (WordPress, Rails, Laravel, Tomcat/JBoss, Spring Actuator, etc.) and matrix-parameter stripping
- **DoS / behavioral / rate-limit / ban protection**:
  - `src/protection/mod.rs`, `src/protection/session.rs` — rate limits, connection caps, bans, behavioral/sequence signals
- **Integration test suites**:
  - `tests/proxy.rs` — primary end-to-end proxy, hardening, parser, upload, SAML, GraphQL, PHP, and rule integration tests
  - `tests/rules_update.rs` — rule-update validation and compatibility tests
  - `blackbox/requests/blocked.txt`, `blackbox/requests/allowed.txt`, `blackbox/requests/payloads/` — black-box attack and benign guard corpus

## 4. Compatibility checklist for schema-extending changes (Track 3)

Whenever a source change adds a new YAML rule key, match field, `in` target,
action, or phase:

1. Implement and test the construct in `src/config/mod.rs`, `src/rules/`, and
   `tests/proxy.rs` (inline/test configs only — not `rules.example.yaml`).
2. Update `scripts/check-rules-policy.py` (its canonical YAML allowlist regexes)
   and add tests in `scripts/test_check_rules_policy.py`.
3. Document the new construct in `docs/development.md` (and `AGENTS.md` if it
   changes high-level config schema semantics).
4. Verify `scripts/check-rules-compat.sh` passes against the current newest
   `v*` tag before finishing.
5. After the user cuts and signs a new release (`./scripts/release.sh X.Y.Z`
   and `./scripts/sign-release.sh vX.Y.Z`), add the dependent rules to
   `rules.example.yaml` / `dist/rules.yaml` in a follow-up update.
