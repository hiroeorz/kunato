use super::lure::Family;
use super::*;
use std::sync::atomic::Ordering;

const BASE: &str =
    "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\n";
const DECOYS: &str = "decoys:\n  enabled: true\n  sites:\n    - name: blog\n      origin: https://example.test\n      sink: /_decoy/api\n      presets: [dotenv]\n";

fn compiled() -> CompiledConfig {
    crate::config::parse(&format!("{BASE}{DECOYS}")).unwrap()
}

fn parts(path: &str) -> http::request::Parts {
    http::Request::builder()
        .uri(path)
        .header("host", "example.test")
        .body(())
        .unwrap()
        .into_parts()
        .0
}

#[test]
fn config_defaults_presets_overrides_and_diagnostics_are_bounded() {
    let config = compiled();
    assert_eq!(config.decoys.token_ttl.as_secs(), 7200);
    assert_eq!(config.decoys.on_reuse, ReuseAction::Mirage);
    assert_eq!(config.decoys.camouflage.mode, CamouflageMode::Origin);
    assert_eq!(
        config.decoys.camouflage.not_found.content_type,
        "text/html; charset=utf-8"
    );
    assert!(config.decoys.observation.body);
    assert!(config.decoys.mcp.enabled);
    assert!(config.decoys.shadow.enabled);
    assert_eq!(config.decoy_routes().len(), 20);
    let text = format!(
        "{BASE}{DECOYS}      paths:\n        - {{path: /.env, template: spring-env}}\n        - {{path: /.env.local, template: dotenv}}\n"
    );
    let config = crate::config::parse(&text).unwrap();
    assert_eq!(config.decoys.sites[0].traps["/.env"], Template::SpringEnv);
    assert_eq!(config.decoys.sites[0].traps.len(), 2);
    let omitted = crate::config::parse(BASE).unwrap();
    assert!(!omitted.decoys.enabled);
    let disabled = crate::config::parse(&format!("{BASE}decoys: {{enabled: false}}\n")).unwrap();
    assert!(!disabled.decoys.enabled);
    assert!(disabled.decoys.runtime.key().is_none());
}

#[test]
fn config_rejects_unsupported_ambiguous_and_unbounded_inputs() {
    let text = format!("{BASE}{DECOYS}");
    for invalid in [
        text.replace("enabled: true","enabled: true\n  ban: 1h"),
        text.replace("enabled: true","enabled: true\n  on_reuse: BAN"),
        text.replace("enabled: true","enabled: true\n  token_ttl: 59s"),
        text.replace("enabled: true","enabled: true\n  token_ttl: 25h"),
        text.replace("enabled: true","enabled: true\n  token_ttl: 1500ms"),
        text.replace("enabled: true","enabled: true\n  issuance: {burst: 0}"),
        text.replace("enabled: true","enabled: true\n  issuance: {per_source_per_minute: 121}"),
        text.replace("enabled: true","enabled: true\n  verification: {burst: 4097}"),
        text.replace("origin: https://example.test","origin: http://example.test"),
        text.replace("origin: https://example.test","origin: https://example.test/#fragment"),
        text.replace("origin: https://example.test","origin: https://deploy:secret@example.test"),
        text.replace("origin: https://example.test","origin: https://unlisted.example.test"),
        text.replace("sink: /_decoy/api","sink: /.env"),
        text.replace("sink: /_decoy/api","sink: /a/../api"),
        text.replace("sink: /_decoy/api","sink: /%61pi"),
        text.replace("sink: /_decoy/api","sink: /api?x=1"),
        text.replace("presets: [dotenv]","presets: [dotenv, dotenv]"),
        text.replace("presets: [dotenv]","presets: [unknown]"),
        text.replace("presets: [dotenv]","presets: [dotenv]\n      disabled_paths: [/.unknown]"),
        text.replace("presets: [dotenv]","presets: [dotenv]\n      disabled_paths: [/.env]"),
        text.replace("presets: [dotenv]","presets: [dotenv]\n      paths: [{path: /.x, template: dotenv}, {path: /.x, template: dotenv}]"),
        text.replace("presets: [dotenv]","presets: [dotenv]\n      paths: [{path: /.x, template: dotenv, extra: true}]"),
        format!("{BASE}decoys: {{enabled: true}}\n"),
    ] {assert!(crate::config::parse(&invalid).is_err(),"accepted: {invalid}");}
    let many=(0..17).map(|i|format!("    - name: s{i}\n      origin: https://example.test:{port}\n      sink: /sink\n      presets: [dotenv]\n",port=8000+i)).collect::<String>();
    assert!(
        crate::config::parse(&format!("{BASE}decoys:\n  enabled: true\n  sites:\n{many}")).is_err()
    );
}

#[test]
fn host_allowlisting_is_optional_and_checked_only_when_configured() {
    let base = BASE.replace("allowed_hosts: [example.test]\n", "");
    let config = crate::config::parse(&format!("{base}{DECOYS}")).unwrap();
    assert!(config.allowed_hosts.is_none());
    assert!(config.decoys.enabled);
    assert!(config.decoys.site(&parts("/.env").headers).is_some());
    for allowed in ["example.test", "example.test:443", "*.test"] {
        let text = format!("{base}allowed_hosts: ['{allowed}']\n{DECOYS}");
        assert!(crate::config::parse(&text).is_ok(), "rejected: {allowed}");
    }
    for allowed in ["other.test", "example.test:8443", "*.example.test"] {
        let text = format!("{base}allowed_hosts: ['{allowed}']\n{DECOYS}");
        assert!(crate::config::parse(&text).is_err(), "accepted: {allowed}");
    }
}

#[test]
fn origin_canonicalization_and_site_scope_match_only_valid_authorities() {
    let text = format!(
        "{BASE}{}",
        DECOYS.replace("https://example.test", "https://EXAMPLE.TEST.:443/")
    );
    let config = crate::config::parse(&text).unwrap();
    assert_eq!(config.decoys.sites[0].origin, "https://example.test");
    for host in [
        "example.test",
        "EXAMPLE.TEST.",
        "example.test:443",
        "example.test:8443",
    ] {
        let parts = http::Request::builder()
            .uri("/")
            .header("host", host)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(
            config.decoys.site(&parts.headers).is_some(),
            "portless site must match {host}"
        );
    }
    for host in ["sub.example.test", "example.test.evil"] {
        let parts = http::Request::builder()
            .uri("/")
            .header("host", host)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(config.decoys.site(&parts.headers).is_none());
    }
    // Explicit non-443 port site only matches its declared port and beats portless sites on that port.
    let multi = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  sites:\n    - name: apex\n      origin: https://example.test\n      sink: /_decoy/apex/list\n      presets: [dotenv]\n    - name: alt\n      origin: https://example.test:8443\n      sink: /_decoy/alt/list\n      presets: [dotenv]\n";
    let multi_cfg = crate::config::parse(multi).unwrap();
    let req_8443 = http::Request::builder()
        .uri("/")
        .header("host", "example.test:8443")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(
        multi_cfg.decoys.site(&req_8443.headers).unwrap().name,
        "alt"
    );
    let req_8080 = http::Request::builder()
        .uri("/")
        .header("host", "example.test:8080")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(
        multi_cfg.decoys.site(&req_8080.headers).unwrap().name,
        "apex"
    );
    // Validation hardening: reject root `/`, >16 aliases, `:443` alias dup, expose_root `/mcp` trap clash;
    // single-segment sink nests MCP under `<sink>/mcp` when expose_root is false.
    let single_seg = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  sites:\n    - name: s\n      origin: https://example.test\n      sink: /internal-api\n      presets: [dotenv]\n";
    let single_cfg = crate::config::parse(single_seg).unwrap();
    assert_eq!(single_cfg.decoys.sites[0].mcp, "/internal-api/mcp");

    let root_sink = format!("{BASE}{}", DECOYS.replace("sink: /_decoy/api", "sink: /"));
    assert!(crate::config::parse(&root_sink).is_err());

    let root_trap = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  sites:\n    - name: s\n      origin: https://example.test\n      sink: /_decoy/api\n      paths: [{path: /, template: notes}]\n";
    assert!(crate::config::parse(root_trap).is_err());

    let dup_443_alias = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  sites:\n    - name: s\n      origin: https://example.test\n      aliases: [example.test:443]\n      sink: /_decoy/api\n      presets: [dotenv]\n";
    assert!(crate::config::parse(dup_443_alias).is_err());

    let expose_root_clash = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  mcp: { enabled: true, expose_root: true }\n  sites:\n    - name: s\n      origin: https://example.test\n      sink: /_decoy/api\n      paths: [{path: /mcp, template: notes}]\n";
    assert!(crate::config::parse(expose_root_clash).is_err());

    let aliases_17: String = (0..17)
        .map(|i| format!("a{i}.example.test"))
        .collect::<Vec<_>>()
        .join(", ");
    let too_many_aliases = format!(
        "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test, \"*.example.test\"]\ndecoys:\n  enabled: true\n  sites:\n    - name: s\n      origin: https://example.test\n      aliases: [{aliases_17}]\n      sink: /_decoy/api\n      presets: [dotenv]\n"
    );
    assert!(crate::config::parse(&too_many_aliases).is_err());

    // Alias with portless allowed_hosts: ["sub.example.test:443"] accepted via :443 fallback.
    let alias_443_ok = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test:443, sub.example.test:443]\ndecoys:\n  enabled: true\n  sites:\n    - name: s\n      origin: https://example.test\n      aliases: [sub.example.test]\n      sink: /_decoy/api\n      presets: [dotenv]\n";
    assert!(crate::config::parse(alias_443_ok).is_ok());

    // ladder: false allows trap at derived export path and clears site.export.
    let no_ladder = "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [example.test]\ndecoys:\n  enabled: true\n  ladder: false\n  sites:\n    - name: s\n      origin: https://example.test\n      sink: /api/docs\n      paths: [{path: /api/export, template: notes}]\n";
    let no_ladder_cfg = crate::config::parse(no_ladder).unwrap();
    assert!(no_ladder_cfg.decoys.sites[0].export.is_empty());
}

#[tokio::test]
async fn entropy_or_tracking_failure_returns_local_fallback_without_minting() {
    let config = compiled();
    let metrics = Arc::new(Metrics::new());
    let protection = Arc::new(ProtectionState::new());
    let source = ClientSource::direct("127.0.0.1:12345".parse().unwrap());
    let budget = Arc::new(crate::proxy::server::InspectionBudget::new());
    let mut head = parts("/.env");
    let response = dispatch(
        &mut head,
        &config,
        source,
        metrics.clone(),
        protection.clone(),
        budget.reserve(65536),
    )
    .unwrap()
    .response;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    drop(head);
    protection.check_request(source.client_ip, &config.protection);
    config.decoys.runtime.fail_entropy(false);
    let mut head = parts("/.env");
    let response = dispatch(
        &mut head,
        &config,
        source,
        metrics.clone(),
        protection,
        budget.reserve(65536),
    )
    .unwrap()
    .response;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(metrics.decoys.issued.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.decoys.errors.load(Ordering::Relaxed), 1);
}

#[test]
fn first_enable_entropy_failure_retains_the_previous_snapshot() {
    let _stamps = crate::config::watcher::lock_test_stamps();
    let current = crate::config::parse(BASE).unwrap();
    current.decoys.runtime.fail_entropy(true);
    let snapshot = crate::snapshot::Snapshot::new(current);
    let metrics = Metrics::new();
    assert!(
        crate::config::watcher::apply(
            std::path::Path::new("decoy.yaml"),
            compiled(),
            &snapshot,
            &metrics,
            false
        )
        .is_none()
    );
    assert!(!snapshot.load().decoys.enabled);
    assert_eq!(metrics.reload_failure.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.reload_success.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn scanner_honors_encoding_candidate_byte_and_expiry_limits() {
    let config = compiled();
    let metrics = Arc::new(Metrics::new());
    let protection = Arc::new(ProtectionState::new());
    let site = &config.decoys.sites[0];
    let source = ClientSource::direct("127.0.0.1:12345".parse().unwrap());
    let token = config
        .decoys
        .runtime
        .mint(&site.token_prefix, site.id, 60)
        .unwrap();
    let new = || {
        Observation::new(
            &config.decoys,
            0,
            source,
            source.client_ip,
            metrics.clone(),
            protection.clone(),
            None,
        )
    };
    let encoded_prefix = site
        .token_prefix
        .bytes()
        .map(|byte| format!("%{byte:02x}"))
        .collect::<String>();
    let encoded = token.replacen(&site.token_prefix, &encoded_prefix, 1);
    let observation = new();
    observation.head(&parts(&format!("/public?token={encoded}")));
    drop(observation);
    assert_eq!(metrics.decoys.reuse[1].load(Ordering::Relaxed), 1);
    let mut head = parts("/public");
    head.headers.insert(
        "content-type",
        http::HeaderValue::from_static("application/json"),
    );
    let first_char = site.token_prefix.as_bytes()[0];
    let json_escaped = format!("\\u00{first_char:02x}{}", &token[1..]);
    let observation = new();
    observation.body(
        format!("{{\"value\":\"{json_escaped}\"}}").as_bytes(),
        &head.headers,
        true,
        false,
    );
    drop(observation);
    assert_eq!(metrics.decoys.reuse[1].load(Ordering::Relaxed), 2);
    let observation = new();
    observation.body(token.as_bytes(), &head.headers, false, false);
    drop(observation);
    assert_eq!(metrics.decoys.incomplete[3].load(Ordering::Relaxed), 1);
    let observation = new();
    observation.body(
        format!("{}{token}", " ".repeat(8192)).as_bytes(),
        &head.headers,
        true,
        false,
    );
    drop(observation);
    assert_eq!(metrics.decoys.reuse[1].load(Ordering::Relaxed), 2);
    assert_eq!(metrics.decoys.incomplete[2].load(Ordering::Relaxed), 1);
    let observation = new();
    observation.head(&parts(&format!("/{}", "x".repeat(40000))));
    drop(observation);
    assert!(metrics.decoys.incomplete[0].load(Ordering::Relaxed) > 0);
    let tokens = (0..17)
        .map(|_| {
            config
                .decoys
                .runtime
                .mint(&site.token_prefix, site.id, 60)
                .unwrap()
        })
        .collect::<Vec<_>>()
        .join("-");
    let observation = new();
    observation.head(&parts(&format!("/?{tokens}")));
    drop(observation);
    assert_eq!(metrics.decoys.incomplete[1].load(Ordering::Relaxed), 1);
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let observation = new();
    observation.head(&parts(&format!("/?{token}")));
    drop(observation);
    assert_eq!(metrics.decoys.reuse[1].load(Ordering::Relaxed), 3);
    assert!(metrics.decoys.invalid[2].load(Ordering::Relaxed) > 0);
}

#[test]
fn redactor_covers_raw_once_twice_encoded_and_partial_token_markers() {
    let custom_masked = format!("/acme_{}", "Ab3Cd9Ef0Gh1Ij2Kl3Mn4Op5Qr6St7Uv8Wx9Yz0Ab1C");
    let custom_encoded = custom_masked.replace("acme_", "%61%63%6d%65%5f");
    let custom_twice = custom_encoded.replace('%', "%25");
    for path in [
        "/kdt1.value",
        "/%6bdt1%2evalue",
        "/%256bdt1%252evalue",
        "/kdt1",
        "/eyJhbGciOiJIUzI1NiJ9.payload.signature",
        "/%65yJhbGciOiJIUzI1NiJ9",
        "/%2565yJhbGciOiJIUzI1NiJ9",
        "/sk_live_short",
        "/%73%6b%5f%6c%69%76%65%5fshort",
        "/%2573%256b%255f%256c%2569%2576%2565%255fshort",
        custom_masked.as_str(),
        custom_encoded.as_str(),
        custom_twice.as_str(),
    ] {
        assert_eq!(log_path(path), "[redacted]", "not redacted: {path}");
    }
    for benign in [
        "/public",
        "/posts/my-very-long-article-title-about-rust-and-home-server-security",
        "/items/550e8400-e29b-41d4-a716-446655440000",
        "/assets/app-0123456789abcdef0123456789abcdef.js",
    ] {
        assert_eq!(log_path(benign), benign, "false redaction: {benign}");
    }
    assert_eq!(log_path(&format!("/{}", "x".repeat(32769))), "[redacted]");
}

#[test]
fn config_enforces_global_route_and_duplicate_site_bounds() {
    let sites=(0..5).map(|index|{
        let paths=(0..if index==4 {1}else{32}).map(|path|format!("        - {{path: /p{path}, template: dotenv}}\n")).collect::<String>();
        format!("    - name: s{index}\n      origin: https://example.test:{port}\n      sink: /sink\n      paths:\n{paths}",port=8000+index)
    }).collect::<String>();
    let error = crate::config::parse(&format!(
        "{BASE}decoys:\n  enabled: true\n  sites:\n{sites}"
    ))
    .unwrap_err()
    .to_string();
    assert!(error.contains("128 traps"), "{error}");
    let duplicate = format!(
        "{BASE}{DECOYS}    - name: second\n      origin: https://EXAMPLE.TEST:443\n      sink: /other\n      presets: [dotenv]\n"
    );
    assert!(
        crate::config::parse(&duplicate)
            .unwrap_err()
            .to_string()
            .contains("duplicate site origin")
    );
}

#[tokio::test(start_paused = true)]
async fn shorter_ttl_does_not_revoke_existing_signed_expiries() {
    let mut prior = compiled();
    let site = prior.decoys.sites[0].id;
    let prefix = prior.decoys.sites[0].token_prefix.clone();
    let old = prior.decoys.runtime.mint(&prefix, site, 1800).unwrap();
    let mut next = compiled();
    next.decoys.token_ttl = std::time::Duration::from_secs(60);
    next.decoys.adopt_runtime(&prior.decoys, true).unwrap();
    let short = next.decoys.runtime.mint(&prefix, site, 60).unwrap();
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    let key = next.decoys.runtime.key().unwrap();
    assert_eq!(
        key.verify(
            &token::Parsed::parse(old.as_bytes(), prefix.as_bytes()).unwrap(),
            site,
            next.decoys.runtime.elapsed()
        ),
        Ok(61)
    );
    assert_eq!(
        key.verify(
            &token::Parsed::parse(short.as_bytes(), prefix.as_bytes()).unwrap(),
            site,
            next.decoys.runtime.elapsed()
        ),
        Err(token::Invalid::Expired)
    );
    prior.decoys.enabled = false;
    prior.decoys.adopt_runtime(&next.decoys, true).unwrap();
    next.decoys.adopt_runtime(&prior.decoys, true).unwrap();
    assert!(Arc::ptr_eq(&next.decoys.runtime, &prior.decoys.runtime));
}

#[test]
fn scratch_exhaustion_is_visible_without_owning_ordinary_routes() {
    let config = compiled();
    let metrics = Arc::new(Metrics::new());
    let protection = Arc::new(ProtectionState::new());
    let source = ClientSource::direct("127.0.0.1:12345".parse().unwrap());
    assert!(
        dispatch(
            &mut parts("/public"),
            &config,
            source,
            metrics.clone(),
            protection.clone(),
            None
        )
        .is_none()
    );
    assert_eq!(
        dispatch(
            &mut parts("/.env"),
            &config,
            source,
            metrics.clone(),
            protection,
            None
        )
        .unwrap()
        .response
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(metrics.decoys.incomplete[6].load(Ordering::Relaxed), 2);
    assert_eq!(metrics.decoys.limited[4].load(Ordering::Relaxed), 1);
    let rendered = metrics.render(0);
    assert!(rendered.contains("kunato_decoy_limited_total{reason=\"inspection\"} 1"));
    assert!(!rendered.contains("example.test"));
}

#[test]
fn mandatory_body_budget_can_reclaim_optional_decoy_scratch() {
    let config = compiled();
    let metrics = Arc::new(Metrics::new());
    let protection = Arc::new(ProtectionState::new());
    let source = ClientSource::direct("127.0.0.1:12345".parse().unwrap());
    let budget = Arc::new(crate::proxy::server::InspectionBudget::new());
    let scratch = budget.reserve(65536).unwrap();
    let observation = Observation::new(
        &config.decoys,
        0,
        source,
        source.client_ip,
        metrics.clone(),
        protection,
        Some(scratch),
    );
    let mut body = budget.reserve(65536).unwrap();
    body.attach_decoy(observation.reclaimer());
    let occupied = budget
        .reserve(256 * 1024 * 1024 - 2 * 65536 - 32768)
        .unwrap();
    assert!(body.grow(65536));
    drop(observation);
    assert_eq!(metrics.decoys.incomplete[6].load(Ordering::Relaxed), 1);
    drop(occupied);
    drop(body);
    assert!(budget.reserve(256 * 1024 * 1024).is_some());
}

#[test]
fn scatter_configuration_compiles_and_resolves_a_default_site() {
    let text = format!(
        "{BASE}{DECOYS}  default_site: blog\n  families: [env, vcs]\n  ghost: {{upstream_404: true, rule_404: true}}\n  discovery: {{robots: true, sitemap: true, security_txt: true}}\n  ladder: true\n"
    );
    let config = crate::config::parse(&text).unwrap();
    assert_eq!(config.decoys.families, vec![Family::Env, Family::Vcs]);
    assert!(config.decoys.ghost.upstream_404);
    assert!(config.decoys.ghost.rule_404);
    assert!(config.decoys.discovery.robots);
    assert!(config.decoys.ladder);
    let site = &config.decoys.sites[0];
    assert_eq!(site.docs, "/_decoy/docs");
    assert_eq!(site.export, "/_decoy/export");
    assert!(site.beacon.starts_with("/uploads/tmp/"));
    assert_eq!(
        config
            .decoys
            .resolve(&parts("/").headers)
            .map(|(_, fallback)| fallback),
        Some(false)
    );
    let mut headers = http::HeaderMap::new();
    headers.insert("host", http::HeaderValue::from_static("203.0.113.10"));
    assert_eq!(
        config
            .decoys
            .resolve(&headers)
            .map(|(site, fallback)| (site.name.as_str(), fallback)),
        Some(("blog", true))
    );
    assert!(
        config
            .decoy_routes()
            .iter()
            .any(|route| route.contains("family=env"))
    );
    assert!(
        config
            .decoy_routes()
            .iter()
            .any(|route| route.contains("template=api-docs"))
    );
    assert!(
        config
            .decoy_summary()
            .is_some_and(|summary| summary.contains("default_site=blog"))
    );
}

#[test]
fn scatter_configuration_rejects_invalid_fallbacks_and_aliases() {
    for invalid in [
        format!("{BASE}{DECOYS}  default_site: missing\n"),
        format!(
            "{BASE}{DECOYS}  families: [env, env, env, env, env, env, env, env, env, env, env, env, env, env, env, env, env]\n"
        ),
        format!("{BASE}{DECOYS}      aliases: [example.test]\n"),
        format!("{BASE}{DECOYS}      aliases: [unlisted.example.test]\n"),
        format!("{BASE}{DECOYS}      aliases: ['bad host']\n"),
        format!("{BASE}{DECOYS}  ghost: {{unknown: true}}\n"),
        format!("{BASE}{DECOYS}  discovery: {{robots: true, unknown: true}}\n"),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }
}

#[test]
fn metrics_expose_scatter_mirage_and_last_used_gauges() {
    let mut out = String::new();
    crate::metrics::Metrics::default().decoys.render(&mut out);
    assert!(out.contains("kunato_decoy_scatter_total{kind=\"family\"}"));
    assert!(out.contains("kunato_decoy_mirage_total{route=\"sink\"}"));
    assert!(out.contains("kunato_decoy_mirage_total{route=\"export\"}"));
    assert!(out.contains("kunato_decoy_phantom_total{kind=\"jwt-probe\"}"));
    assert!(out.contains("kunato_decoy_phantom_total{kind=\"jwt-grant\"}"));
    assert!(out.contains("kunato_decoy_phantom_total{kind=\"sqli-union\"}"));
    assert!(out.contains("kunato_decoy_phantom_total{kind=\"ssti-sandbox\"}"));
    assert!(out.contains("kunato_decoy_phantom_total{kind=\"idor-read\"}"));
    assert!(out.contains("kunato_decoy_last_issued_timestamp_seconds"));
    assert!(out.contains("kunato_decoy_last_reuse_timestamp_seconds"));
}

#[test]
fn phantom_configuration_validates_oracles_summary_and_block_warning() {
    let omitted = compiled();
    assert!(omitted.decoys.phantom.enabled);
    assert!(
        omitted
            .decoy_summary()
            .is_some_and(|summary| summary.contains("phantom=jwt,sqli,ssti,idor"))
    );

    let disabled =
        crate::config::parse(&format!("{BASE}{DECOYS}  phantom: {{ enabled: false }}\n")).unwrap();
    assert!(!disabled.decoys.phantom.enabled);
    assert!(
        disabled
            .decoy_summary()
            .is_some_and(|summary| summary.contains("phantom=off"))
    );

    let enabled = crate::config::parse(&format!(
        "{BASE}{DECOYS}  on_reuse: MIRAGE\n  phantom: {{ enabled: true }}\n"
    ))
    .unwrap();
    assert!(enabled.decoys.phantom.enabled);
    assert!(enabled.decoys.phantom.jwt);
    assert!(enabled.decoys.phantom.sqli);
    assert!(enabled.decoys.phantom.ssti);
    assert!(enabled.decoys.phantom.idor);
    assert!(
        enabled
            .decoy_summary()
            .is_some_and(|summary| summary.contains("phantom=jwt,sqli,ssti,idor"))
    );
    assert!(enabled.decoy_warnings().is_empty());

    let blocked = crate::config::parse(&format!(
        "{BASE}{DECOYS}  on_reuse: BLOCK\n  phantom: {{ enabled: true, sqli: false }}\n"
    ))
    .unwrap();
    assert!(
        blocked
            .decoy_summary()
            .is_some_and(|summary| summary.contains("phantom=jwt,ssti,idor"))
    );
    assert!(
        blocked
            .decoy_warnings()
            .iter()
            .any(|warning| warning.contains("phantom query oracles"))
    );

    for invalid in [
        format!(
            "{BASE}{DECOYS}  phantom: {{ enabled: true, jwt: false, sqli: false, ssti: false, idor: false }}\n"
        ),
        format!("{BASE}{DECOYS}  phantom: {{ enabled: true, unknown: true }}\n"),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }
}

#[test]
fn stealth_configuration_validates_mirage_prefixes_and_camouflage() {
    let text = format!(
        "{BASE}{DECOYS}      token_prefix: acme_prod_\n  on_reuse: MIRAGE\n  camouflage:\n    mode: origin\n"
    );
    let config = crate::config::parse(&text).unwrap();
    assert_eq!(config.decoys.on_reuse, ReuseAction::Mirage);
    assert_eq!(config.decoys.camouflage.mode, CamouflageMode::Origin);
    assert_eq!(
        config.decoys.camouflage.not_found.content_type,
        "text/html; charset=utf-8"
    );
    assert_eq!(config.decoys.sites[0].token_prefix, "acme_prod_");
    assert!(
        config.decoys.sites[0]
            .backstory
            .fallback_token
            .starts_with("acme_prod_")
    );

    let custom = format!(
        "{BASE}{DECOYS}  camouflage:\n    mode: origin\n    not_found:\n      style: custom\n      content_type: 'text/html; charset=utf-8'\n      body: '<h1>Missing</h1>'\n"
    );
    let config = crate::config::parse(&custom).unwrap();
    assert_eq!(config.decoys.camouflage.not_found.body, "<h1>Missing</h1>");

    let huge = "a".repeat(4097);
    for invalid in [
        format!("{BASE}{DECOYS}  on_occurrence: MIRAGE\n"),
        format!("{BASE}{DECOYS}      token_prefix: ab_\n"),
        format!("{BASE}{DECOYS}      token_prefix: abcdefghijklmnop_\n"),
        format!("{BASE}{DECOYS}      token_prefix: SK_LIVE_\n"),
        format!("{BASE}{DECOYS}      token_prefix: sk_live\n"),
        format!("{BASE}{DECOYS}      token_prefix: 1234_\n"),
        format!("{BASE}{DECOYS}      token_prefix: eyj_prod_\n"),
        format!("{BASE}{DECOYS}      token_prefix: my_kdt1_\n"),
        format!(
            "{BASE}{DECOYS}  camouflage: {{mode: origin, not_found: {{style: plain, body: x}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  camouflage: {{mode: origin, not_found: {{style: custom, content_type: 'text/plain'}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  camouflage: {{mode: origin, not_found: {{style: custom, content_type: 'application/octet-stream', body: x}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  camouflage: {{mode: origin, not_found: {{style: custom, content_type: 'text/plain', body: '{huge}'}}}}\n"
        ),
        format!("{BASE}{DECOYS}  camouflage: {{unknown: true}}\n"),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }
}

#[tokio::test]
async fn head_and_get_lures_match_etag_and_length_in_origin_camouflage() {
    let text = format!("{BASE}{DECOYS}  camouflage: {{mode: origin}}\n");
    let config = crate::config::parse(&text).unwrap();
    let metrics = Arc::new(Metrics::new());
    let protection = Arc::new(ProtectionState::new());
    let source = ClientSource::direct("203.0.113.55:12345".parse().unwrap());
    protection.check_request(source.client_ip, &config.protection);
    let budget = Arc::new(crate::proxy::server::InspectionBudget::new());

    let mut head_parts = http::Request::builder()
        .method(Method::HEAD)
        .uri("/.env")
        .header("host", "example.test")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let head_resp = dispatch(
        &mut head_parts,
        &config,
        source,
        metrics.clone(),
        protection.clone(),
        budget.reserve(65536),
    )
    .unwrap()
    .response;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(metrics.decoys.issued.load(Ordering::Relaxed), 0);

    let mut get_parts = parts("/.env");
    let get_resp = dispatch(
        &mut get_parts,
        &config,
        source,
        metrics.clone(),
        protection,
        budget.reserve(65536),
    )
    .unwrap()
    .response;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(metrics.decoys.issued.load(Ordering::Relaxed), 1);
    assert_eq!(
        head_resp.headers().get("content-length"),
        get_resp.headers().get("content-length")
    );
    assert_eq!(
        head_resp.headers().get("etag"),
        get_resp.headers().get("etag")
    );
    assert!(get_resp.headers().get("etag").is_some());
    assert!(get_resp.headers().get("last-modified").is_some());
    assert_eq!(
        get_resp.headers().get("cache-control").unwrap(),
        "private, no-cache"
    );
    assert!(get_resp.headers().get("x-robots-tag").is_none());
    assert!(get_resp.headers().get("referrer-policy").is_none());
}

#[test]
fn disabled_preset_paths_are_not_reowned_by_a_family() {
    let decoys = "decoys:\n  enabled: true\n  families: [env]\n  sites:\n    - name: blog\n      origin: https://example.test\n      sink: /_decoy/api\n      presets: [dotenv, git-config]\n      disabled_paths: [/.env]\n";
    let config = crate::config::parse(&format!("{BASE}{decoys}")).unwrap();
    let site = &config.decoys.sites[0];
    assert!(!site.traps.contains_key("/.env"));
    assert!(site.disabled_paths.contains("/.env"));
    assert!(site.traps.contains_key("/.git/config"));
}

#[test]
fn trail_configuration_is_default_on_bounded_and_collision_checked() {
    let config = compiled();
    assert!(config.decoys.trail.enabled);
    assert_eq!(config.decoys.sites[0].trail, "/_decoy/restore");

    let disabled =
        crate::config::parse(&format!("{BASE}{DECOYS}  trail: {{enabled: false}}\n")).unwrap();
    assert!(!disabled.decoys.trail.enabled);
    assert!(disabled.decoys.sites[0].trail.is_empty());

    let enabled = crate::config::parse(&format!(
        "{BASE}{DECOYS}  trail:\n    enabled: true\n    landing: 12\n"
    ))
    .unwrap();
    assert!(enabled.decoys.trail.enabled);
    assert_eq!(enabled.decoys.trail.landing, 12);
    assert_eq!(enabled.decoys.sites[0].trail, "/_decoy/restore");

    for invalid in [
        format!("{BASE}{DECOYS}  trail: {{enabled: true, landing: 3}}\n"),
        format!("{BASE}{DECOYS}  trail: {{enabled: true, landing: 121}}\n"),
        format!("{BASE}{DECOYS}  trail: {{enabled: true, unknown: 1}}\n"),
        format!(
            "{BASE}decoys:\n  enabled: true\n  trail: {{enabled: true, landing: 40}}\n  sites:\n    - name: blog\n      origin: https://example.test\n      sink: /_decoy/api\n      presets: [dotenv]\n      paths:\n        - path: /_decoy/restore/x\n          template: notes\n"
        ),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }
}

#[test]
fn coupling_configuration_defaults_on_validates_bounds_and_emits_warnings() {
    let default_cfg = compiled();
    assert!(default_cfg.decoys.coupling.enabled);
    assert!(
        default_cfg
            .decoy_summary()
            .unwrap()
            .contains("coupling=gravity(2rps/4),sequence(w=4)")
    );

    let disabled =
        crate::config::parse(&format!("{BASE}{DECOYS}  coupling: {{enabled: false}}\n")).unwrap();
    assert!(!disabled.decoys.coupling.enabled);
    assert_eq!(disabled.decoys.coupling.summary(), "off");
    assert!(disabled.decoy_summary().unwrap().contains("coupling=off"));

    let enabled = crate::config::parse(&format!(
        "{BASE}{DECOYS}  coupling:\n    enabled: true\n    engagement_ttl: 10m\n    gravity: {{enabled: true, requests_per_second: 1.5, burst: 3, exempt_static: true}}\n    sequence: {{enabled: true, weight: 5}}\n    lock_admin_access: {{enabled: true, scope: global, ttl: 20m}}\n"
    ))
    .unwrap();
    assert!(enabled.decoys.coupling.enabled);
    assert_eq!(enabled.decoys.coupling.engagement_ttl.as_secs(), 600);
    assert_eq!(enabled.decoys.coupling.gravity.requests_per_second, 1.5);
    assert_eq!(enabled.decoys.coupling.gravity.burst, 3.0);
    assert_eq!(enabled.decoys.coupling.sequence.weight, 5.0);
    assert!(enabled.decoys.coupling.lock_admin_access.enabled);
    assert_eq!(
        enabled.decoys.coupling.lock_admin_access.scope,
        config::AdminLockScope::Global
    );
    assert_eq!(
        enabled.decoys.coupling.lock_admin_access.ttl.as_secs(),
        1200
    );
    // admin_access is enabled by default, so this configuration must not warn
    // about a disabled gate.
    let warnings = enabled.decoy_warnings().join("\n");
    assert!(!warnings.contains("admin_access is disabled"));

    // Warning for disabled sequence when explicitly turned off.
    let seq_warn = crate::config::parse(&format!(
        "{BASE}protection: {{behavior: {{sequence: {{enabled: false}}}}}}\n{DECOYS}  coupling: {{enabled: true}}\n"
    ))
    .unwrap();
    assert!(
        seq_warn
            .decoy_warnings()
            .iter()
            .any(|w| w.contains("protection.behavior.sequence is disabled"))
    );

    // Warning for global lock without allowlist or admin listener when admin_access IS enabled.
    let global_warn = crate::config::parse(&format!(
        "{BASE}admin: {{enabled: false}}\nadmin_access: {{enabled: true}}\n{DECOYS}  coupling:\n    enabled: true\n    sequence: {{enabled: false}}\n    lock_admin_access: {{enabled: true, scope: global}}\n"
    ))
    .unwrap();
    assert!(
        global_warn
            .decoy_warnings()
            .iter()
            .any(|w| w.contains("scope=global without protection.allowlist"))
    );

    for invalid in [
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{enabled: false}}, sequence: {{enabled: false}}, lock_admin_access: {{enabled: false}}, oracle_degradation: {{enabled: false}}}}\n"
        ),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, engagement_ttl: 59s}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, engagement_ttl: 25h}}\n"),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{requests_per_second: 0.05}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{requests_per_second: 101}}}}\n"
        ),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{burst: 0.5}}}}\n"),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{confirmed_requests_per_second: 5.0}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{confirmed_burst: 10.0}}}}\n"
        ),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{mutation_cost: 0.5}}}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{block_penalty: 11.0}}}}\n"),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{tarpit_max_delay: 11s}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{tarpit_min_delay: 2s, tarpit_max_delay: 1s}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{tarpit_grace_requests: 21}}}}\n"
        ),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, gravity: {{tarpit_max_concurrent: 1025}}}}\n"
        ),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, sequence: {{weight: 0.1}}}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, sequence: {{weight: 13}}}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, sequence: {{fast_ban_blocks: 0}}}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, lock_admin_access: {{ttl: 59s}}}}\n"),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, lock_admin_access: {{ttl: 5h}}}}\n"),
        format!(
            "{BASE}{DECOYS}  coupling: {{enabled: true, oracle_degradation: {{min_blocks: 0}}}}\n"
        ),
        format!("{BASE}{DECOYS}  coupling: {{enabled: true, unknown: true}}\n"),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }

    // Metrics exposition renders all 9 coupling labels cleanly.
    let metrics = crate::metrics::Metrics::new();
    let mut rendered = String::new();
    metrics.decoys.render(&mut rendered);
    for action in [
        "engaged",
        "gravity-throttled",
        "gravity-detected",
        "sequence-scored",
        "admin-locked",
        "admin-detected",
        "fast-banned",
        "fast-ban-detected",
        "oracle-degraded",
    ] {
        assert!(
            rendered.contains(&format!(
                "kunato_decoy_coupling_total{{action=\"{action}\"}} 0"
            )),
            "missing coupling metric label: {action}"
        );
    }
}

#[test]
fn steering_configuration_defaults_on_validates_bounds_and_emits_warnings() {
    let default_cfg = compiled();
    assert!(default_cfg.decoys.steering.enabled);
    assert!(
        default_cfg
            .decoy_summary()
            .unwrap()
            .contains("steering=auto(b=3,retention,deflect,cot,milestones,deter)")
    );
    assert_eq!(
        default_cfg.decoys.steering.posture,
        config::SteeringPosture::Retention
    );

    let disabled =
        crate::config::parse(&format!("{BASE}{DECOYS}  steering: {{enabled: false}}\n")).unwrap();
    assert!(!disabled.decoys.steering.enabled);
    assert_eq!(disabled.decoys.steering.summary(), "off");
    assert!(disabled.decoy_summary().unwrap().contains("steering=off"));

    let enabled = crate::config::parse(&format!(
        "{BASE}{DECOYS}  trail: {{enabled: true, landing: 20}}\n  steering:\n    enabled: true\n    world: ci-release\n    posture: deterrence\n    branching: 4\n    surface_deflection: true\n    high_cot_artifacts: true\n    milestones: true\n    deterrence: true\n"
    ))
    .unwrap();
    assert!(enabled.decoys.steering.enabled);
    assert_eq!(
        enabled.decoys.steering.world,
        config::SteeringWorld::CiRelease
    );
    assert_eq!(
        enabled.decoys.steering.posture,
        config::SteeringPosture::Deterrence
    );
    assert_eq!(enabled.decoys.steering.branching, 4);
    assert_eq!(enabled.decoys.sites[0].world, config::World::CiRelease);
    assert!(enabled.decoy_warnings().is_empty());
    assert!(
        enabled
            .decoy_summary()
            .unwrap()
            .contains("steering=ci-release(b=4,deterrence,deflect,cot,milestones,deter)")
    );

    // Non-fatal warning when trail-dependent steering features are enabled while trail is off.
    let trail_off = crate::config::parse(&format!(
        "{BASE}{DECOYS}  trail: {{enabled: false}}\n  steering: {{enabled: true}}\n"
    ))
    .unwrap();
    assert!(
        trail_off
            .decoy_warnings()
            .iter()
            .any(|w| w.contains("decoys.trail.enabled is false"))
    );

    // Surface deflection alone without trail emits zero warnings.
    let deflect_only = crate::config::parse(&format!(
        "{BASE}{DECOYS}  steering: {{enabled: true, surface_deflection: true, high_cot_artifacts: false, milestones: false, deterrence: false}}\n"
    ))
    .unwrap();
    assert!(deflect_only.decoy_warnings().is_empty());

    for invalid in [
        format!("{BASE}{DECOYS}  steering: {{enabled: true, branching: 1}}\n"),
        format!("{BASE}{DECOYS}  steering: {{enabled: true, branching: 5}}\n"),
        format!("{BASE}{DECOYS}  steering: {{enabled: false, branching: 9}}\n"),
        format!("{BASE}{DECOYS}  steering: {{enabled: true, world: unknown-world}}\n"),
        format!("{BASE}{DECOYS}  steering: {{enabled: true, posture: unknown-posture}}\n"),
        format!(
            "{BASE}{DECOYS}  steering: {{enabled: true, surface_deflection: false, high_cot_artifacts: false, milestones: false, deterrence: false}}\n"
        ),
        format!("{BASE}{DECOYS}  steering: {{enabled: true, extra: true}}\n"),
    ] {
        assert!(
            crate::config::parse(&invalid).is_err(),
            "accepted: {invalid}"
        );
    }

    // Metrics exposition renders all 5 steering labels cleanly.
    let metrics = crate::metrics::Metrics::new();
    let mut rendered = String::new();
    metrics.decoys.render(&mut rendered);
    for kind in [
        "milestone-1",
        "milestone-2",
        "milestone-3",
        "artifact",
        "deterrence",
    ] {
        assert!(
            rendered.contains(&format!("kunato_decoy_steering_total{{kind=\"{kind}\"}} 0")),
            "missing steering metric label: {kind}"
        );
    }
    for retention_metric in [
        "kunato_decoy_dwell_milliseconds_total 0",
        "kunato_decoy_paced_turns_total 0",
        "kunato_decoy_rewards_unlocked_total 0",
        "kunato_decoy_shadow_total{stage=\"verify\"} 0",
        "kunato_decoy_challenge_total{kind=\"stage-1\"} 0",
        "kunato_decoy_challenge_total{kind=\"stage-2\"} 0",
        "kunato_decoy_challenge_total{kind=\"stage-3-drift\"} 0",
        "kunato_decoy_challenge_total{kind=\"cheat-override\"} 0",
        "kunato_decoy_challenge_total{kind=\"cheat-sqli\"} 0",
        "kunato_decoy_challenge_total{kind=\"cheat-ssti\"} 0",
        "kunato_decoy_challenge_total{kind=\"cheat-jwt\"} 0",
    ] {
        assert!(
            rendered.contains(retention_metric),
            "missing retention metric: {retention_metric}"
        );
    }
}

#[test]
fn phase6_mcp_and_shadow_config_warnings_metrics_and_redaction() {
    let base = compiled();
    assert!(base.decoys.mcp.enabled);
    assert!(base.decoys.mcp.discovery);
    assert!(base.decoys.mcp.ghost_root);
    assert!(!base.decoys.mcp.expose_root);
    assert!(base.decoys.shadow.enabled);
    assert!(base.decoys.shadow.require_cors_immune);
    assert!(base.decoys.shadow.intercept_open_admin);
    let summary = base.decoy_summary().expect("summary");
    assert!(
        summary.contains("mcp=owned(discovery,ghost-root)"),
        "{summary}"
    );
    assert!(
        summary.contains("shadow=cors-immune,intercept-open,console,sql"),
        "{summary}"
    );

    // Shadow warnings when coupling or admin_access is disabled.
    let shadow_no_coupling = crate::config::parse(&format!(
        "{BASE}{DECOYS}  coupling: {{enabled: false}}\n  shadow: {{enabled: true}}\n"
    ))
    .unwrap();
    assert!(
        shadow_no_coupling
            .decoy_warnings()
            .iter()
            .any(|w| w.contains("decoys.coupling is disabled"))
    );
    let shadow_no_admin = crate::config::parse(&format!(
        "{BASE}admin_access: {{enabled: false}}\n{DECOYS}  shadow: {{enabled: true}}\n"
    ))
    .unwrap();
    assert!(
        shadow_no_admin
            .decoy_warnings()
            .iter()
            .any(|w| w.contains("admin_access is disabled"))
    );
    let shadow_off =
        crate::config::parse(&format!("{BASE}{DECOYS}  shadow: {{enabled: false}}\n")).unwrap();
    assert!(!shadow_off.decoys.shadow.enabled);
    assert_eq!(shadow_off.decoy_routes().len(), 19);
    assert!(
        base.decoy_routes()
            .iter()
            .any(|line| line.contains("template=mirage-mcp"))
    );
    assert!(
        base.decoy_routes()
            .iter()
            .any(|line| line.contains("template=shadow-reality"))
    );
    assert_eq!(base.decoy_routes().len(), 20);

    // Log path redactor hides shadow tokens and MCP session identifiers.
    assert_eq!(log_path("/path?st=ksh1_abcdef0123456789"), "[redacted]");
    assert_eq!(log_path("/mcp/mcp_abcdef0123456789"), "[redacted]");
    assert_eq!(log_path("/normal/path"), "/normal/path");

    // Prometheus metrics expose all MCP and Shadow labels.
    let metrics = crate::metrics::Metrics::new();
    let mut rendered = String::new();
    metrics.decoys.render(&mut rendered);
    for kind in [
        "discovery",
        "initialize",
        "tools-list",
        "resources",
        "tool-call",
        "tool-exploit",
    ] {
        assert!(
            rendered.contains(&format!("kunato_decoy_mcp_total{{kind=\"{kind}\"}} 0")),
            "missing mcp metric label: {kind}"
        );
    }
    for stage in ["capture", "login", "mfa", "dashboard", "console", "sql"] {
        assert!(
            rendered.contains(&format!("kunato_decoy_shadow_total{{stage=\"{stage}\"}} 0")),
            "missing shadow metric label: {stage}"
        );
    }
}

#[test]
fn node_env_preset_and_spa_templates_parse_and_validate() {
    let yaml = format!(
        "{BASE}decoys:
  enabled: true
  sites:
    - name: app
      origin: https://example.test
      sink: /_decoy/api
      presets: [node-env]
      paths:
        - {{path: /logs/app.log, template: error-log}}
        - {{path: /.well-known/openid-configuration, template: oidc-discovery}}
        - {{path: /.well-known/jwks.json, template: jwks}}
        - {{path: /assets/bundle.js.map, template: source-map}}
        - {{path: /.npmrc-alt, template: npmrc}}
"
    );
    let config = crate::config::parse(&yaml).expect("node-env and SPA templates must compile");
    let site = &config.decoys.sites[0];
    assert_eq!(site.traps.get("/.env.local"), Some(&Template::Dotenv));
    assert_eq!(site.traps.get("/.npmrc"), Some(&Template::Npmrc));
    assert_eq!(site.traps.get("/logs/app.log"), Some(&Template::ErrorLog));
    assert_eq!(
        site.traps.get("/.well-known/openid-configuration"),
        Some(&Template::OidcDiscovery)
    );
    assert_eq!(
        site.traps.get("/.well-known/jwks.json"),
        Some(&Template::Jwks)
    );
    assert_eq!(
        site.traps.get("/assets/bundle.js.map"),
        Some(&Template::SourceMap)
    );
    assert_eq!(site.traps.get("/.npmrc-alt"), Some(&Template::Npmrc));
}
