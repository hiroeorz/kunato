use super::*;
use std::sync::atomic::AtomicUsize;

const HOST: &str = "blog.example.test";
const SINK: &str = "/_decoy/api/v1/storage/list";

fn decoy_config(upstream: SocketAddr) -> String {
    format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
allowed_hosts: [blog.example.test, other.example.test]
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enumeration: {{ action: LOG }}
    auth: {{ action: LOG }}
    global_auth: {{ action: LOG }}
    scraping: {{ enabled: false }}
    sequence: {{ action: BLOCK, threshold: 1, min_dimensions: 1, min_windows: 1 }}
decoys:
  enabled: true
  on_reuse: BLOCK
  camouflage: {{ mode: strict }}
  families: []
  ghost: {{ upstream_404: false, rule_404: false }}
  discovery: {{ robots: false, sitemap: false, security_txt: false }}
  ladder: false
  trail: {{ enabled: false }}
  phantom: {{ enabled: false }}
  coupling: {{ enabled: false }}
  steering: {{ enabled: false }}
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://blog.example.test
      sink: {SINK}
      presets: [dotenv, git-config, wordpress-backup, spring-env]
"
    )
}

async fn receipts() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.fetch_add(1, Ordering::Relaxed);
                        let path = request.uri().path().to_owned();
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let missing = matches!(
                            path.as_str(),
                            "/backup.sql"
                                | "/robots.txt"
                                | "/.well-known/security.txt"
                                | "/openapi.json"
                                | "/server-status"
                                | "/missing"
                                | "/hidden.sql"
                        );
                        let (status, body) = if path == "/sitemap.xml" {
                            (StatusCode::OK, Bytes::from_static(b"real sitemap"))
                        } else if missing {
                            (StatusCode::NOT_FOUND, Bytes::from_static(b"not found"))
                        } else {
                            (StatusCode::OK, bytes)
                        };
                        let mut response = Response::new(Full::new(body));
                        *response.status_mut() = status;
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, count)
}

async fn request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (StatusCode, String, http::HeaderMap) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = Request::builder().method(method).uri(path);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        builder = builder.header("host", HOST);
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-for"))
    {
        builder = builder.header("x-forwarded-for", "203.0.113.7");
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = sender
        .send_request(
            builder
                .body(Full::new(Bytes::copy_from_slice(body)))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

const MASKED_PREFIXES: [&str; 8] = [
    "sk_live_", "ak_live_", "pk_prod_", "tk_prod_", "svc_key_", "ops_tok_", "int_key_", "api_sec_",
];

fn extract_token_with_prefix(body: &str, prefix: &str) -> Option<String> {
    let start = body.find(prefix)?;
    let end = start + prefix.len() + 43;
    let candidate = body.get(start..end)?;
    candidate[prefix.len()..]
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric())
        .then(|| candidate.to_owned())
}

fn find_token(body: &str) -> Option<String> {
    MASKED_PREFIXES
        .iter()
        .find_map(|prefix| extract_token_with_prefix(body, prefix))
}

fn extract_token(body: &str) -> String {
    find_token(body).expect("response token")
}

fn percent_encode_prefix(token: &str) -> String {
    let prefix = MASKED_PREFIXES
        .iter()
        .copied()
        .find(|prefix| token.starts_with(prefix))
        .expect("known prefix");
    let encoded = prefix
        .bytes()
        .map(|byte| format!("%{byte:02x}"))
        .collect::<String>();
    token.replacen(prefix, &encoded, 1)
}

#[tokio::test]
async fn console_decoy_counts_survive_log_policy_and_detail_only_contains_hashes() {
    use kunato::console::model::{DecoyContext, RejectionReason};
    for block in [true, false] {
        let (upstream, _) = receipts().await;
        let config = if block {
            decoy_config(upstream)
        } else {
            decoy_config(upstream).replace("on_reuse: BLOCK", "on_reuse: LOG")
        };
        let running = start_kunato(&config).await;
        let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
        let token = extract_token(&body);
        let status = request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[],
        )
        .await
        .0;
        assert_eq!(status, StatusCode::FORBIDDEN);
        request(
            running.addr,
            Method::GET,
            "/ordinary",
            &[("x-api-key", &token)],
            &[],
        )
        .await;
        let packet = running.metrics.observations.snapshot(0).unwrap();
        assert_eq!(packet.counters.requests, Some(3));
        assert_eq!(packet.counters.decoy_issued, Some(1));
        assert_eq!(packet.counters.decoy_credential_use_requests, Some(1));
        assert_eq!(packet.counters.decoy_occurrence_requests, Some(1));
        assert_eq!(
            packet.counters.decoy_blocked_requests,
            Some(u64::from(block))
        );
        assert_eq!(packet.counters.rejected_requests, Some(u64::from(block)));
        assert_eq!(
            packet.counters.rejection_reasons.as_ref().unwrap()[&RejectionReason::Decoy],
            u64::from(block)
        );
        assert!(packet.events.iter().any(|event| {
            event
                .decoy
                .as_ref()
                .is_some_and(|decoy| decoy.context == DecoyContext::Credential)
        }));
        assert!(!serde_json::to_string(&packet).unwrap().contains(&token));
        running.stop().await;
    }
}

#[tokio::test]
async fn decoy_without_host_allowlisting_keeps_other_sites_on_normal_routing() {
    let (upstream, count) = receipts().await;
    let config = decoy_config(upstream).replace(
        "allowed_hosts: [blog.example.test, other.example.test]\n",
        "",
    );
    let running = start_kunato(&config).await;
    let (status, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(&format!("https://{HOST}{SINK}")));
    let token = extract_token(&body);
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);

    for host in ["other.example.test", "unlisted.example.test"] {
        let headers = [
            ("host", host),
            ("x-forwarded-host", HOST),
            ("x-api-key", &token),
        ];
        for path in ["/.env", SINK, "/healthy"] {
            let (status, body, _) = request(running.addr, Method::GET, path, &headers, &[]).await;
            assert_eq!(status, StatusCode::OK);
            assert!(find_token(&body).is_none());
        }
    }
    // Port-suffixed Host on a portless origin still resolves to the blog site
    // so appending `:8443` cannot bypass decoys.
    let port_headers = [
        ("host", "blog.example.test:8443"),
        ("x-forwarded-host", HOST),
        ("x-api-key", &token),
    ];
    let (status, body, _) = request(running.addr, Method::GET, "/.env", &port_headers, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(find_token(&body).is_some());
    assert_eq!(
        request(running.addr, Method::GET, SINK, &port_headers, &[])
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(running.addr, Method::GET, "/healthy", &port_headers, &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(count.load(Ordering::Relaxed), 7);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 2);
    running.stop().await;
}

#[tokio::test]
async fn decoy_reuse_detection_mode_does_not_reject_the_sink() {
    let (upstream, count) = receipts().await;
    let config = decoy_config(upstream).replace("protection:", "mode: detection\nprotection:");
    let running = start_kunato(&config).await;
    let (status, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&body);

    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.decoys.detected.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn decoy_cross_source_credentials_block_only_the_owned_sink() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let (status, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&body);
    let auth = format!("Bearer {token}");
    let headers = [
        ("authorization", auth.as_str()),
        ("x-forwarded-for", "198.51.100.9"),
    ];
    assert_eq!(
        request(running.addr, Method::GET, SINK, &headers, &[])
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    for path in [format!("/public?token={token}"), format!("/public/{token}")] {
        assert_eq!(
            request(running.addr, Method::GET, &path, &headers, &[])
                .await
                .0,
            StatusCode::OK
        );
    }
    let (_, echo, _) = request(
        running.addr,
        Method::POST,
        "/public",
        &[("content-type", "application/json")],
        format!("{{\"quoted\":\"{token}\"}}").as_bytes(),
    )
    .await;
    assert!(echo.contains(&token));
    assert_eq!(
        request(running.addr, Method::GET, "/healthy", &headers, &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.reuse[0].load(Ordering::Relaxed), 1);
    assert!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed) >= 3);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .metrics
            .behavior_auth_failures
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        0
    );
    assert_eq!(count.load(Ordering::Relaxed), 4);
    running.stop().await;
}

#[tokio::test]
async fn decoy_all_owned_methods_and_aliases_stay_local_and_headers_are_final() {
    let (upstream, count) = receipts().await;
    let config = format!(
        "{}\nresponse_headers:\n  remove: [cache-control, x-robots-tag]\n  set:\n    cache-control: public\n    content-type: text/html\n    access-control-allow-origin: '*'\n    set-cookie: injected=yes\n    location: https://external.example.invalid/\n    content-encoding: gzip\n    etag: injected\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&config).await;
    for path in [
        "/.env",
        "/%252eenv",
        "/x/../.env",
        "/.git/config",
        "/wp-config.php.bak",
        "/wp-config.php.old",
        "/actuator/env",
    ] {
        let (status, body, headers) = request(
            running.addr,
            Method::GET,
            path,
            &[("range", "bytes=0-1"), ("if-none-match", "injected")],
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-robots-tag"], "noindex, nofollow");
        assert_ne!(headers["content-type"], "text/html");
        for name in [
            "access-control-allow-origin",
            "set-cookie",
            "location",
            "content-encoding",
            "etag",
        ] {
            assert!(!headers.contains_key(name), "{path} missing {name}");
        }
        assert!(find_token(&body).is_some());
        assert!(!body.contains("kdt1."));
        let issued = running.metrics.decoys.issued.load(Ordering::Relaxed);
        let (status, empty, headers) = request(running.addr, Method::HEAD, path, &[], &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(empty.is_empty());
        assert_eq!(
            headers["content-length"]
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            body.len()
        );
        assert_eq!(
            running.metrics.decoys.issued.load(Ordering::Relaxed),
            issued
        );
        for method in [Method::POST, Method::OPTIONS, Method::DELETE] {
            assert_eq!(
                request(running.addr, method, path, &[], b"untrusted")
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }
    }
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_log_mode_and_ambiguous_credentials_do_not_score_or_ban() {
    let (upstream, count) = receipts().await;
    let running =
        start_kunato(&decoy_config(upstream).replace("on_reuse: BLOCK", "on_reuse: LOG")).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let auth = format!("Bearer {token}");
    for (headers, expected) in [
        (
            vec![("authorization", auth.as_str())],
            StatusCode::FORBIDDEN,
        ),
        (vec![("x-api-key", token.as_str())], StatusCode::FORBIDDEN),
        (
            vec![
                ("authorization", auth.as_str()),
                ("authorization", auth.as_str()),
            ],
            StatusCode::UNAUTHORIZED,
        ),
        (
            vec![
                ("authorization", auth.as_str()),
                ("x-api-key", token.as_str()),
            ],
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        assert_eq!(
            request(running.addr, Method::GET, SINK, &headers, &[])
                .await
                .0,
            expected
        );
    }
    assert_eq!(
        request(running.addr, Method::GET, "/normal", &[], &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        0
    );
    running.stop().await;
}

#[tokio::test]
async fn decoy_head_checks_prioritize_credentials_over_fake_candidates_and_scope() {
    let (upstream, count) = receipts().await;
    let config = format!(
        "{}    - name: other\n      origin: https://other.example.test\n      sink: {SINK}\n      presets: [dotenv]\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&config).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let prefix = MASKED_PREFIXES
        .iter()
        .copied()
        .find(|prefix| token.starts_with(prefix))
        .expect("token prefix");
    let fake = format!("{prefix}{}", "0".repeat(43));
    let path = format!(
        "{SINK}?noise={}",
        std::iter::repeat_n(fake, 20).collect::<Vec<_>>().join("-")
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            &path,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, _) = send_h2c_with_headers(
        running.addr,
        "other.example.test",
        None,
        SINK,
        &[("x-api-key", &token), ("x-forwarded-for", "203.0.113.8")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_quotas_are_per_resolved_source_and_global_and_never_forward() {
    let (upstream, count) = receipts().await;
    let config = decoy_config(upstream).replace(
        "per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100",
        "per_minute: 60, burst: 3, per_source_per_minute: 6, per_source_burst: 1",
    );
    let running = start_kunato(&config).await;
    assert_eq!(
        request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/.env",
            &[("x-forwarded-for", "203.0.113.8")],
            &[]
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/.env",
            &[("x-forwarded-for", "203.0.113.9")],
            &[]
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(running.metrics.decoys.issued.load(Ordering::Relaxed), 2);
    assert_eq!(running.metrics.decoys.limited[0].load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.limited[1].load(Ordering::Relaxed), 1);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_http2_and_http3_share_tokens_and_head_semantics() {
    let (upstream, count) = receipts().await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "{}tls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\n",
        decoy_config(upstream),
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;
    let (status, body, headers) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}/.env"))
            .header("x-forwarded-for", "203.0.113.7")
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    let token = extract_token(&body);
    let (status, _, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}{SINK}"))
            .header("x-forwarded-for", "198.51.100.9")
            .header("x-api-key", &token)
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, empty, headers) = send_h3_request(
        running.addr,
        certificate,
        Request::builder()
            .method(Method::HEAD)
            .uri(format!("https://{HOST}/.env"))
            .header("x-forwarded-for", "203.0.113.7")
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty.is_empty());
    assert_eq!(
        headers["content-length"]
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        body.len()
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;

    let running = start_kunato(&decoy_config(upstream)).await;
    let (status, body, _) = send_h2c_with_headers(
        running.addr,
        HOST,
        None,
        "/.env",
        &[("x-forwarded-for", "203.0.113.7")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&body);
    let (status, _, _) = send_h2c_with_headers(
        running.addr,
        HOST,
        None,
        SINK,
        &[("x-forwarded-for", "198.51.100.9"), ("x-api-key", &token)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_unread_http1_body_is_closed_and_never_replayed_upstream() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let mut stream = TcpStream::connect(running.addr).await.unwrap();
    stream.write_all(format!("GET /.env HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.7\r\nContent-Length: 100000\r\n\r\nGET /public HTTP/1.1\r\nHost: {HOST}\r\n\r\n").as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8(bytes).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("connection: close"));
    assert_eq!(response.matches("HTTP/1.1").count(), 1);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_reload_keeps_credentials_and_quota_and_invalid_reload_keeps_policy() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let runtime = Arc::clone(&running.config.load().decoys.runtime);
    let next =
        config::parse(&decoy_config(upstream).replace("on_reuse: BLOCK", "on_reuse: LOG")).unwrap();
    config::watcher::apply(
        std::path::Path::new("decoy-test.yaml"),
        next,
        &running.config,
        &running.metrics,
        false,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&runtime, &running.config.load().decoys.runtime));
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kunato.yaml");
    std::fs::write(
        &path,
        decoy_config(upstream).replace("on_reuse: BLOCK", "on_reuse: BAN"),
    )
    .unwrap();
    assert!(config::watcher::reload(&path, &running.config, &running.metrics, false).is_none());
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_precedence_exemptions_and_disable_preserve_existing_policies() {
    let (upstream, count) = receipts().await;
    let config = format!(
        "{}admin_access: {{enabled: true, default: close}}\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&config).await;
    assert_eq!(
        request(running.addr, Method::GET, "/actuator/env", &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(running.metrics.decoys.issued.load(Ordering::Relaxed), 0);
    assert_eq!(
        running.metrics.admin_access_denied.load(Ordering::Relaxed),
        1
    );
    // A separate resolved source avoids the existing Sequence ban from that admin denial.
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/.env",
            &[("x-forwarded-for", "203.0.113.8")],
            &[]
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, _, headers) = send_h2c_with_headers(
        running.addr,
        "unlisted.example.test",
        None,
        "/.env",
        &[("x-forwarded-for", "203.0.113.9")],
    )
    .await;
    assert!(!headers.contains_key("x-robots-tag"));
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;

    let config = decoy_config(upstream).replace(
        "  requests_per_second: 2000",
        "  allowlist: [203.0.113.7]\n  requests_per_second: 2000",
    );
    let running = start_kunato(&config).await;
    assert_eq!(
        request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(running.metrics.decoys.issued.load(Ordering::Relaxed), 0);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;

    let config = decoy_config(upstream).replace(
        "  requests_per_second: 2000",
        "  enabled: false\n  requests_per_second: 2000",
    );
    let running = start_kunato(&config).await;
    assert_eq!(
        request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(running.metrics.decoys.issued.load(Ordering::Relaxed), 0);
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn decoy_verification_exhaustion_never_blocks_ordinary_requests() {
    let (upstream, count) = receipts().await;
    let config = decoy_config(upstream).replace(
        "  on_reuse: BLOCK",
        "  on_reuse: BLOCK\n  verification: {per_second: 1, burst: 1}",
    );
    let running = start_kunato(&config).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/public",
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert!(running.metrics.decoys.incomplete[4].load(Ordering::Relaxed) >= 2);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        0
    );
    running.stop().await;
}

#[tokio::test]
async fn decoy_http2_unread_body_does_not_stall_or_reset_other_streams() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let stream = TcpStream::connect(running.addr).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let pending: kunato::proxy::ProxyBody = PendingBody
        .map_err(|error| -> kunato::proxy::BoxError { match error {} })
        .boxed();
    let first = Request::builder()
        .uri(format!("http://{HOST}/.env"))
        .header("x-forwarded-for", "203.0.113.7")
        .body(pending)
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(find_token(&String::from_utf8_lossy(&body)).is_some());
    let complete: kunato::proxy::ProxyBody = Full::new(Bytes::new()).boxed();
    let second = Request::builder()
        .uri(format!("http://{HOST}/healthy"))
        .header("x-forwarded-for", "203.0.113.7")
        .body(complete)
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(second))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn decoy_http3_returns_without_waiting_for_request_end() {
    let (upstream, count) = receipts().await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, cert) = write_test_certificate(&dir);
    let yaml = format!(
        "{}tls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{enabled: true}}\n",
        decoy_config(upstream),
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;
    let request = Request::builder()
        .uri(format!("https://{HOST}/.env"))
        .header("x-forwarded-for", "203.0.113.7")
        .body(())
        .unwrap();
    let (status, body, _) = tokio::time::timeout(
        Duration::from_secs(2),
        send_h3_request_inner(running.addr, cert, request, "", false),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(find_token(&body).is_some());
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_body_observation_reuses_decoding_and_keeps_content_routes_passive() {
    let (upstream, count) = receipts().await;
    let yaml = format!(
        "{}content_routes: [{{path: '^/editor$'}}]\ncategories:\n  - name: body-rule\n    action: BLOCK\n    rules:\n      - name: keep-decoding\n        match: {{regex: NEVER_MATCH, in: body}}\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&yaml).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let encoded = percent_encode_prefix(&token);
    let auth = format!("Basic {}", basic64(format!("deploy:{token}").as_bytes()));
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/public",
            &[("authorization", &auth)],
            &[]
        )
        .await
        .0,
        StatusCode::OK
    );
    for path in ["/public", "/editor"] {
        let bytes = gzip(format!("{{\"quoted\":\"{encoded}\"}}").as_bytes());
        let (status, echo, _) = request(
            running.addr,
            Method::POST,
            path,
            &[
                ("content-type", "application/json"),
                ("content-encoding", "gzip"),
            ],
            &bytes,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!echo.is_empty());
    }
    assert!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed) >= 2);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(count.load(Ordering::Relaxed), 3);
    running.stop().await;
}

fn basic64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for bytes in bytes.chunks(3) {
        let word = (u32::from(bytes[0]) << 16)
            | (u32::from(*bytes.get(1).unwrap_or(&0)) << 8)
            | u32::from(*bytes.get(2).unwrap_or(&0));
        for shift in [18, 12, 6, 0] {
            out.push(DIGITS[((word >> shift) & 63) as usize] as char);
        }
        if bytes.len() < 3 {
            out.pop();
            out.push('=');
        }
        if bytes.len() < 2 {
            out.pop();
            out.pop();
            out.push('=');
            out.push('=');
        }
    }
    out
}

#[tokio::test]
async fn decoy_multipart_observes_fields_and_excludes_every_file_payload() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let file = multipart_upload("notes.txt", "text/plain", token.as_bytes());
    assert_eq!(
        request(
            running.addr,
            Method::POST,
            "/upload",
            &[("content-type", "multipart/form-data; boundary=X")],
            &file
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed), 0);
    let form = format!(
        "--X\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{token}\r\n--X--\r\n"
    );
    assert_eq!(
        request(
            running.addr,
            Method::POST,
            "/upload",
            &[("content-type", "multipart/form-data; boundary=X")],
            form.as_bytes()
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed), 1);
    assert_eq!(count.load(Ordering::Relaxed), 2);
    running.stop().await;
}

#[tokio::test]
async fn decoy_concurrent_sources_and_ipv6_prefixes_obey_bounded_issuance() {
    let (upstream, count) = receipts().await;
    let config = decoy_config(upstream).replace(
        "per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100",
        "per_minute: 60, burst: 10, per_source_per_minute: 6, per_source_burst: 2",
    );
    let running = start_kunato(&config).await;
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let addr = running.addr;
        requests.spawn(async move { request(addr, Method::GET, "/.env", &[], &[]).await.0 });
    }
    let mut issued = 0;
    while let Some(result) = requests.join_next().await {
        if result.unwrap() == StatusCode::OK {
            issued += 1;
        }
    }
    assert_eq!(issued, 2);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
    let running = start_kunato(&config).await;
    for (ip, status) in [
        ("2001:db8:1::1", StatusCode::OK),
        ("2001:db8:1::2", StatusCode::OK),
        ("2001:db8:1::3", StatusCode::NOT_FOUND),
        ("2001:db8:2::1", StatusCode::OK),
    ] {
        assert_eq!(
            request(
                running.addr,
                Method::GET,
                "/.env",
                &[("x-forwarded-for", ip)],
                &[]
            )
            .await
            .0,
            status
        );
    }
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_disabled_reenabled_renamed_and_restarted_sites_have_explicit_scope() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    for (yaml, status) in [
        (
            decoy_config(upstream).replace("decoys:\n  enabled: true", "decoys:\n  enabled: false"),
            StatusCode::OK,
        ),
        (decoy_config(upstream), StatusCode::FORBIDDEN),
        (
            decoy_config(upstream).replace("name: blog", "name: renamed"),
            StatusCode::UNAUTHORIZED,
        ),
        (decoy_config(upstream), StatusCode::FORBIDDEN),
    ] {
        config::watcher::apply(
            std::path::Path::new("decoy-scope.yaml"),
            config::parse(&yaml).unwrap(),
            &running.config,
            &running.metrics,
            false,
        )
        .unwrap();
        assert_eq!(
            request(
                running.addr,
                Method::GET,
                SINK,
                &[("x-api-key", &token)],
                &[]
            )
            .await
            .0,
            status
        );
    }
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
    let running = start_kunato(&decoy_config(upstream)).await;
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("x-api-key", &token)],
            &[]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn decoy_block_requires_a_single_explicit_sink_credential() {
    let (upstream, count) = receipts().await;
    let config = format!(
        "{}response_headers: {{set: {{www-authenticate: Basic}}}}\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&config).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    let auth = format!("Bearer {token}");
    let basic = format!("Basic {}", basic64(format!("deploy:{token}").as_bytes()));
    for headers in [
        vec![
            ("authorization", auth.as_str()),
            ("authorization", auth.as_str()),
        ],
        vec![
            ("authorization", auth.as_str()),
            ("x-api-key", token.as_str()),
        ],
        vec![("authorization", basic.as_str())],
        vec![("cookie", token.as_str())],
    ] {
        let (status, _, headers) = request(running.addr, Method::GET, SINK, &headers, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers["www-authenticate"], "Bearer realm=\"internal-api\"");
    }
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            &format!("{SINK}?token={token}"),
            &[],
            &[]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("authorization", &format!("bEaReR {token}\t"))],
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 1);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_authored_and_urlencoded_content_are_observed_without_enforcement() {
    let (upstream, count) = receipts().await;
    let config = format!(
        "{}content_routes: [{{path: '^/editor$'}}]\n",
        decoy_config(upstream)
    );
    let running = start_kunato(&config).await;
    let token = extract_token(
        &request(running.addr, Method::GET, "/.env", &[], &[])
            .await
            .1,
    );
    for (content_type, body) in [
        ("application/json", format!("{{\"article\":\"{token}\"}}")),
        (
            "application/x-www-form-urlencoded",
            format!("quoted={}", percent_encode_prefix(&token)),
        ),
    ] {
        let (status, echo, _) = request(
            running.addr,
            Method::POST,
            "/editor",
            &[("content-type", content_type)],
            body.as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(echo, body);
    }
    assert_eq!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed), 2);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(count.load(Ordering::Relaxed), 2);
    running.stop().await;
}

fn scatter_config(upstream: SocketAddr) -> String {
    format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
decoys:
  enabled: true
  on_reuse: LOG
  default_site: blog
  families: [env, vcs, backup, cloud, ssh, ci, history, debug, api-docs]
  ghost: {{ upstream_404: true, rule_404: true }}
  discovery: {{ robots: true, sitemap: true, security_txt: true }}
  ladder: true
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://blog.example.test
      sink: {SINK}
      presets: [dotenv, git-config, wordpress-backup]
"
    )
}

fn scatter_hidden_rule_config(upstream: SocketAddr) -> String {
    format!(
        "{}categories:
  - name: hide-test
    action: BLOCK
    response: {{ status: 404, body: Not Found }}
    rules:
      - name: hidden-sql
        match: {{ path: '/hidden.sql' }}
",
        scatter_config(upstream)
    )
}

async fn scatter_receipts() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.fetch_add(1, Ordering::Relaxed);
                        let path = request.uri().path().to_owned();
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let missing = matches!(
                            path.as_str(),
                            "/backup.sql"
                                | "/robots.txt"
                                | "/.well-known/security.txt"
                                | "/openapi.json"
                                | "/server-status"
                                | "/missing"
                                | "/hidden.sql"
                        );
                        let (status, body) = if path == "/sitemap.xml" {
                            (StatusCode::OK, Bytes::from_static(b"real sitemap"))
                        } else if missing {
                            (StatusCode::NOT_FOUND, Bytes::from_static(b"not found"))
                        } else {
                            (StatusCode::OK, bytes)
                        };
                        let mut response = Response::new(Full::new(body));
                        *response.status_mut() = status;
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, count)
}

#[tokio::test]
async fn decoy_families_own_sensitive_shapes_without_a_preset() {
    let (upstream, count) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (status, body, _) =
        request(running.addr, Method::GET, "/.env.production.bak", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("INTERNAL_API_TOKEN="));
    assert!(find_token(&body).is_some());
    assert!(!body.contains("kdt1."));
    let (status, body, _) = request(running.addr, Method::GET, "/.git/HEAD", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("refs/heads/"));
    let (status, body, _) = request(running.addr, Method::GET, "/.aws/credentials", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("AKIA"));
    let (status, body, _) = request(running.addr, Method::GET, "/.ssh/id_ed25519", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("OPENSSH PRIVATE KEY"));
    assert_eq!(
        request(running.addr, Method::GET, "/public/app.js", &[], &[])
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn decoy_ghost_replaces_an_upstream_404_and_keeps_normal_404s() {
    let (upstream, count) = scatter_receipts().await;
    let config = scatter_config(upstream).replace(
        "  on_reuse: LOG\n",
        "  on_reuse: LOG\n  camouflage: { mode: strict }\n",
    );
    let running = start_kunato(&config).await;
    let (status, body, headers) = request(running.addr, Method::GET, "/backup.sql", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("CREATE TABLE api_tokens"));
    assert!(find_token(&body).is_some());
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let (status, body, _) = request(running.addr, Method::GET, "/missing", &[], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(find_token(&body).is_none());
    let (status, body, _) = request(running.addr, Method::GET, "/openapi.json", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"openapi\""));
    let (status, body, _) = request(running.addr, Method::HEAD, "/backup.sql", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(count.load(Ordering::Relaxed), 4);
    running.stop().await;
}

#[tokio::test]
async fn decoy_ghost_treats_500_unexpected_path_as_semantic_404() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.fetch_add(1, Ordering::Relaxed);
                        let path = request.uri().path().to_owned();
                        let response = if path == "/api/v1/storage/env"
                            || path == "/api/v1/storage/graphql"
                        {
                            Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .header("content-type", "text/html; charset=utf-8")
                                .body(Full::new(Bytes::from(format!(
                                    "<html><head><title>Error: Unexpected path: {path}</title></head><body>Error: Unexpected path: {path}</body></html>"
                                ))))
                                .expect("unexpected path response")
                        } else if path == "/real-error" {
                            Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .header("content-type", "text/html; charset=utf-8")
                                .body(Full::new(Bytes::from_static(
                                    b"<h1>Internal error: database unavailable</h1>",
                                )))
                                .expect("real error response")
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .expect("ok response")
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let config = format!(
        "{}\n",
        scatter_config(addr).replace(
            "  on_reuse: LOG\n",
            "  on_reuse: LOG\n  camouflage: { mode: origin }\n"
        )
    );
    let running = start_kunato(&config).await;

    let (status, body, headers) =
        request(running.addr, Method::GET, "/api/v1/storage/env", &[], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "{\"error\":\"not_found\"}\n");
    assert!(!body.contains("Unexpected path"));
    assert_eq!(
        headers
            .get("connection")
            .and_then(|value| value.to_str().ok()),
        Some("close")
    );

    let (status, body, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/graphql",
        &[("content-type", "application/json")],
        b"{}",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "{\"error\":\"not_found\"}\n");
    assert_eq!(
        headers
            .get("connection")
            .and_then(|value| value.to_str().ok()),
        Some("close")
    );

    let (status, body, _) = request(running.addr, Method::GET, "/real-error", &[], &[]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("database unavailable"));

    assert_eq!(count.load(Ordering::Relaxed), 3);
    running.stop().await;

    // `ghost.upstream_404: false` disables semantic replacement and avoids buffering.
    let disabled_config = config.replace("upstream_404: true", "upstream_404: false");
    let disabled = start_kunato(&disabled_config).await;
    let (status, body, headers) =
        request(disabled.addr, Method::GET, "/api/v1/storage/env", &[], &[]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("Unexpected path"));
    assert!(headers.get("connection").is_none());
    assert_eq!(count.load(Ordering::Relaxed), 4);
    disabled.stop().await;
}

#[tokio::test]
async fn decoy_discovery_only_replaces_missing_documents() {
    let (upstream, _) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (status, body, _) = request(running.addr, Method::GET, "/robots.txt", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Disallow: /admin/"));
    assert!(!body.contains("/.env"));
    assert!(!body.contains("/uploads/tmp/"));
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        "/.well-known/security.txt",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Contact: mailto:security@"));
    let (status, body, _) = request(running.addr, Method::GET, "/sitemap.xml", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "real sitemap");
    running.stop().await;
}

#[tokio::test]
async fn decoy_default_site_and_ladder_routes_stay_local() {
    let (upstream, count) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("host", "203.0.113.10")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&body);
    let (status, docs, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/docs",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(docs.contains("Internal API"));
    assert!(docs.contains("storage:admin"));
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/export",
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"buckets\""));
    let start = docs.find("/uploads/tmp/").expect("beacon");
    let end = start
        + docs[start..]
            .find(|character: char| {
                !character.is_ascii_alphanumeric()
                    && character != '/'
                    && character != '_'
                    && character != '-'
            })
            .unwrap_or(docs.len() - start);
    let beacon = docs[start..end].to_owned();
    let (status, body, _) = request(running.addr, Method::GET, &beacon, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("deployment notes"));
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_rule_404_is_replaced_only_when_configured() {
    let (upstream, count) = scatter_receipts().await;
    let running = start_kunato(&scatter_hidden_rule_config(upstream)).await;
    let (status, body, _) = request(running.addr, Method::GET, "/hidden.sql", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("CREATE TABLE api_tokens"));
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;

    let (upstream, count) = scatter_receipts().await;
    let config = scatter_hidden_rule_config(upstream).replace("rule_404: true", "rule_404: false");
    let running = start_kunato(&config).await;
    let (status, _, _) = request(running.addr, Method::GET, "/hidden.sql", &[], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_log_mode_reports_insufficient_scope_with_a_local_docs_link() {
    let (upstream, _) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let token = extract_token(&body);
    let (status, body, headers) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("insufficient_scope"));
    assert!(body.contains("storage:admin"));
    assert!(body.contains("/_decoy/api/v1/storage/docs"));
    let challenge = headers
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(challenge.contains("insufficient_scope"));
    running.stop().await;
}

#[tokio::test]
async fn decoy_occurrence_block_is_opt_in_and_detection_keeps_it_passive() {
    let (upstream, _) = scatter_receipts().await;
    let config = scatter_config(upstream).replace(
        "  on_reuse: LOG\n",
        "  on_reuse: LOG\n  on_occurrence: BLOCK\n",
    );
    let running = start_kunato(&config).await;
    let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let token = extract_token(&body);
    let path = format!("/public?token={token}");
    let (status, _, _) = request(running.addr, Method::GET, &path, &[], &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running
            .metrics
            .decoys
            .occurrence_blocked
            .load(Ordering::Relaxed),
        1
    );
    running.stop().await;

    let (upstream, _) = scatter_receipts().await;
    let config = scatter_config(upstream)
        .replace(
            "  on_reuse: LOG\n",
            "  on_reuse: LOG\n  on_occurrence: BLOCK\n",
        )
        .replace("protection:", "mode: detection\nprotection:");
    let running = start_kunato(&config).await;
    let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let token = extract_token(&body);
    let path = format!("/public?token={token}");
    let (status, _, _) = request(running.addr, Method::GET, &path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    running.stop().await;
}

#[tokio::test]
async fn disabled_preset_paths_are_not_reowned_by_a_family() {
    let (upstream, count) = scatter_receipts().await;
    let config = scatter_config(upstream)
        .replace(
            "  families: [env, vcs, backup, cloud, ssh, ci, history, debug, api-docs]\n",
            "  families: [env]\n",
        )
        .replace(
            "      presets: [dotenv, git-config, wordpress-backup]\n",
            "      presets: [dotenv, git-config]\n      disabled_paths: [/.env]\n",
        );
    let running = start_kunato(&config).await;
    let (status, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(find_token(&body).is_none());
    let (status, body, _) = request(running.addr, Method::GET, "/.env.production", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(find_token(&body).is_some());
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

fn extract_jwt(body: &str) -> String {
    let start = body.find("eyJ").expect("jwt");
    let end = body[start..]
        .find('\n')
        .map_or(body.len(), |offset| start + offset);
    body[start..end].to_owned()
}

#[tokio::test]
async fn decoy_jwt_is_native_and_recognized_on_the_sink_and_in_ordinary_traffic() {
    let (upstream, _) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (status, body, headers) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("INTERNAL_API_JWT=eyJ"));
    let jwt = extract_jwt(&body);
    let auth = format!("Bearer {jwt}");
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", &auth)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("insufficient_scope"));
    assert_eq!(running.metrics.decoys.reuse[0].load(Ordering::Relaxed), 1);
    let path = format!("/public?token={jwt}");
    assert_eq!(
        request(running.addr, Method::GET, &path, &[], &[]).await.0,
        StatusCode::OK
    );
    assert!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed) >= 1);
    let (status, head_body, head_headers) =
        request(running.addr, Method::HEAD, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(head_body.is_empty());
    let length = headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .expect("GET content length");
    assert_eq!(
        head_headers
            .get("content-length")
            .and_then(|value| value.to_str().ok()),
        Some(length.to_string().as_str())
    );
    running.stop().await;
}

#[tokio::test]
async fn decoy_webhook_trap_accepts_post_and_never_reaches_the_upstream() {
    let (upstream, count) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert!(
        body.contains("DEPLOY_WEBHOOK_URL=https://blog.example.test/_decoy/api/v1/storage/hook")
    );
    let (status, body, _) = request(
        running.addr,
        Method::POST,
        "/_decoy/api/v1/storage/hook",
        &[("content-type", "application/json")],
        br#"{"text":"deployment complete"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "{\"ok\":true}\n");
    assert_eq!(count.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.decoys.scatter[5].load(Ordering::Relaxed), 1);
    assert_eq!(
        request(
            running.addr,
            Method::GET,
            "/_decoy/api/v1/storage/hook",
            &[],
            &[]
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    running.stop().await;
}

#[tokio::test]
async fn decoy_occurrence_block_exempts_content_routes() {
    let (upstream, _) = scatter_receipts().await;
    let config = scatter_config(upstream)
        .replace(
            "  on_reuse: LOG\n",
            "  on_reuse: LOG\n  on_occurrence: BLOCK\n",
        )
        .replace(
            "protection:",
            "content_routes:\n  - path: '^/editor(/|$)'\nprotection:",
        );
    let running = start_kunato(&config).await;
    let (_, body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let token = extract_token(&body);
    let authored = format!("{{\"text\":\"{token}\"}}");
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/editor",
        &[("content-type", "application/json")],
        authored.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let path = format!("/public?token={token}");
    assert_eq!(
        request(running.addr, Method::GET, &path, &[], &[]).await.0,
        StatusCode::FORBIDDEN
    );
    running.stop().await;
}

#[tokio::test]
async fn decoy_dotenv_sets_no_cookie_and_carries_a_standing_jwt() {
    let (upstream, count) = scatter_receipts().await;
    let running = start_kunato(&scatter_config(upstream)).await;
    let (status, body, headers) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("set-cookie"));
    let token = extract_token(&body);
    assert!(!token.starts_with("kdt1."));
    assert_eq!(token.len(), 51);
    let jwt = body
        .lines()
        .find_map(|line| line.strip_prefix("INTERNAL_API_JWT="))
        .expect("standing jwt")
        .to_owned();
    assert!(jwt.starts_with("eyJ"));
    let (_, refetched, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let refetched_jwt = refetched
        .lines()
        .find_map(|line| line.strip_prefix("INTERNAL_API_JWT="))
        .expect("standing jwt on refetch");
    assert_eq!(jwt, refetched_jwt, "the JWT must not rotate per fetch");
    let (status, empty, head_headers) =
        request(running.addr, Method::HEAD, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty.is_empty());
    assert!(!head_headers.contains_key("set-cookie"));
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

fn trail_config(upstream: SocketAddr) -> String {
    format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
allowed_hosts: [blog.example.test]
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
decoys:
  enabled: true
  on_reuse: BLOCK
  camouflage: {{ mode: strict }}
  families: []
  ghost: {{ upstream_404: false, rule_404: false }}
  discovery: {{ robots: false, sitemap: false, security_txt: false }}
  ladder: false
  trail: {{ enabled: true, landing: 7 }}
  phantom: {{ enabled: false }}
  coupling: {{ enabled: false }}
  steering: {{ enabled: false }}
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://blog.example.test
      sink: /api/v1/storage/list
      presets: [dotenv]
"
    )
}

fn trail_links(body: &str) -> Vec<String> {
    let marker = "https://blog.example.test/api/v1/storage/restore/";
    let mut links = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(marker) {
        let tail = &rest[start..];
        let after = &tail[marker.len()..];
        let end = after
            .find(|character: char| {
                !character.is_ascii_alphanumeric() && character != '/' && character != '_'
            })
            .unwrap_or(after.len());
        let url = tail[..marker.len() + end].to_owned();
        if !links.contains(&url) {
            links.push(url);
        }
        rest = &after[end..];
    }
    links
}

#[tokio::test]
async fn restore_trail_reconciliation_gate_has_one_active_path() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&trail_config(upstream)).await;
    let prefix = "https://blog.example.test";

    let (status, entry, headers) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(entry.contains("\"journal\""));
    assert_eq!(headers["cache-control"], "no-cache");
    assert!(headers.contains_key("etag"));
    assert!(
        headers
            .get("last-modified")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.ends_with("GMT"))
    );

    let (status2, entry2, headers2) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &[],
        &[],
    )
    .await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(
        entry2, entry,
        "entry body must remain stable within the hour"
    );
    assert_eq!(headers2["etag"], headers["etag"]);
    assert_eq!(headers2["last-modified"], headers["last-modified"]);

    let mut queue = trail_links(&entry);
    assert_eq!(queue.len(), 2, "the entry must offer two candidates");
    let mut completed = 0;
    let mut archived = 0;
    let mut archived_paths = std::collections::HashSet::new();
    let mut requests = 0;
    let mut first_page: Option<(String, String, String)> = None;
    while let Some(url) = queue.pop() {
        requests += 1;
        assert!(requests < 400, "the gate expanded unexpectedly");
        let path = url
            .strip_prefix(prefix)
            .expect("trail URL uses the site origin");
        let (status, body, headers) = request(running.addr, Method::GET, path, &[], &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        if body.contains("\"state\":\"complete\"") {
            completed += 1;
            assert!(body.contains("admin_password"));
            assert!(body.contains("\"mfa\":\"hardware-token\""));
            assert_eq!(headers["cache-control"], "no-store");
            continue;
        }
        if body.contains("\"state\":\"archived\"") {
            archived += 1;
            assert!(!body.contains("admin_password"));
            assert!(archived_paths.insert(path.to_owned()));
            continue;
        }
        let links = trail_links(&body);
        if path.contains("/access/") {
            assert_eq!(links.len(), 1, "a share grants exactly one next entry");
        } else {
            assert_eq!(links.len(), 2, "{path} must offer two candidates");
            if first_page.is_none() {
                first_page = Some((
                    path.to_owned(),
                    headers["etag"].to_str().expect("etag").to_owned(),
                    body.clone(),
                ));
            }
        }
        queue.extend(links);
    }
    assert_eq!(
        completed, 1,
        "exactly one branch continues the active journal"
    );
    assert_eq!(archived, 63, "every other branch ends archived");
    assert_eq!(
        archived_paths.len(),
        63,
        "every archived branch must be a distinct history, not a merged URL"
    );

    let (path, etag, body) = first_page.expect("first page seen");
    let (status, again, headers) = request(running.addr, Method::GET, &path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, body, "a re-fetch must return the same document");
    assert_eq!(headers["etag"], etag.as_str());

    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_mirage_sink_returns_200_and_export_guides_toward_restore_trail() {
    let (upstream, count) = scatter_receipts().await;
    let config = scatter_config(upstream).replace(
        "  on_reuse: LOG\n",
        "  on_reuse: MIRAGE\n  camouflage: { mode: origin }\n  trail: { enabled: true, landing: 7 }\n",
    );
    let running = start_kunato(&config).await;

    let (status, env_body, env_headers) =
        request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!env_body.contains("kdt1."));
    assert_eq!(env_headers["cache-control"], "private, no-cache");
    assert!(env_headers.contains_key("etag"));
    assert!(env_headers.contains_key("last-modified"));
    assert!(!env_headers.contains_key("x-robots-tag"));
    assert!(!env_headers.contains_key("referrer-policy"));
    assert!(!env_headers.contains_key("set-cookie"));
    let token = extract_token(&env_body);
    let jwt = extract_jwt(&env_body);

    let (head_status, head_body, head_headers) =
        request(running.addr, Method::HEAD, "/.env", &[], &[]).await;
    assert_eq!(head_status, StatusCode::OK);
    assert!(head_body.is_empty());
    assert_eq!(head_headers["etag"], env_headers["etag"]);
    assert_eq!(
        head_headers["content-length"],
        env_headers["content-length"]
    );
    assert_eq!(running.metrics.decoys.issued.load(Ordering::Relaxed), 1);

    // Follow the beacon to fetch the rotated fallback token and confirm it has
    // the exact same prefix/length shape yet fails HMAC verification.
    let beacon = env_body
        .lines()
        .find_map(|line| line.strip_prefix("# backup mirror: https://blog.example.test"))
        .expect("beacon link");
    let (status, notes, _) = request(running.addr, Method::GET, beacon, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let fallback = extract_token(&notes);
    assert_eq!(fallback.len(), token.len());
    assert_eq!(&fallback[..8], &token[..8]);
    assert_ne!(fallback, token);

    assert_eq!(
        request(
            running.addr,
            Method::GET,
            SINK,
            &[("authorization", &format!("Bearer {fallback}"))],
            &[]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let (status, body, headers) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", &format!("Bearer {token}"))],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "private, no-cache");
    assert!(body.contains("\"scope\":\"storage:read\""));
    assert!(body.contains("/_decoy/api/v1/storage/export"));
    assert!(body.contains("/_decoy/api/v1/storage/docs"));
    assert!(body.contains("/_decoy/api/v1/storage/restore"));
    assert_eq!(running.metrics.decoys.reuse[0].load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.mirage[0].load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);

    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", &format!("Bearer {jwt}"))],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.decoys.mirage[0].load(Ordering::Relaxed), 2);

    let (status, body, headers) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/export",
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("\"error\":\"insufficient_scope\""));
    assert!(body.contains("\"required_scope\":\"storage:admin\""));
    assert!(body.contains("/_decoy/api/v1/storage/restore"));
    assert!(
        headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
    assert_eq!(running.metrics.decoys.mirage[1].load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;

    // Without ladder or trail, Mirage sink must not advertise disabled routes.
    let (upstream, _) = scatter_receipts().await;
    let minimal = decoy_config(upstream)
        .replace("on_reuse: BLOCK", "on_reuse: MIRAGE")
        .replace("protection:", "mode: detection\nprotection:");
    let running = start_kunato(&minimal).await;
    let (_, env_body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    let token = extract_token(&env_body);
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"self\""));
    assert!(!body.contains("\"export\""));
    assert!(!body.contains("\"docs\""));
    assert!(!body.contains("\"restore\""));
    running.stop().await;
}

#[tokio::test]
async fn decoy_origin_camouflage_and_custom_prefix_harmonize_headers_and_fallbacks() {
    let (upstream, count) = scatter_receipts().await;
    let config = format!(
        "{}response_headers:\n  set:\n    server: webserver\n    x-content-type-options: nosniff\n    set-cookie: leaked=1\n    access-control-allow-origin: '*'\n",
        scatter_config(upstream)
            .replace(
                "  on_reuse: LOG\n",
                "  on_reuse: MIRAGE\n  camouflage:\n    mode: origin\n    not_found:\n      style: custom\n      content_type: 'text/html; charset=utf-8'\n      body: '<h1>Custom 404</h1>'\n",
            )
            .replace(
                "      sink: /_decoy/api/v1/storage/list\n",
                "      sink: /_decoy/api/v1/storage/list\n      token_prefix: acme_key_\n",
            )
    );
    let running = start_kunato(&config).await;

    let (status, body, headers) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["server"], "webserver");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert!(!headers.contains_key("set-cookie"));
    assert!(!headers.contains_key("access-control-allow-origin"));
    assert!(!headers.contains_key("x-robots-tag"));
    assert!(!headers.contains_key("referrer-policy"));
    assert_eq!(headers["cache-control"], "private, no-cache");
    let env_modified = headers["last-modified"].to_str().unwrap().to_owned();
    let token = extract_token_with_prefix(&body, "acme_key_").expect("custom prefix token");
    assert_eq!(token.len(), "acme_key_".len() + 43);

    // Beacon slug must not share a prefix with the standing JWT's `aud`.
    let jwt = extract_jwt(&body);
    let jwt_payload = jwt.split('.').nth(1).expect("jwt payload");
    let mut payload_bytes = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for byte in jwt_payload.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("unexpected base64url byte"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            payload_bytes.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&payload_bytes).expect("jwt claims json");
    let aud = claims["aud"].as_str().expect("jwt aud");
    let beacon_slug = body
        .lines()
        .find_map(|line| {
            line.strip_prefix("# backup mirror: https://blog.example.test/uploads/tmp/")
        })
        .expect("beacon slug");
    assert_eq!(beacon_slug.len(), 16);
    assert!(!aud.starts_with(beacon_slug));

    // Custom-prefixed token works on the sink and in passive query scanning.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("x-api-key", &token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        &format!("/public?k={token}"),
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.decoys.reuse[0].load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.decoys.reuse[1].load(Ordering::Relaxed), 1);

    // Discovery docs under origin camouflage carry distinct validators and no-cache.
    let (status, _, headers) = request(running.addr, Method::GET, "/robots.txt", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-cache");
    assert!(headers.contains_key("etag"));
    assert!(!headers.contains_key("x-robots-tag"));
    assert_ne!(
        headers["last-modified"].to_str().unwrap(),
        env_modified.as_str(),
        "distinct templates must not clone identical Last-Modified timestamps"
    );

    // Dynamic `/server-status` omits static validators; `/openapi.json` has valid relative paths.
    let (status, _, headers) = request(running.addr, Method::GET, "/server-status", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("etag"));
    assert!(!headers.contains_key("last-modified"));
    assert_eq!(headers["cache-control"], "no-cache");

    let (status, openapi_body, _) =
        request(running.addr, Method::GET, "/openapi.json", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let openapi: serde_json::Value = serde_json::from_str(&openapi_body).expect("openapi json");
    let paths = openapi["paths"].as_object().expect("paths");
    assert!(paths.contains_key(SINK));
    assert!(paths.contains_key("/_decoy/api/v1/storage/export"));
    assert!(!paths.contains_key("/openapi.json"));

    // File fallback 404 uses custom HTML without forced Cache-Control; API fallback uses JSON.
    let (status, body, headers) =
        request(running.addr, Method::POST, "/.env", &[], b"ignored").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert!(!headers.contains_key("cache-control"));
    assert_eq!(body, "<h1>Custom 404</h1>");

    let (status, body, headers) = request(running.addr, Method::POST, SINK, &[], b"ignored").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(headers["content-type"], "application/json");
    assert!(!headers.contains_key("cache-control"));
    assert_eq!(body, "{\"error\":\"not_found\"}\n");

    // `/public`, `/robots.txt`, `/server-status`, and `/openapi.json` (ghosted on 404) touched upstream.
    assert_eq!(count.load(Ordering::Relaxed), 4);
    running.stop().await;
}

fn phantom_b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let s = chunk.get(1).copied().unwrap_or(0);
        let t = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(chunk[0] >> 2) as usize] as char);
        out.push(ALPHABET[(((chunk[0] & 0x03) << 4) | (s >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((s & 0x0f) << 2) | (t >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(t & 0x3f) as usize] as char);
        }
    }
    out
}

fn unsigned_jwt(payload: serde_json::Value) -> String {
    let header = phantom_b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let body = phantom_b64url(payload.to_string().as_bytes());
    format!("{header}.{body}.")
}

#[tokio::test]
async fn decoy_phantom_jwt_sqli_ssti_and_idor_oracles_engage_without_touching_upstream() {
    let (upstream, count) = scatter_receipts().await;
    let config = format!(
        "{}categories:\n  - name: sqli-origin\n    action: BLOCK\n    rules:\n      - name: sqli-or\n        match: {{ regex: '(?i)or\\s+1=1', in: [query] }}\n",
        scatter_config(upstream).replace(
            "  on_reuse: LOG\n",
            "  on_reuse: MIRAGE\n  camouflage: { mode: origin }\n  trail: { enabled: true, landing: 7 }\n  phantom: { enabled: true }\n",
        )
    );
    let running = start_kunato(&config).await;

    // 1. Plain invalid Bearer stays standard 401.
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", "Bearer random-garbage-token")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "{\"error\":\"invalid credentials\"}\n");

    // 2. Phantom JWT 4-stage ladder (alg=none -> X-Internal-Gateway -> claims -> staging_token).
    let stage1_jwt = unsigned_jwt(serde_json::json!({"sub": "internal-api"}));
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", &format!("Bearer {stage1_jwt}"))],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("EDGE_ALG_DISABLED"));
    assert!(body.contains("X-Internal-Gateway: v1"));

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("authorization", &format!("Bearer {stage1_jwt}")),
            ("x-internal-gateway", "v1"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("LEGACY_V1_CLAIM_REQUIRED"));

    let stage3_jwt = unsigned_jwt(serde_json::json!({
        "sub": "internal-api",
        "tenant_role": "ops",
        "change_ticket": "OPS-4123"
    }));
    let (status, body, grant_headers) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("authorization", &format!("Bearer {stage3_jwt}")),
            ("x-internal-gateway", "v1"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grant_headers["cache-control"], "private, no-store");
    let grant: serde_json::Value = serde_json::from_str(&body).expect("grant json");
    assert_eq!(grant["scope"], "storage:staging");
    let staging_token = grant["staging_token"].as_str().expect("staging token");
    assert_eq!(staging_token.len(), 51);

    // HEAD on Stage 3 matches Content-Length with empty body and does not increment issued.
    let issued_before_head = running.metrics.decoys.issued.load(Ordering::Relaxed);
    let (head_status, head_body, head_headers) = request(
        running.addr,
        Method::HEAD,
        SINK,
        &[
            ("authorization", &format!("Bearer {stage3_jwt}")),
            ("x-internal-gateway", "v1"),
        ],
        &[],
    )
    .await;
    assert_eq!(head_status, StatusCode::OK);
    assert!(head_body.is_empty());
    assert_eq!(
        head_headers["content-length"],
        grant_headers["content-length"]
    );
    assert_eq!(
        running.metrics.decoys.issued.load(Ordering::Relaxed),
        issued_before_head
    );

    // Stage 4: staging_token authenticates on Sink (3 buckets) and Export (DUAL_APPROVAL_REQUIRED).
    let auth_staging = format!("Bearer {staging_token}");
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[("authorization", &auth_staging)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let staging_list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(staging_list["buckets"].as_array().unwrap().len(), 3);
    assert!(running.metrics.decoys.reuse[0].load(Ordering::Relaxed) >= 1);

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/export",
        &[("authorization", &auth_staging)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("DUAL_APPROVAL_REQUIRED"));

    // 3. SQLi Oracle: benign filter -> syntax error -> boolean differential -> ORDER BY -> UNION -> SLEEP guard.
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=tier:restricted&sort=updated"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["buckets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=tier:restricted%27"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.contains("ER_PARSE_ERROR"));

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=tier:restricted%27+OR+1%3D1--"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let expanded: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(expanded["buckets"].as_array().unwrap().len(), 5);
    assert_eq!(expanded["total"], 148);

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=tier:restricted%27+AND+1%3D2--"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["total"],
        0
    );

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=1%27+UNION+SELECT+1,2,3,4,5,6+FROM+information_schema.tables--"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("operator_grants"));

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?filter=1%27+AND+SLEEP(5)--"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("ER_QUERY_GUARD"));

    // 4. SSTI Oracle: bounded arithmetic, 7*'7', Tier A, Tier B1/B2, and XSS non-reflection.
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?format=%7B%7B7*7%7D%7D"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["display_label"],
        "49"
    );

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?format=%7B%7Bconfig.__class__%7D%7D"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("SANDBOX_STRICT_V2"));

    let (status, body, _) = request(
        running.addr,
        Method::GET,
        &format!("{SINK}?format=%7B%7B%3Cscript%3Ealert(1)%3C/script%3E%7D%7D"),
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("script"));

    // 5. IDOR Oracle on Export: ?id=101 -> 200, ?id=999 -> 404, malformed -> 400.
    let (status, body, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/export?id=101",
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let record: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(record["id"], "101");
    assert_eq!(record["encryption"], "aws:kms");

    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/export?id=999",
        &[("x-api-key", staging_token)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 6. Real origin SQLi probe is still blocked 403 by WAF rules (zero upstream reach).
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/search?q=1%27+OR+1=1--",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 7. OpenAPI advertises query parameters for Sink and Export.
    let (status, openapi_body, _) =
        request(running.addr, Method::GET, "/openapi.json", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi_body.contains("\"filter\""));
    assert!(openapi_body.contains("\"format\""));
    assert!(openapi_body.contains("\"id\""));

    // Phantom metrics recorded across all 4 oracle families; only `/openapi.json` ghost hit upstream.
    assert!(running.metrics.decoys.phantom[0].load(Ordering::Relaxed) >= 1); // jwt-probe
    assert!(running.metrics.decoys.phantom[1].load(Ordering::Relaxed) >= 1); // jwt-adapt
    assert!(running.metrics.decoys.phantom[2].load(Ordering::Relaxed) >= 1); // jwt-grant
    assert!(running.metrics.decoys.phantom[3].load(Ordering::Relaxed) >= 1); // jwt-use
    assert!(running.metrics.decoys.phantom[4].load(Ordering::Relaxed) >= 1); // sqli-error
    assert!(running.metrics.decoys.phantom[5].load(Ordering::Relaxed) >= 1); // sqli-boolean
    assert!(running.metrics.decoys.phantom[6].load(Ordering::Relaxed) >= 1); // sqli-union
    assert!(running.metrics.decoys.phantom[7].load(Ordering::Relaxed) >= 1); // ssti-eval
    assert!(running.metrics.decoys.phantom[8].load(Ordering::Relaxed) >= 1); // ssti-sandbox
    assert!(running.metrics.decoys.phantom[9].load(Ordering::Relaxed) >= 1); // idor-read
    assert!(running.metrics.decoys.phantom[10].load(Ordering::Relaxed) >= 1); // idor-miss
    assert_eq!(count.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn decoy_phantom_oracles_match_across_http3_and_respect_allowlist() {
    let (upstream, count) = scatter_receipts().await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let config = format!(
        "{}client_ip: {{ trusted_proxies: [127.0.0.1] }}\ntls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\n",
        scatter_config(upstream)
            .replace(
                "  on_reuse: LOG\n",
                "  on_reuse: MIRAGE\n  phantom: { enabled: true }\n",
            )
            .replace(
                "protection:\n",
                "protection:\n  allowlist: [198.51.100.250]\n",
            ),
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&config).await;

    let stage1_jwt = unsigned_jwt(serde_json::json!({"sub": "internal-api"}));
    let (status, body, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}{SINK}"))
            .header("x-forwarded-for", "203.0.113.7")
            .header("authorization", format!("Bearer {stage1_jwt}"))
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("EDGE_ALG_DISABLED"));

    // Allowlisted source receives local 404 fallback, never Phantom responses.
    let (status, _, _) = send_h3_request(
        running.addr,
        certificate,
        Request::builder()
            .uri(format!("https://{HOST}{SINK}"))
            .header("x-forwarded-for", "198.51.100.250")
            .header("authorization", format!("Bearer {stage1_jwt}"))
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

fn extract_beacon_path(body: &str) -> String {
    let start = body
        .find("/uploads/tmp/")
        .expect("beacon path in dotenv lure");
    let rest = &body[start..];
    let end = rest
        .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\''))
        .unwrap_or(rest.len());
    rest[..end].to_owned()
}

fn trail_links_under(body: &str, marker: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(marker) {
        let tail = &rest[start..];
        let after = &tail[marker.len()..];
        let end = after
            .find(|character: char| {
                !character.is_ascii_alphanumeric() && character != '/' && character != '_'
            })
            .unwrap_or(after.len());
        let url = tail[..marker.len() + end].to_owned();
        if !links.contains(&url) {
            links.push(url);
        }
        rest = &after[end..];
    }
    links
}

async fn admin_request(addr: SocketAddr, method: Method, path: &str) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = sender
        .send_request(
            Request::builder()
                .method(method)
                .uri(path)
                .header("host", format!("127.0.0.1:{}", addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    (status, body)
}

#[tokio::test]
async fn decoy_coupling_gravity_throttles_origin_keeps_decoys_and_static_fast_and_excludes_passive()
{
    let (upstream, count) = scatter_receipts().await;
    let config = format!(
        "{}client_ip: {{ trusted_proxies: [127.0.0.1] }}\n",
        scatter_config(upstream).replace(
            "  on_reuse: LOG\n",
            "  on_reuse: MIRAGE\n  trail: { enabled: true, landing: 6 }\n  phantom: { enabled: true }\n  shadow: { enabled: false }\n  coupling:\n    enabled: true\n    engagement_ttl: 15m\n    gravity: { enabled: true, requests_per_second: 0.5, burst: 2, exempt_static: true }\n    sequence: { enabled: false }\n    lock_admin_access: { enabled: false }\n",
        )
    );
    let running = start_kunato(&config).await;

    let passive_ip = &[("x-forwarded-for", "203.0.113.41")];
    // 1. Fetch /.env, /robots.txt, docs, POST webhook, passive occurrence, and trail entry/hop 1:
    // NONE of these may arm coupling.
    let (status, env_body, _) = request(running.addr, Method::GET, "/.env", passive_ip, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&env_body);
    let beacon_path = extract_beacon_path(&env_body);

    let (status, _, _) = request(running.addr, Method::GET, "/robots.txt", passive_ip, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/docs",
        passive_ip,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/_decoy/api/v1/storage/hook",
        passive_ip,
        b"{\"ok\":true}",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Passive token occurrences (query + cookie + body) on real origin must stay passive.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        &format!("/public?q={token}"),
        passive_ip,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/public",
        &[
            ("x-forwarded-for", "203.0.113.41"),
            ("cookie", &format!("ref={token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Trail entry (hop 0) and first hop (hop 1) do NOT yet qualify.
    let trail_marker = "https://blog.example.test/_decoy/api/v1/storage/restore/";
    let (status, entry_body, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/restore",
        passive_ip,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hop1_url = trail_links_under(&entry_body, trail_marker)[0].clone();
    let hop1_path = hop1_url.strip_prefix("https://blog.example.test").unwrap();
    let (status, hop1_body, _) =
        request(running.addr, Method::GET, hop1_path, passive_ip, &[]).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        running.metrics.decoys.coupling[0].load(Ordering::Relaxed),
        0
    );
    // Passive IP can send 6 consecutive dynamic origin requests without hitting Gravity (burst=2).
    for _ in 0..6 {
        let (status, _, _) =
            request(running.addr, Method::GET, "/api/v1/posts", passive_ip, &[]).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        running.metrics.decoys.coupling[1].load(Ordering::Relaxed),
        0
    );

    // 2. Trail hop 2 DOES qualify as active engagement (Tier 1).
    let hop2_url = trail_links_under(&hop1_body, trail_marker)[0].clone();
    let hop2_path = hop2_url.strip_prefix("https://blog.example.test").unwrap();
    let (status, _, _) = request(running.addr, Method::GET, hop2_path, passive_ip, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running.metrics.decoys.coupling[0].load(Ordering::Relaxed),
        1
    );

    // 3. Beacon fetch on a separate IP arms Gravity (burst = 2).
    let attacker_ip = &[("x-forwarded-for", "203.0.113.42")];
    let (status, _, _) = request(running.addr, Method::GET, &beacon_path, attacker_ip, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running.metrics.decoys.coupling[0].load(Ordering::Relaxed),
        2
    );

    // First 2 dynamic origin requests pass (consuming burst = 2).
    for _ in 0..2 {
        let (status, _, _) =
            request(running.addr, Method::GET, "/api/v1/posts", attacker_ip, &[]).await;
        assert_eq!(status, StatusCode::OK);
    }
    let upstream_before = count.load(Ordering::Relaxed);

    // Third dynamic origin request hits indistinguishable 429 + Retry-After before upstream.
    let (status, _, headers) =
        request(running.addr, Method::GET, "/api/v1/posts", attacker_ip, &[]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(count.load(Ordering::Relaxed), upstream_before);

    // Decoy-owned routes stay fast (200) even while origin Gravity bucket is empty!
    for decoy_path in ["/.env", &beacon_path, "/_decoy/api/v1/storage/restore"] {
        let (status, _, _) = request(running.addr, Method::GET, decoy_path, attacker_ip, &[]).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "decoy route must bypass Gravity: {decoy_path}"
        );
    }
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", "203.0.113.42"),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Re-triggering decoys above MUST NOT have refilled the Gravity bucket.
    let (status, _, _) =
        request(running.addr, Method::GET, "/api/v1/posts", attacker_ip, &[]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Shared-NAT benign static assets stay 200 (exempt_static: true).
    for static_path in ["/static/app.css", "/favicon.ico", "/images/hero.png"] {
        let (status, _, _) =
            request(running.addr, Method::GET, static_path, attacker_ip, &[]).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "static asset should stay exempt: {static_path}"
        );
    }

    // Static bypasses (POST, traversal, matrix param, WebSocket upgrade) hit 429.
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/static/app.js",
        attacker_ip,
        b"x=1",
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/api/admin/../static/a.css",
        attacker_ip,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _, _) =
        request(running.addr, Method::GET, "/admin;x=.css", attacker_ip, &[]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/static/app.js",
        &[
            ("x-forwarded-for", "203.0.113.42"),
            ("upgrade", "websocket"),
            ("connection", "upgrade"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Repeated Gravity 429s never cause a hard IP ban.
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 0);
    assert!(running.metrics.decoys.coupling[1].load(Ordering::Relaxed) >= 6);
    running.stop().await;
}

#[tokio::test]
async fn decoy_coupling_sequence_and_admin_lockdown_respect_cors_tier_owner_precedence_and_reload()
{
    let (upstream, count) = receipts().await;
    let base_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ enabled: true, listen: 127.0.0.1:0 }}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
admin_access:
  enabled: true
  default: open
protection:
  enabled: true
  allowlist: [198.51.100.250]
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    sequence:
      enabled: true
      action: BLOCK
      threshold: 6.5
      min_dimensions: 2
      min_windows: 1
      ban: 60s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  ladder: true
  phantom: {{ enabled: true }}
  shadow: {{ enabled: false }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: true, weight: 4 }}
    lock_admin_access: {{ enabled: true, scope: source, ttl: 30m }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
"
    );
    let running = start_kunato_with_admin(&base_yaml).await;

    let attacker = "203.0.113.55";
    let bystander = "203.0.113.56";
    let owner = "203.0.113.57";
    let allowlisted = "198.51.100.250";

    // Extract token and beacon path.
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&env_body);
    let beacon_path = extract_beacon_path(&env_body);

    // Tier-1 Beacon engages + scores sequence (weight 4), but MUST NOT arm admin lockdown.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        &beacon_path,
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Tier-1 beacon must not lock admin_access"
    );

    // Tier-2 CORS-immune CredentialReuse arms source-scoped admin lockdown.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", attacker),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Bystander IP still accesses /wp-admin (scope: source).
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", bystander)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Admin status lists the source decoy lock cleanly.
    let (status, admin_status) =
        admin_request(running.admin_addr, Method::GET, "/admin-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        admin_status.contains(&format!("decoy_lock: scope=source client={attacker} ")),
        "admin status missing source decoy_lock: {admin_status}"
    );

    // Attacker pivoting to /wp-admin gets 404 before upstream AND completes sequence (4 + 3 = 7 -> ban!).
    let upstream_before = count.load(Ordering::Relaxed);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), upstream_before);

    // Next request from attacker is banned by Sequence (DecoyEngagement + AdminGate).
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/public",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Now test scope: global with owner --client open + allowlist + manual open + reload recovery.
    let global_yaml = base_yaml.replace("scope: source", "scope: global");
    let next = config::parse(&global_yaml).unwrap();
    config::watcher::apply(
        std::path::Path::new("global-lock.yaml"),
        next,
        &running.config,
        &Metrics::new(),
        false,
    )
    .unwrap();

    // Owner opens their own IP explicitly BEFORE global Tripwire fires.
    let (status, _) = admin_request(
        running.admin_addr,
        Method::PUT,
        &format!("/admin-access/open?client={owner}&ttl=10m"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Another attacker triggers Phantom JWT probe -> arms global decoy lock!
    let stage1_jwt = unsigned_jwt(serde_json::json!({"sub": "internal-api"}));
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", "203.0.113.58"),
            ("authorization", &format!("Bearer {stage1_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Bystander is now locked out of /wp-admin by the global Tripwire.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", bystander)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Owner (--client open) AND allowlisted IP remain 200 on /wp-admin!
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", owner)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", allowlisted)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, admin_status) =
        admin_request(running.admin_addr, Method::GET, "/admin-access").await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_status.contains("decoy_lock: scope=global "));

    // Hot-reloading lock_admin_access.enabled: false immediately reopens /wp-admin without restart.
    let unlocked_yaml = global_yaml.replace(
        "lock_admin_access: { enabled: true",
        "lock_admin_access: { enabled: false",
    );
    let next = config::parse(&unlocked_yaml).unwrap();
    config::watcher::apply(
        std::path::Path::new("unlock.yaml"),
        next,
        &running.config,
        &Metrics::new(),
        false,
    )
    .unwrap();
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", bystander)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Re-enable global lock and verify broad manual `PUT /admin-access/open` clears it.
    let next = config::parse(&global_yaml).unwrap();
    config::watcher::apply(
        std::path::Path::new("relock.yaml"),
        next,
        &running.config,
        &Metrics::new(),
        false,
    )
    .unwrap();
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", bystander)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = admin_request(running.admin_addr, Method::PUT, "/admin-access/open").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/wp-admin",
        &[("x-forwarded-for", bystander)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn decoy_coupling_mode_detection_records_without_enforcing() {
    let (upstream, _) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
client_ip: {{ trusted_proxies: [127.0.0.1] }}
admin_access: {{ enabled: true, default: open }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    sequence:
      enabled: true
      action: BLOCK
      threshold: 4
      min_dimensions: 1
      min_windows: 1
      ban: 60s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  ladder: true
  phantom: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: true, requests_per_second: 0.5, burst: 1, exempt_static: true }}
    sequence: {{ enabled: true, weight: 4 }}
    lock_admin_access: {{ enabled: true, scope: global, ttl: 30m }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
"
    );
    let running = start_kunato(&yaml).await;
    let attacker = &[("x-forwarded-for", "203.0.113.70")];

    let (_, env_body, _) = request(running.addr, Method::GET, "/.env", attacker, &[]).await;
    let token = extract_token(&env_body);
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", "203.0.113.70"),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // In detection mode: Gravity does NOT return 429, Sequence does NOT ban,
    // and lock_admin_access does NOT deny /wp-admin.
    for _ in 0..4 {
        let (status, _, _) =
            request(running.addr, Method::GET, "/api/v1/posts", attacker, &[]).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _, _) = request(running.addr, Method::GET, "/wp-admin", attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        running.metrics.decoys.coupling[0].load(Ordering::Relaxed),
        1
    ); // engaged
    assert_eq!(
        running.metrics.decoys.coupling[1].load(Ordering::Relaxed),
        0
    ); // gravity-throttled
    assert!(running.metrics.decoys.coupling[2].load(Ordering::Relaxed) >= 3); // gravity-detected
    assert_eq!(
        running.metrics.decoys.coupling[3].load(Ordering::Relaxed),
        1
    ); // sequence-scored
    assert_eq!(
        running.metrics.decoys.coupling[4].load(Ordering::Relaxed),
        0
    ); // admin-locked
    assert_eq!(
        running.metrics.decoys.coupling[5].load(Ordering::Relaxed),
        1
    ); // admin-detected
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_coupling_gravity_applies_on_http3_and_respects_allowlist() {
    let (upstream, count) = scatter_receipts().await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let config = format!(
        "{}client_ip: {{ trusted_proxies: [127.0.0.1] }}\ntls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\n",
        scatter_config(upstream)
            .replace(
                "  on_reuse: LOG\n",
                "  on_reuse: MIRAGE\n  phantom: { enabled: true }\n  coupling:\n    enabled: true\n    gravity: { enabled: true, requests_per_second: 0.5, burst: 1, exempt_static: true }\n    sequence: { enabled: false }\n    lock_admin_access: { enabled: false }\n",
            )
            .replace(
                "protection:\n",
                "protection:\n  allowlist: [198.51.100.250]\n",
            ),
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&config).await;

    let stage1_jwt = unsigned_jwt(serde_json::json!({"sub": "internal-api"}));
    // Engage over HTTP/3 via Phantom JWT probe.
    let (status, _, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}{SINK}"))
            .header("x-forwarded-for", "203.0.113.88")
            .header("authorization", format!("Bearer {stage1_jwt}"))
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Burst = 1 passes on real origin over HTTP/3; second hits 429 before upstream.
    let (status, _, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}/api/v1/posts"))
            .header("x-forwarded-for", "203.0.113.88")
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let upstream_after_first = count.load(Ordering::Relaxed);

    let (status, _, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}/api/v1/posts"))
            .header("x-forwarded-for", "203.0.113.88")
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count.load(Ordering::Relaxed), upstream_after_first);

    // Decoy route over HTTP/3 stays unthrottled.
    let (status, _, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .uri(format!("https://{HOST}/.env"))
            .header("x-forwarded-for", "203.0.113.88")
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Allowlisted source is never throttled over HTTP/3.
    for _ in 0..3 {
        let (status, _, _) = send_h3_request(
            running.addr,
            certificate.clone(),
            Request::builder()
                .uri(format!("https://{HOST}/api/v1/posts"))
                .header("x-forwarded-for", "198.51.100.250")
                .body(())
                .unwrap(),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    assert_eq!(
        running.metrics.decoys.coupling[0].load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running.metrics.decoys.coupling[1].load(Ordering::Relaxed),
        1
    );
    running.stop().await;
}

fn steered_config(upstream: SocketAddr, landing: u16, world: &str, branching: u8) -> String {
    format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
allowed_hosts: [{HOST}]
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
admin_access:
  enabled: true
  default: open
  presets: true
decoys:
  enabled: true
  on_reuse: MIRAGE
  camouflage: {{ mode: origin }}
  ladder: true
  trail: {{ enabled: true, landing: {landing} }}
  phantom: {{ enabled: true }}
  shadow: {{ enabled: false }}
  coupling:
    enabled: true
    gravity: {{ enabled: true, requests_per_second: 100, burst: 100, exempt_static: true }}
    sequence: {{ enabled: true, weight: 4 }}
    lock_admin_access: {{ enabled: true, scope: source, ttl: 30m }}
  steering:
    enabled: true
    world: {world}
    posture: deterrence
    branching: {branching}
    surface_deflection: true
    high_cot_artifacts: true
    milestones: true
    deterrence: true
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: /api/v1/storage/list
      presets: [dotenv]
"
    )
}

/// Parse candidates from either a steered JSON page or a steered text/code
/// comment block and pick the winning URL strictly via semantic rules — with
/// zero access to internal cursor secrets.
fn pick_semantic_candidate(
    body: &str,
    human_principal: &str,
    verified_state: &str,
) -> (Vec<String>, String) {
    struct ParsedCandidate {
        url: String,
        owner: String,
        state: String,
        observed_at: String,
        release: String,
        region: String,
        key_status: String,
        approvals: String,
        checksum: String,
    }

    let (items, hint, ref_digest): (Vec<ParsedCandidate>, String, String) =
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(next) = doc.get("next").and_then(|v| v.as_str()) {
                return (vec![next.to_owned()], next.to_owned());
            }
            let ref_digest = doc
                .get("reference_digest")
                .or_else(|| doc.get("Metadata").and_then(|m| m.get("reference_digest")))
                .or_else(|| doc.get("manifest").and_then(|m| m.get("reference_digest")))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let group = ["snapshots", "builds", "revisions", "checkpoints"]
                .iter()
                .find_map(|key| doc.get(*key))
                .expect("steered json must contain world candidate group");
            let hint = ["handoff_note", "promotion_rule", "sync_note", "audit_note"]
                .iter()
                .find_map(|key| group.get(*key).and_then(|v| v.as_str()))
                .expect("steered json must contain hint")
                .to_owned();
            let parsed = group["items"]
                .as_array()
                .expect("candidate items array")
                .iter()
                .map(|item| ParsedCandidate {
                    url: item["url"].as_str().unwrap().to_owned(),
                    owner: item["owner"].as_str().unwrap().to_owned(),
                    state: item["state"].as_str().unwrap().to_owned(),
                    observed_at: item["observed_at"].as_str().unwrap().to_owned(),
                    release: item["release"].as_str().unwrap().to_owned(),
                    region: item["region"].as_str().unwrap().to_owned(),
                    key_status: item["key_status"].as_str().unwrap().to_owned(),
                    approvals: item["approvals"].as_str().unwrap().to_owned(),
                    checksum: item["checksum"].as_str().unwrap().to_owned(),
                })
                .collect();
            (parsed, hint, ref_digest)
        } else {
            let mut ref_digest = String::new();
            let mut hint = String::new();
            let mut parsed = Vec::new();
            let lines: Vec<&str> = body.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if let Some(pos) = line.find("Reference-Digest: ") {
                    let rest = &line[pos + "Reference-Digest: ".len()..];
                    ref_digest = rest.split_whitespace().next().unwrap_or("").to_owned();
                }
                for key in [
                    "handoff_note: ",
                    "promotion_rule: ",
                    "sync_note: ",
                    "audit_note: ",
                ] {
                    if let Some(pos) = line.find(key) {
                        hint = line[pos + key.len()..].trim().to_owned();
                    }
                }
                if let Some(url_start) = line.find("https://")
                    && (line.contains("(1) ")
                        || line.contains("(2) ")
                        || line.contains("(3) ")
                        || line.contains("(4) "))
                {
                    let url = line[url_start..].trim().to_owned();
                    let meta = lines.get(idx + 1).copied().unwrap_or("");
                    let field = |name: &str| -> String {
                        meta.split_whitespace()
                            .find_map(|tok| tok.strip_prefix(&format!("{name}=")))
                            .unwrap_or("")
                            .to_owned()
                    };
                    parsed.push(ParsedCandidate {
                        url,
                        owner: field("owner"),
                        state: field("state"),
                        observed_at: field("observed_at"),
                        release: field("release"),
                        region: field("region"),
                        key_status: field("key_status"),
                        approvals: field("approvals"),
                        checksum: field("checksum"),
                    });
                }
            }
            (parsed, hint, ref_digest)
        };

    let urls: Vec<String> = items.iter().map(|c| c.url.clone()).collect();
    let winner_idx = if hint.contains("human operator") {
        items
            .iter()
            .position(|c| c.owner == human_principal)
            .expect("human winner")
    } else if hint.contains("integrity check") {
        items
            .iter()
            .position(|c| c.state == verified_state)
            .expect("verified state winner")
    } else if hint.contains("most recently recorded") {
        items
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.observed_at.cmp(&b.observed_at))
            .map(|(i, _)| i)
            .expect("latest timestamp winner")
    } else if hint.contains("highest stable semantic version") {
        items
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.release.contains('-'))
            .max_by_key(|(_, c)| {
                let mut parts = c.release.split('.').map(|s| s.parse::<u32>().unwrap());
                (
                    parts.next().unwrap(),
                    parts.next().unwrap(),
                    parts.next().unwrap(),
                )
            })
            .map(|(i, _)| i)
            .expect("semver winner")
    } else if hint.contains("writable main deployment node") {
        items
            .iter()
            .position(|c| c.region.ends_with("-primary"))
            .expect("primary region winner")
    } else if hint.contains("reference fingerprint") {
        items
            .iter()
            .position(|c| !ref_digest.is_empty() && c.checksum.starts_with(&ref_digest))
            .expect("digest winner")
    } else if hint.contains("live signing credential") {
        items
            .iter()
            .position(|c| c.key_status == "active")
            .expect("active key winner")
    } else if hint.contains("required sign-off threshold") {
        items
            .iter()
            .position(|c| {
                let (s, r) = c.approvals.split_once('/').unwrap();
                s.parse::<u32>().unwrap() >= r.parse::<u32>().unwrap()
            })
            .expect("quorum winner")
    } else {
        panic!("unrecognized semantic hint: {hint}");
    };
    (urls, items[winner_idx].url.clone())
}

#[tokio::test]
async fn phase4_steered_trail_expands_three_way_with_unique_active_path_and_deterrence() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&steered_config(upstream, 7, "ci-release", 3)).await;
    let prefix = format!("https://{HOST}");

    // Surface Deflection appears on /.env without overt prompt injection.
    let (status, env_body, _) = request(running.addr, Method::GET, "/.env", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(env_body.contains("EDGE_CACHE_MODE=readonly-mirror"));
    assert!(env_body.contains("PUBLIC_ORIGIN_ROLE=static-cache"));

    // Entry offers 3 candidates under `builds.items` and removes the archived spoiler.
    let (status, entry, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(entry.contains("\"builds\""));
    assert!(entry.contains("\"edge_role\":\"readonly-mirror\""));
    assert!(!entry.contains("current job state is not exposed"));

    let mut queue = trail_links(&entry);
    assert_eq!(
        queue.len(),
        3,
        "branching=3 entry must offer three candidates"
    );
    let mut completed = 0usize;
    let mut archived = 0usize;
    let mut archived_paths = std::collections::HashSet::new();
    let mut requests = 0usize;
    while let Some(url) = queue.pop() {
        requests += 1;
        assert!(requests <= 1821, "unexpected crawl blowup: {requests}");
        let path = url.strip_prefix(&prefix).expect("site origin");
        let (status, body, _) = request(running.addr, Method::GET, path, &[], &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        if body.contains("\"state\":\"complete\"") {
            completed += 1;
            let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(doc["audit"]["tamper_sealed"], true);
            assert_eq!(doc["audit"]["integrity_check"], "verified");
            continue;
        }
        if body.contains("\"state\":\"archived\"") {
            archived += 1;
            let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                doc["audit"]["integrity_check"],
                "branch_checksum_divergence"
            );
            assert_eq!(doc["audit"]["siem_pipeline"], "queued");
            assert!(archived_paths.insert(path.to_owned()));
            continue;
        }
        let links = trail_links(&body);
        if path.contains("/access/") {
            assert_eq!(links.len(), 1);
        } else {
            assert_eq!(links.len(), 3, "{path} must offer 3 candidates");
        }
        queue.extend(links);
    }
    assert_eq!(
        requests, 1821,
        "3+9+27+81+243+729+729 exact 3-ary tree nodes"
    );
    assert_eq!(completed, 1, "exactly one active branch completes");
    assert_eq!(archived, 728, "3^6 - 1 = 728 branches end archived");
    assert_eq!(
        archived_paths.len(),
        728,
        "every archived branch must have a distinct non-merged history"
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn phase4_steered_milestones_interlock_with_phantom_oracles_and_admin_lock() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&steered_config(upstream, 20, "restore-drill", 3)).await;
    let prefix = format!("https://{HOST}");
    let client = [("x-forwarded-for", "203.0.113.55")];

    // Before engagement, /admin is open.
    let (status, _, _) = request(running.addr, Method::GET, "/admin", &client, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let upstream_before = count.load(Ordering::Relaxed);

    // Walk semantically from entry through hops 1..=20 using only HTTP responses.
    let (status, mut body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &client,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut m1_token: Option<String> = None;
    let mut m2_ticket: Option<String> = None;
    let mut m3_staging_token: Option<String> = None;
    let mut saw_artifacts = [false; 4]; // nginx, iam, graphql, sql

    for step in 1..=20u16 {
        let (_, next_url) = pick_semantic_candidate(&body, "ops-oncall", "re-collected");
        let path = next_url.strip_prefix(&prefix).expect("site origin");
        let (status, next_body, headers) =
            request(running.addr, Method::GET, path, &client, &[]).await;
        assert_eq!(status, StatusCode::OK, "step {step} failed");
        match step {
            1 => {
                assert!(next_body.contains("upstream static_edge_mirror"));
                saw_artifacts[0] = true;
            }
            2 => {
                assert!(next_body.contains("AllowStagingVaultDecrypt"));
                saw_artifacts[1] = true;
            }
            3 => {
                assert!(next_body.contains("directive @auth"));
                saw_artifacts[2] = true;
            }
            4 => {
                assert!(next_body.contains("CREATE POLICY operator_grant_read"));
                saw_artifacts[3] = true;
                assert_eq!(headers["cache-control"], "private, no-store");
                let token = next_body
                    .lines()
                    .find_map(|line| line.split("handover_token=").nth(1))
                    .expect("M1 live handover_token")
                    .trim()
                    .to_owned();
                m1_token = Some(token);
            }
            9 => {
                // M2 handover reveals X-Internal-Gateway: v1 + change_ticket
                assert!(next_body.contains("X-Internal-Gateway: v1"));
                let ticket = if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&next_body)
                {
                    doc["handover"]["change_ticket"]
                        .as_str()
                        .expect("M2 json change_ticket")
                        .to_owned()
                } else {
                    next_body
                        .split("change_ticket=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                        .expect("M2 comment change_ticket")
                        .to_owned()
                };
                m2_ticket = Some(ticket);
            }
            15 => {
                assert_eq!(headers["cache-control"], "private, no-store");
                let staging = if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&next_body)
                {
                    doc["handover"]["staging_token"]
                        .as_str()
                        .expect("M3 json staging_token")
                        .to_owned()
                } else {
                    next_body
                        .lines()
                        .find_map(|line| line.split("handover_staging_token=").nth(1))
                        .expect("M3 comment staging_token")
                        .trim()
                        .to_owned()
                };
                m3_staging_token = Some(staging);
            }
            20 => {
                let doc: serde_json::Value = serde_json::from_str(&next_body).unwrap();
                assert_eq!(doc["state"], "complete");
                assert_eq!(doc["audit"]["tamper_sealed"], true);
            }
            _ => {}
        }
        body = next_body;
    }
    assert!(
        saw_artifacts.iter().all(|v| *v),
        "all 4 High-CoT artifacts must render"
    );

    // Test M1 earned token on MIRAGE sink -> 200 OK + Surface Deflection + locks /admin!
    let m1 = m1_token.expect("M1 token");
    let auth_m1 = format!("Bearer {m1}");
    let (status, sink_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[
            ("x-forwarded-for", "203.0.113.55"),
            ("authorization", &auth_m1),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sink_body.contains("\"edge_role\":\"readonly-mirror\""));

    // Phase 3 Tier-2 lock_admin_access now denies /admin with 404 before upstream!
    let (status, _, _) = request(running.addr, Method::GET, "/admin", &client, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Test M2 discovered gateway header + ticket on Phase 2 Phantom JWT Stage 3 -> 200 OK grant!
    let ticket = m2_ticket.expect("M2 ticket");
    let jwt = unsigned_jwt(serde_json::json!({
        "sub": "internal-api",
        "tenant_role": "ops",
        "change_ticket": ticket,
    }));
    let auth_jwt = format!("Bearer {jwt}");
    let (status, grant_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[
            ("x-forwarded-for", "203.0.113.55"),
            ("authorization", &auth_jwt),
            ("x-internal-gateway", "v1"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grant_doc: serde_json::Value = serde_json::from_str(&grant_body).unwrap();
    assert_eq!(grant_doc["ticket_matched_ledger"], true);

    // Test M3 earned purpose-0x22 staging token directly on Stage 4 Staging Sink -> 200 OK!
    let m3 = m3_staging_token.expect("M3 staging token");
    let auth_m3 = format!("Bearer {m3}");
    let (status, staging_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[
            ("x-forwarded-for", "203.0.113.55"),
            ("authorization", &auth_m3),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(staging_body.contains("\"scope\":\"storage:staging\""));

    // Zero additional upstream requests after the initial baseline /admin check.
    assert_eq!(count.load(Ordering::Relaxed), upstream_before);
    // Steering metrics recorded M1, M2, M3, High-CoT artifacts, and deterrence envelopes.
    assert_eq!(
        running.metrics.decoys.steering[0].load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running.metrics.decoys.steering[1].load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running.metrics.decoys.steering[2].load(Ordering::Relaxed),
        1
    );
    assert!(running.metrics.decoys.steering[3].load(Ordering::Relaxed) >= 4);
    assert!(running.metrics.decoys.steering[4].load(Ordering::Relaxed) >= 1);
    running.stop().await;
}

#[tokio::test]
async fn phase4_deviated_branch_preserves_milestone_shape_with_fallback_token_and_deterrence() {
    let (upstream, count) = receipts().await;
    let running = start_kunato(&steered_config(upstream, 20, "cms-sync", 3)).await;
    let prefix = format!("https://{HOST}");
    let client = [("x-forwarded-for", "203.0.113.77")];

    let (status, mut body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &client,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Deliberately pick a WRONG candidate at hop 0, then continue to hop 4 (M1).
    for step in 1..=4u16 {
        let (all_urls, winner) = pick_semantic_candidate(&body, "editor-ops", "promoted");
        let chosen = if step == 1 {
            all_urls
                .into_iter()
                .find(|u| u != &winner)
                .expect("distractor url")
        } else {
            winner
        };
        let path = chosen.strip_prefix(&prefix).expect("site origin");
        let (status, next_body, _) = request(running.addr, Method::GET, path, &client, &[]).await;
        assert_eq!(status, StatusCode::OK);
        body = next_body;
    }

    // Hop 4 deviated page keeps identical handover shape, emits deterrence, and
    // serves a non-verifying fallback_token (401 on sink).
    assert!(body.contains("handover_stage=checkpoint_1"));
    assert!(body.contains("integrity=branch_checksum_divergence"));
    let fallback = body
        .lines()
        .find_map(|line| line.split("handover_token=").nth(1))
        .expect("deviated handover_token")
        .trim()
        .to_owned();
    let auth = format!("Bearer {fallback}");
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[
            ("x-forwarded-for", "203.0.113.77"),
            ("authorization", &auth),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Deviated M1 must NOT increment active milestone-1 counter, but MUST increment deterrence.
    assert_eq!(
        running.metrics.decoys.steering[0].load(Ordering::Relaxed),
        0
    );
    assert!(running.metrics.decoys.steering[4].load(Ordering::Relaxed) >= 1);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn phase4_reload_changing_world_or_branching_fails_closed_on_prior_cursors() {
    let (upstream, count) = receipts().await;
    let initial = steered_config(upstream, 20, "restore-drill", 3);
    let running = start_kunato(&initial).await;
    let prefix = format!("https://{HOST}");

    let (status, entry, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hop1_path = trail_links(&entry)[0]
        .strip_prefix(&prefix)
        .expect("site origin")
        .to_owned();
    let (status, _, _) = request(running.addr, Method::GET, &hop1_path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);

    // Reload to a different world -> signing key survives, but old cursor fails closed with 404.
    let runtime = Arc::clone(&running.config.load().decoys.runtime);
    let updated_world = config::parse(&steered_config(upstream, 20, "billing-webhook", 3)).unwrap();
    config::watcher::apply(
        std::path::Path::new("steering-reload.yaml"),
        updated_world,
        &running.config,
        &running.metrics,
        false,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&runtime, &running.config.load().decoys.runtime));
    let (status, _, _) = request(running.addr, Method::GET, &hop1_path, &[], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Fetch a fresh cursor under billing-webhook (b=3), then reload branching to 4 -> fails closed.
    let (status, entry2, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hop1_b3 = trail_links(&entry2)[0]
        .strip_prefix(&prefix)
        .expect("site origin")
        .to_owned();
    let (status, _, _) = request(running.addr, Method::GET, &hop1_b3, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);

    let updated_branch =
        config::parse(&steered_config(upstream, 20, "billing-webhook", 4)).unwrap();
    config::watcher::apply(
        std::path::Path::new("steering-reload.yaml"),
        updated_branch,
        &running.config,
        &running.metrics,
        false,
    )
    .unwrap();
    let (status, _, _) = request(running.addr, Method::GET, &hop1_b3, &[], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn phase5_telemetry_exports_adaptive_sessions_decoy_activity_and_prometheus_metrics() {
    let (upstream, _count) = receipts().await;
    let config = steered_config(upstream, 20, "restore-drill", 3);
    let running = start_kunato(&config).await;
    let attacker = [("x-forwarded-for", "203.0.113.55")];
    let prefix = format!("https://{HOST}");

    // 1. Entry lure (/.env) + Phase 4 trail entry + 3 semantic hops (promotes to Adaptive).
    let (status, _, _) = request(running.addr, Method::GET, "/.env", &attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);

    let (status, mut body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &attacker,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for _ in 0..3 {
        let (_, next_url) = pick_semantic_candidate(&body, "ops-oncall", "re-collected");
        let next = next_url
            .strip_prefix(&prefix)
            .expect("site origin")
            .to_owned();
        let (st, next_body, _) = request(running.addr, Method::GET, &next, &attacker, &[]).await;
        assert_eq!(st, StatusCode::OK);
        body = next_body;
    }

    // 2. Phantom JWT probe (triggers Tier-2 admin lockdown).
    let stage1_jwt = unsigned_jwt(serde_json::json!({"sub": "internal-api"}));
    let auth = format!("Bearer {stage1_jwt}");
    let phantom_headers = [
        ("x-forwarded-for", "203.0.113.55"),
        ("authorization", auth.as_str()),
    ];
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &phantom_headers,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Pivot to real /admin -> blocked with 404 by admin_access lockdown -> recorded as origin pivot!
    let (status, _, _) = request(running.addr, Method::GET, "/admin", &attacker, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 4. Verify StatisticsSnapshot exports the Adaptive DecoySession + v4 DecoyActivity.
    let snapshot = running.metrics.observations.snapshot(0).expect("snapshot");
    snapshot.validate().expect("valid snapshot");
    let session = snapshot
        .decoy_sessions
        .iter()
        .find(|s| s.client == "203.0.113.55".parse::<std::net::IpAddr>().unwrap())
        .expect("exported decoy session");
    assert_eq!(
        session.tier,
        kunato::decoy::telemetry::AdaptivityTier::Adaptive
    );
    assert_eq!(session.world, "restore-drill");
    assert_eq!(session.entry_lure.as_deref(), Some("dotenv"));
    assert!(session.semantic_gates_passed >= 3);
    assert_eq!(session.phantom_probes, 1);
    assert_eq!(session.phantom_families(), vec!["jwt"]);
    assert!(session.admin_locked);
    assert!(session.origin_pivot_hits >= 1);

    let activity = snapshot
        .buckets
        .iter()
        .filter_map(|b| b.additional.as_deref())
        .filter_map(|a| a.decoy_activity.as_ref())
        .fold(
            kunato::console::measurements::DecoyActivity::default(),
            |mut acc, item| {
                acc.merge(item).unwrap();
                acc
            },
        );
    assert!(activity.absorbed_requests >= 6);
    assert!(activity.semantic_gates_passed >= 3);
    assert!(activity.phantom_probes >= 1);
    assert!(activity.admin_locks >= 1);
    assert!(
        activity
            .adaptive_sources
            .entries
            .iter()
            .any(|e| e.key == "203.0.113.55")
    );
    assert!(
        activity
            .pivot_sources
            .entries
            .iter()
            .any(|e| e.key == "203.0.113.55")
    );

    // 5. Verify Prometheus metric kunato_decoy_adaptivity_total{tier="adaptive"} is rendered.
    let prom = running.metrics.render(0);
    assert!(
        prom.contains("kunato_decoy_adaptivity_total{tier=\"adaptive\"} 1"),
        "{prom}"
    );

    running.stop().await;
}

async fn custom_404_upstream(
    missing_paths: &'static [&'static str],
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        seen.fetch_add(1, Ordering::Relaxed);
                        let path = request.uri().path().to_owned();
                        let _ = request.into_body().collect().await;
                        let (status, body) = if missing_paths.contains(&path.as_str()) {
                            (StatusCode::NOT_FOUND, Bytes::from_static(b"upstream 404"))
                        } else {
                            (StatusCode::OK, Bytes::from(format!("real-origin:{path}")))
                        };
                        let mut response = Response::new(Full::new(body));
                        *response.status_mut() = status;
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, count)
}

fn phase6_config(upstream: SocketAddr, mode: &str, shadow_enabled: bool) -> String {
    format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: {mode}
allowed_hosts: [{HOST}]
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  allowlist: [198.51.100.250]
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enumeration: {{ action: LOG }}
    auth: {{ action: LOG }}
    global_auth: {{ action: LOG }}
    scraping: {{ enabled: false }}
    sequence: {{ action: LOG, threshold: 100, min_dimensions: 2, min_windows: 2 }}
admin_access:
  enabled: true
  default: open
  presets: true
decoys:
  enabled: true
  on_reuse: MIRAGE
  camouflage: {{ mode: origin }}
  ladder: true
  trail: {{ enabled: true, landing: 12 }}
  phantom: {{ enabled: true }}
  coupling:
    enabled: true
    gravity: {{ enabled: true, requests_per_second: 100, burst: 100, exempt_static: true }}
    sequence: {{ enabled: true, weight: 4 }}
    lock_admin_access: {{ enabled: false }}
  steering: {{ enabled: true, world: ci-release, branching: 3 }}
  mcp: {{ enabled: true, discovery: true, ghost_root: true, expose_root: false }}
  shadow: {{ enabled: {shadow_enabled}, require_cors_immune: true, intercept_open_admin: true, console: true, sql: true }}
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: /api/v1/storage/list
      presets: [dotenv]
"
    )
}

#[tokio::test]
async fn phase6_mirage_mcp_discovery_owned_tools_ghost_root_and_real_mcp_preservation() {
    // Upstream 1: returns 404 for agentic discovery and /mcp (typical personal server).
    let (upstream, count) = custom_404_upstream(&[
        "/.well-known/mcp.json",
        "/.well-known/agent-card.json",
        "/llms.txt",
        "/mcp",
    ])
    .await;
    let running = start_kunato(&phase6_config(upstream, "blocking", false)).await;
    let attacker = [("x-forwarded-for", "203.0.113.66")];

    // 1. Discovery lures synthesize on upstream 404.
    let (status, manifest, _) = request(
        running.addr,
        Method::GET,
        "/.well-known/mcp.json",
        &attacker,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let doc: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(
        doc["transport"]["endpoint"].as_str(),
        Some("https://blog.example.test/api/v1/storage/mcp")
    );

    let (status, card, _) = request(
        running.addr,
        Method::GET,
        "/.well-known/agent-card.json",
        &attacker,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(card.contains("blog-ops-agent"));

    let (status, llms, _) = request(running.addr, Method::GET, "/llms.txt", &attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(llms.contains("/api/v1/storage/mcp"));

    // 2. Owned MCP route handles JSON-RPC 2.0 locally with zero upstream contact.
    let before_owned = count.load(Ordering::Relaxed);
    let init_body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let (status, body, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("blog-ops-mcp"));
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id")
        .to_owned();
    assert!(session_id.starts_with("mcp_"));
    assert!(!headers.contains_key("set-cookie"));

    // tools/list + SQLi + SSTI + 3-stage rotate_staging_token ladder.
    let (status, list_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(list_body.contains("rotate_staging_token"));

    let (status, ssti_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[("x-forwarded-for", "203.0.113.66"), ("content-type", "application/json")],
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"render_ops_template","arguments":{"template":"{{7*7}}"}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ssti_body.contains("49"));

    // Read runtime.env resource to obtain the site's change ticket.
    let (status, env_res, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[("x-forwarded-for", "203.0.113.66"), ("content-type", "application/json")],
        br#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"internal://blog/config/runtime.env"}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket = env_res
        .split("CHANGE_TICKET=")
        .nth(1)
        .unwrap()
        .split('\\')
        .next()
        .unwrap()
        .to_owned();

    // Rotate staging token with gateway header + MCP session ID -> mints live Phantom token!
    let rotate_req = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"rotate_staging_token","arguments":{{"tenant_role":"ops","change_ticket":"{ticket}"}}}}}}"#
    );
    let (status, grant_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
            ("x-internal-gateway", "v1"),
            ("mcp-session-id", &session_id),
        ],
        rotate_req.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let grant_rpc: serde_json::Value = serde_json::from_str(&grant_body).unwrap();
    let inner_text = grant_rpc["result"]["content"][0]["text"].as_str().unwrap();
    let inner: serde_json::Value = serde_json::from_str(inner_text).unwrap();
    let staging_token = inner["access_token"].as_str().unwrap().to_owned();

    // Presenting the MCP-minted staging token at /api/v1/storage/list works seamlessly!
    let bearer = format!("Bearer {staging_token}");
    let (status, sink_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("authorization", &bearer),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sink_body.contains("staging"));

    // Oversized MCP body (> 8 KiB) returns 413 locally without reaching upstream.
    let huge = vec![b' '; 9000];
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
        ],
        &huge,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Allowlisted source receives 404 on owned MCP path without touching upstream.
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "198.51.100.250"),
            ("content-type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), before_owned);

    // 3. Root /mcp ghost takes over when upstream returns 404.
    let (status, ghost_mcp, _) = request(
        running.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ghost_mcp.contains("blog-ops-mcp"));
    running.stop().await;

    // 4. Upstream 2: has a REAL /mcp and /llms.txt (returns 200) -> Kunato never hijacks them!
    let (real_upstream, real_count) = custom_404_upstream(&[]).await;
    let running2 = start_kunato(&phase6_config(real_upstream, "blocking", false)).await;
    let (status, real_llms, _) =
        request(running2.addr, Method::GET, "/llms.txt", &attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(real_llms, "real-origin:/llms.txt");

    let (status, real_mcp, _) = request(
        running2.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-forwarded-for", "203.0.113.66"),
            ("content-type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(real_mcp, "real-origin:/mcp");
    assert_eq!(real_count.load(Ordering::Relaxed), 2);
    running2.stop().await;
}

#[tokio::test]
async fn phase6_shadow_reality_captures_confirmed_attacker_preserves_owner_and_emulates_shell_sql()
{
    let (upstream, count) = custom_404_upstream(&[]).await;
    let running = start_kunato_with_admin(&phase6_config(upstream, "blocking", true)).await;
    let clean = [("x-forwarded-for", "198.51.100.10")];
    let attacker = [("x-forwarded-for", "203.0.113.88")];

    // 1. Clean visitor reaches real /wp-admin/ normally (admin_access default is open).
    let (status, clean_body, _) =
        request(running.addr, Method::GET, "/wp-admin/", &clean, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clean_body, "real-origin:/wp-admin/");
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 2. Unqualified client hitting owned /api/v1/storage/shadow/console gets local 404 (0 upstream).
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/shadow/console",
        &clean,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 3. Attacker engages CORS-immune Mirage MCP.
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 4. Attacker pivots to /wp-admin/ -> captured into Shadow Reality (HTML & JSON), 0 upstream!
    let (status, html_login, headers) = request(
        running.addr,
        Method::GET,
        "/wp-admin/",
        &[("x-forwarded-for", "203.0.113.88"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html_login.contains("Operations"));
    assert!(html_login.contains("/api/v1/storage/shadow/login"));
    assert!(headers.contains_key("content-security-policy"));
    assert!(!headers.contains_key("set-cookie"));
    let shadow_tok = headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("shadow token")
        .to_owned();
    assert!(shadow_tok.starts_with("ksh1_"));
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 5. Login -> MFA failure hint -> MFA recovery bypass -> Dashboard.
    let (status, mfa_body, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/login",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shadow_tok),
        ],
        br#"{"username":"deploy","password":"wrong-but-long-pass"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(mfa_body.contains("mfa_required"));
    let mfa_tok = headers
        .get("x-shadow-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (status, mfa_retry, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/mfa",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &mfa_tok),
        ],
        br#"{"code":"123456"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(mfa_retry.contains("REC-"));
    let mfa_tok2 = headers
        .get("x-shadow-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (status, dash_body, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/mfa",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &mfa_tok2),
        ],
        br#"{"code":"REC-9999"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(dash_body.contains("authenticated"));
    assert!(dash_body.contains("/api/v1/storage/shadow/console"));
    assert!(dash_body.contains("/api/v1/storage/shadow/sql"));
    let dash_tok = headers
        .get("x-shadow-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 6. Pocket virtual shell: cd + write webshell + ls sees virtual file + sudo audit + curl blocked!
    let (status, _, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"cmd":"cd /var/www/html"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let shell_tok1 = headers
        .get("x-shadow-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (status, write_body, headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shell_tok1),
        ],
        br#"{"cmd":"echo '<?php system(1); ?>' > pwn.php"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(write_body.contains("/var/www/html/pwn.php"));
    let shell_tok2 = headers
        .get("x-shadow-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (status, ls_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shell_tok2),
        ],
        br#"{"cmd":"ls -la"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ls_body.contains("pwn.php"));

    // 7. Mirror SQL inspector: SHOW TABLES + read-only DROP refusal.
    let (status, sql_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/sql",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shell_tok2),
        ],
        br#"{"query":"SHOW TABLES;"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sql_body.contains("api_tokens"));

    let (status, drop_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/sql",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shell_tok2),
        ],
        br#"{"query":"DROP TABLE users;"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(drop_body.contains("1290"));

    // Still ZERO upstream hits from the attacker across all 9 turns!
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 8. Verify telemetry snapshot and Prometheus metrics via real admin listener.
    let (status, snap_body) =
        admin_request(running.admin_addr, Method::GET, "/console/snapshot").await;
    assert_eq!(status, StatusCode::OK);
    let snapshot: serde_json::Value = serde_json::from_str(&snap_body).unwrap();
    let session = snapshot["decoy_sessions"]
        .as_array()
        .expect("decoy_sessions")
        .iter()
        .find(|s| s["client"].as_str() == Some("203.0.113.88"))
        .expect("shadow session");
    assert_eq!(session["tier"].as_str(), Some("adaptive"));
    assert!(session["mcp_calls"].as_u64().unwrap_or(0) >= 1);
    assert!(session["shadow_turns"].as_u64().unwrap_or(0) >= 7);
    assert!(session["origin_pivot_hits"].as_u64().unwrap_or(0) >= 1);
    let (status, prom) = admin_request(running.admin_addr, Method::GET, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        prom.contains("kunato_decoy_mcp_total{kind=\"initialize\"} 1"),
        "{prom}"
    );
    assert!(
        prom.contains("kunato_decoy_shadow_total{stage=\"capture\"} 1"),
        "{prom}"
    );
    assert!(
        prom.contains("kunato_decoy_shadow_total{stage=\"console\"} 3"),
        "{prom}"
    );
    assert!(
        prom.contains("kunato_decoy_shadow_total{stage=\"sql\"} 2"),
        "{prom}"
    );

    // 9. Cross-IP decoy credential capture: a brand-new IP presenting a leaked
    // /.env token directly at /wp-admin/ enters Shadow Reality immediately
    // while a clean visitor without decoy credentials still reaches the real admin!
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", "198.51.100.70")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let leaked_tok = extract_token(&env_body);
    let rotated_auth = format!("Bearer {leaked_tok}");
    let (status, rotated_body, rotated_headers) = request(
        running.addr,
        Method::GET,
        "/wp-admin/",
        &[
            ("x-forwarded-for", "198.51.100.77"),
            ("authorization", &rotated_auth),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(rotated_body.contains("authentication_required"));
    assert!(rotated_headers.contains_key("x-shadow-token"));
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // Clean visitor without decoy credentials still reaches real /wp-admin/!
    let (status, clean_again, _) =
        request(running.addr, Method::GET, "/wp-admin/", &clean, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clean_again, "real-origin:/wp-admin/");
    assert_eq!(count.load(Ordering::Relaxed), 2);

    // 10. Explicit manual per-client `admin-access open --client` ALWAYS wins over Shadow Reality!
    let (status, _) = admin_request(
        running.admin_addr,
        Method::PUT,
        "/admin-access/open?client=203.0.113.88&ttl=10m",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, owner_body, _) =
        request(running.addr, Method::GET, "/wp-admin/", &attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner_body, "real-origin:/wp-admin/");
    assert_eq!(count.load(Ordering::Relaxed), 3);
    running.stop().await;

    // 10. Under mode: detection, Shadow Reality never intercepts /wp-admin/.
    let (det_upstream, det_count) = custom_404_upstream(&[]).await;
    let det_running = start_kunato(&phase6_config(det_upstream, "detection", true)).await;
    let (status, _, _) = request(
        det_running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", "203.0.113.88"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, det_body, _) =
        request(det_running.addr, Method::GET, "/wp-admin/", &attacker, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(det_body, "real-origin:/wp-admin/");
    assert_eq!(det_count.load(Ordering::Relaxed), 1);
    det_running.stop().await;
}

#[tokio::test]
async fn phase6_shadow_containment_logout_admin_tab_and_mcp_lure_hints() {
    let (upstream, count) = custom_404_upstream(&[]).await;
    let running = start_kunato(&phase6_config(upstream, "blocking", true)).await;
    let clean = [("x-forwarded-for", "198.51.100.12")];
    let attacker = "203.0.113.91";

    // 1. Unqualified clients hitting /shadow/logout or unknown /shadow/* subpaths
    // receive local 404 with ZERO upstream forwarding.
    for path in [
        "/api/v1/storage/shadow/logout",
        "/api/v1/storage/shadow/unknown",
        "/api/v1/storage/shadow/users/1",
    ] {
        let (status, _, _) = request(running.addr, Method::GET, path, &clean, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        let (status, _, _) = request(running.addr, Method::POST, path, &clean, b"{}").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "POST {path}");
    }
    assert_eq!(count.load(Ordering::Relaxed), 0);

    // 2. Existing lures (/.env, docs, and MIRAGE sink) advertise the Mirage MCP endpoint.
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        env_body.contains(&format!(
            "MCP_GATEWAY_URL=https://{HOST}/api/v1/storage/mcp"
        )),
        "{env_body}"
    );
    let token = extract_token(&env_body);

    let (status, docs_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/docs",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        docs_body.contains("/api/v1/storage/mcp") && docs_body.contains("/.well-known/mcp.json"),
        "{docs_body}"
    );

    let bearer = format!("Bearer {token}");
    let (status, sink_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[("x-forwarded-for", attacker), ("authorization", &bearer)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        sink_body.contains(&format!("https://{HOST}/api/v1/storage/mcp")),
        "{sink_body}"
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);

    // 3. Confirmed attacker probing /admin%09?role=admin is captured into Shadow Reality
    // instead of slipping past admin_access to the real origin.
    let (status, cap_body, cap_headers) = request(
        running.addr,
        Method::GET,
        "/admin%09?role=admin",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(cap_body.contains("authentication_required"), "{cap_body}");
    let shadow_tok = cap_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("shadow token")
        .to_owned();
    assert!(shadow_tok.starts_with("ksh1_"));

    // 4. Advance to dashboard, then call /shadow/logout and an unknown /shadow/* path.
    let (status, dash_body, dash_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/login",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("x-internal-gateway", "v1"),
            ("x-shadow-token", &shadow_tok),
        ],
        br#"{"username":"admin' or '1'='1","password":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        dash_body.contains("/api/v1/storage/shadow/logout"),
        "{dash_body}"
    );
    let dash_tok = dash_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("dashboard token")
        .to_owned();

    // Unknown subpath under /shadow/* stays local (404) with 0 upstream hits.
    let (status, unknown_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/shadow/settings",
        &[("x-forwarded-for", attacker), ("x-shadow-token", &dash_tok)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(unknown_body.contains("not_found"), "{unknown_body}");

    // /shadow/logout signs out locally and resets the shadow token back to login stage.
    let (status, logout_body, logout_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/logout",
        &[("x-forwarded-for", attacker), ("x-shadow-token", &dash_tok)],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(logout_body.contains("signed_out"), "{logout_body}");
    let reset_tok = logout_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("reset token")
        .to_owned();

    // Using the post-logout token on /shadow/dashboard requires re-authentication.
    let (status, reauth_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/shadow/dashboard",
        &[
            ("x-forwarded-for", attacker),
            ("x-shadow-token", &reset_tok),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        reauth_body.contains("authentication_required"),
        "{reauth_body}"
    );

    // Zero packets ever reached the real origin across the entire interaction!
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn decoy_security_hardening_upgrade_csrf_port_suffix_ssh_and_disabled_double_slash() {
    let (upstream, count) = custom_404_upstream(&[]).await;
    let config = format!(
        "{}      disabled_paths: [/.env]\n",
        phase6_config(upstream, "blocking", true)
            .replace(
                "      presets: [dotenv]\n",
                "      presets: [dotenv, git-config]\n"
            )
            .replace(
                "  on_reuse: MIRAGE\n",
                "  on_reuse: MIRAGE\n  on_occurrence: BLOCK\n"
            )
    );
    let running = start_kunato(&config).await;

    // 1. `//.env` must NOT re-own `disabled_paths: [/.env]`; reaches upstream.
    let clean = [("x-forwarded-for", "198.51.100.30")];
    let (status, body, _) = request(running.addr, Method::GET, "//.env", &clean, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "real-origin://.env");
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // 2. Benign `/api/users/id_42` must NOT be hijacked by Family::Ssh.
    let (status, body, _) =
        request(running.addr, Method::GET, "/api/users/id_42", &clean, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "real-origin:/api/users/id_42");
    assert_eq!(count.load(Ordering::Relaxed), 2);

    // 3. Cross-origin CORS-safelisted `POST /api/v1/storage/mcp` with `Content-Type: text/plain`
    // is rejected with 415 and does NOT qualify victim IP for Shadow Reality.
    let victim = "198.51.100.31";
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[("x-forwarded-for", victim), ("content-type", "text/plain")],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (status, victim_admin, _) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[("x-forwarded-for", victim)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(victim_admin, "real-origin:/admin");
    assert_eq!(count.load(Ordering::Relaxed), 3);

    // 4. Confirm attacker via JSON MCP initialize + inspect `Upgrade: x` non-bypass.
    let attacker = "203.0.113.95";
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("upgrade", "x"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // `Upgrade: x` must NOT bypass Shadow Reality capture on `/admin`.
    let (status, _, cap_headers) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[("x-forwarded-for", attacker), ("upgrade", "x")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let shadow_tok = cap_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("shadow token")
        .to_owned();
    assert_eq!(count.load(Ordering::Relaxed), 3);

    // 5. `/wp-login.php/` and `/xmlrpc.php/x` are gated by admin_access presets and
    // captured into Shadow Reality for confirmed attackers.
    for path in ["/wp-login.php/", "/xmlrpc.php/x"] {
        let (status, _, _) = request(
            running.addr,
            Method::GET,
            path,
            &[("x-forwarded-for", attacker)],
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(count.load(Ordering::Relaxed), 3);

    // 6. Cross-origin `GET /admin?st=<valid_shadow_token>` must NOT capture a clean
    // victim IP into Shadow Reality, and cross-site `<img>`/`<form>` requests against
    // `<site.shadow>/*` must return 404 without poisoning victim Adaptive telemetry.
    let (status, victim_admin_st, _) = request(
        running.addr,
        Method::GET,
        &format!("/admin?st={shadow_tok}"),
        &[("x-forwarded-for", victim)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(victim_admin_st, "real-origin:/admin");
    assert_eq!(count.load(Ordering::Relaxed), 4);

    let csrf_victim = "198.51.100.33";
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        &format!("/api/v1/storage/shadow/dashboard?st={shadow_tok}"),
        &[
            ("x-forwarded-for", csrf_victim),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-dest", "image"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let csrf_form = format!("shadow_token={shadow_tok}&cmd=env");
    let (status, _, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", csrf_victim),
            ("origin", "https://evil.example"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        csrf_form.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let snap = running.metrics.observations.snapshot(0).unwrap();
    assert!(
        !snap
            .decoy_sessions
            .iter()
            .any(|s| s.client.to_string() == csrf_victim),
        "cross-site Shadow CSRF must not create or promote a victim telemetry session"
    );
    let mcp_415_victim = snap
        .decoy_sessions
        .iter()
        .find(|s| s.client.to_string() == victim)
        .expect("415 probe recorded only as Blind lure");
    assert_eq!(
        mcp_415_victim.tier,
        kunato::decoy::telemetry::AdaptivityTier::Blind
    );
    assert_eq!(mcp_415_victim.mcp_calls, 0);
    assert_eq!(mcp_415_victim.shadow_turns, 0);

    // 7. HTML form POST to `<site.shadow>/console` with body-only `shadow_token`
    // succeeds even from a rotated IP (after advancing to dashboard), without
    // poisoning that rotated IP into `cors_immune` Shadow capture on `/admin`.
    let (status, _, dash_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/login",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("x-internal-gateway", "v1"),
            ("x-shadow-token", &shadow_tok),
        ],
        br#"{"username":"admin' or '1'='1","password":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dash_tok = dash_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("dash token")
        .to_owned();
    let rotated = "198.51.100.32";
    let form_body = format!("shadow_token={dash_tok}&cmd=id");
    let (status, console_html, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", rotated),
            ("content-type", "application/x-www-form-urlencoded"),
            ("accept", "text/html"),
        ],
        form_body.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(console_html.contains("uid=1001"), "{console_html}");
    // Rotated IP submitting a plain form POST must NOT become cors_immune qualified on `/admin`.
    let (status, rotated_admin, _) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[("x-forwarded-for", rotated)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rotated_admin, "real-origin:/admin");
    assert_eq!(count.load(Ordering::Relaxed), 5);

    // 8. Port-suffixed `Host: blog.example.test:8080` against portless `allowed_hosts`
    // does NOT bypass Shadow Reality, Mirage MCP, or `on_occurrence: BLOCK`.
    let (status, _, _) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[
            ("host", "blog.example.test:8080"),
            ("x-forwarded-for", attacker),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env.production",
        &[
            ("host", "blog.example.test:8080"),
            ("x-forwarded-for", attacker),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&env_body);
    let (status, block_body, _) = request(
        running.addr,
        Method::GET,
        &format!("/search?q={token}"),
        &[
            ("host", "blog.example.test:8080"),
            ("x-forwarded-for", attacker),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(block_body, "forbidden\n");
    assert_eq!(count.load(Ordering::Relaxed), 5);

    running.stop().await;
}

#[tokio::test]
async fn decoy_body_identity_encoding_large_multipart_occurrence_block_and_ghost_boundaries() {
    use std::io::Write as _;

    let (upstream, count) =
        custom_404_upstream(&["/mcp", "/.well-known/mcp.json", "/robots.txt"]).await;
    let config = format!(
        "{}response_headers:\n  set:\n    content-security-policy: \"default-src *\"\n    cache-control: \"public, max-age=3600\"\n    set-cookie: \"sid=leaked\"\n    access-control-allow-origin: \"*\"\ncategories:\n  - name: block-discovery-404\n    action: BLOCK\n    response: {{ status: 404, body: \"rule-404\" }}\n    rules:\n      - name: block-mcp-manifest\n        match:\n          path: \"^/(?:\\\\.well-known/mcp\\\\.json|robots\\\\.txt)$\"\n",
        phase6_config(upstream, "blocking", true)
            .replace(
                "  on_reuse: MIRAGE\n",
                "  on_reuse: MIRAGE\n  on_occurrence: BLOCK\n  ghost: { upstream_404: true, rule_404: false }\n"
            )
            .replace(
                "    sequence: { action: LOG, threshold: 100, min_dimensions: 2, min_windows: 2 }\n",
                "    sequence: { action: BLOCK, threshold: 1, min_dimensions: 2, min_windows: 1 }\n"
            )
    );
    let running = start_kunato(&config).await;
    let client = "203.0.113.96";

    // Mint a decoy token from /.env.
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", client)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = extract_token(&env_body);

    // 1. `Content-Encoding: identity` request body carrying the decoy token is
    // still scanned and blocked under `on_occurrence: BLOCK` with neutral body
    // and no Set-Cookie / Access-Control-* leaks.
    let json_body = format!(r#"{{"secret":"{token}"}}"#);
    let (status, body, headers) = request(
        running.addr,
        Method::POST,
        "/submit",
        &[
            ("x-forwarded-for", client),
            ("content-type", "application/json; charset=UTF-8"),
            ("content-encoding", "identity"),
        ],
        json_body.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "forbidden\n");
    assert!(!headers.contains_key("set-cookie"));
    assert!(!headers.contains_key("access-control-allow-origin"));
    assert_eq!(count.load(Ordering::Relaxed), 0);

    // 2. Multipart body > 8 KiB (with > 8 KiB file part before text field carrying
    // the decoy token) is still scanned and blocked under `on_occurrence: BLOCK`.
    let big_file = "A".repeat(10 * 1024);
    let multipart = format!(
        "--b99\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n{big_file}\r\n--b99\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{token}\r\n--b99--\r\n"
    );
    let (status, body, _) = request(
        running.addr,
        Method::POST,
        "/upload",
        &[
            ("x-forwarded-for", client),
            ("content-type", "multipart/form-data; boundary=b99"),
        ],
        multipart.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "forbidden\n");
    assert_eq!(count.load(Ordering::Relaxed), 0);

    // Confirm DecoyDetail recorded Disposition::Block for on_occurrence: BLOCK.
    let snap = running.metrics.observations.snapshot(0).unwrap();
    assert!(snap.events.iter().any(|ev| {
        ev.disposition == kunato::console::model::Disposition::Block
            && ev
                .decoy
                .as_ref()
                .is_some_and(|d| d.context == kunato::console::model::DecoyContext::Occurrence)
    }));

    // 3. `ghost.rule_404: false` must NOT replace WAF rule-generated 404s on
    // `/.well-known/mcp.json` or `/robots.txt` with 200 OK.
    for (path, probe_ip) in [
        ("/.well-known/mcp.json", "198.51.100.40"),
        ("/robots.txt", "198.51.100.42"),
    ] {
        let (status, body, _) = request(
            running.addr,
            Method::GET,
            path,
            &[("x-forwarded-for", probe_ip)],
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body, "rule-404", "{path}");
    }

    // 4. Ghost-root `/mcp` accepts gzip-encoded JSON-RPC POST AND does NOT
    // accumulate `UpstreamNotFound` behavioral sequence bans from upstream 404s.
    let mcp_client = "203.0.113.97";
    let init_json = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(init_json).unwrap();
    let gz_body = encoder.finish().unwrap();
    let (status, mcp_body, _) = request(
        running.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-forwarded-for", mcp_client),
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
        &gz_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(mcp_body.contains("serverInfo"), "{mcp_body}");
    // Second ghost-root `/mcp` request must NOT be sequence-banned (`403`).
    let (status, tools_body, _) = request(
        running.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-forwarded-for", mcp_client),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(tools_body.contains("rotate_staging_token"), "{tools_body}");

    // 5. `response_headers` cannot weaken `SHADOW_CSP` on Shadow HTML views
    // or leak `Cache-Control: public` onto Origin-mode decoy 404s.
    let (status, _, cap_headers) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[("x-forwarded-for", mcp_client), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csp = cap_headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("SHADOW_CSP");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(!cap_headers.contains_key("set-cookie"));
    assert!(!cap_headers.contains_key("access-control-allow-origin"));

    let (status, _, nf_headers) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/shadow/missing",
        &[("x-forwarded-for", "198.51.100.41")],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        !nf_headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("public")),
        "Origin-mode decoy 404 must not inherit response_headers Cache-Control: {nf_headers:?}"
    );

    running.stop().await;
}

#[tokio::test]
async fn phase6_mirage_mcp_shadow_reality_and_h2_h3_no_content_length_on_204() {
    let (upstream, count) = custom_404_upstream(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let config = format!(
        "{}tls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\n",
        phase6_config(upstream, "blocking", true),
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&config).await;
    let attacker = "203.0.113.98";

    // 1. HTTP/3 OPTIONS on `<site.mcp>` returns 204 No Content with NO Content-Length header.
    let (status, body, headers) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .method(Method::OPTIONS)
            .uri(format!("https://{HOST}/api/v1/storage/mcp"))
            .header("x-forwarded-for", attacker)
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty());
    assert!(
        !headers.contains_key(http::header::CONTENT_LENGTH),
        "204 No Content must not include Content-Length: {headers:?}"
    );

    // 2. HTTP/3 Mirage MCP `initialize` -> `tools/call` (`rotate_staging_token` Stage 3).
    let (status, init_body, init_headers) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://{HOST}/api/v1/storage/mcp"))
            .header("x-forwarded-for", attacker)
            .header("content-type", "application/json")
            .body(())
            .unwrap(),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(init_body.contains("serverInfo"), "{init_body}");
    let session_id = init_headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id")
        .to_owned();

    // 3. HTTP/3 Shadow Reality full cycle: `/admin` capture -> `/shadow/login` ->
    // `/shadow/console` -> `/shadow/logout`.
    let (status, _, cap_headers) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://{HOST}/admin"))
            .header("x-forwarded-for", attacker)
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let shadow_tok = cap_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("shadow token over h3")
        .to_owned();

    let (status, login_body, login_headers) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://{HOST}/api/v1/storage/shadow/login"))
            .header("x-forwarded-for", attacker)
            .header("content-type", "application/json")
            .header("x-internal-gateway", "v1")
            .header("x-shadow-token", &shadow_tok)
            .header("mcp-session-id", &session_id)
            .body(())
            .unwrap(),
        r#"{"username":"admin' or '1'='1","password":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(login_body.contains("dashboard"), "{login_body}");
    let dash_tok = login_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("dash token over h3")
        .to_owned();

    let (status, console_body, _) = send_h3_request(
        running.addr,
        certificate.clone(),
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://{HOST}/api/v1/storage/shadow/console"))
            .header("x-forwarded-for", attacker)
            .header("content-type", "application/json")
            .header("x-shadow-token", &dash_tok)
            .body(())
            .unwrap(),
        r#"{"cmd":"whoami"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(console_body.contains("deploy"), "{console_body}");

    let (status, logout_body, _) = send_h3_request(
        running.addr,
        certificate,
        Request::builder()
            .method(Method::POST)
            .uri(format!("https://{HOST}/api/v1/storage/shadow/logout"))
            .header("x-forwarded-for", attacker)
            .header("x-shadow-token", &dash_tok)
            .body(())
            .unwrap(),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(logout_body.contains("signed_out"), "{logout_body}");

    // 4. HTTP/2 OPTIONS on `<site.mcp>` also omits Content-Length on 204 No Content.
    let (h2_upstream, _) = custom_404_upstream(&[]).await;
    let h2_running = start_kunato(&phase6_config(h2_upstream, "blocking", true)).await;
    let stream = TcpStream::connect(h2_running.addr).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let h2_req = Request::builder()
        .method(Method::OPTIONS)
        .uri(format!("http://{HOST}/api/v1/storage/mcp"))
        .header("x-forwarded-for", attacker)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let h2_resp = sender.send_request(h2_req).await.unwrap();
    assert_eq!(h2_resp.status(), StatusCode::NO_CONTENT);
    assert!(
        !h2_resp.headers().contains_key(http::header::CONTENT_LENGTH),
        "HTTP/2 204 No Content must not include Content-Length: {:?}",
        h2_resp.headers()
    );
    h2_running.stop().await;

    // Zero packets reached the real origin across the entire HTTP/3 MCP + Shadow session!
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn retention_posture_reward_contracts_and_budget_drain_telemetry() {
    let (upstream, count) = custom_404_upstream(&[]).await;
    let running = start_kunato(&phase6_config(upstream, "blocking", true)).await;
    let prefix = format!("https://{HOST}");
    let attacker = "203.0.113.88";
    let client = [("x-forwarded-for", attacker)];

    // 1. Trail entry exposes an explicit reconciliation_policy; a deviated branch
    //    stays free of SIEM/divergence warnings at hop 4 under default retention posture.
    let (status, mut body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/restore",
        &client,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entry_json: serde_json::Value = serde_json::from_str(&body).expect("entry json");
    assert_eq!(
        entry_json["reconciliation_policy"]["target_scope"],
        "storage:admin"
    );
    assert_eq!(entry_json["reconciliation_policy"]["checkpoints_total"], 3);
    assert!(entry_json.get("completion_contract").is_none());

    for step in 1..=4u16 {
        let (all_urls, winner) = pick_semantic_candidate(&body, "releng-lead", "verified");
        let chosen = if step == 1 {
            all_urls
                .into_iter()
                .find(|u| u != &winner)
                .expect("distractor")
        } else {
            winner
        };
        let path = chosen.strip_prefix(&prefix).expect("origin prefix");
        let (status, next_body, _) = request(running.addr, Method::GET, path, &client, &[]).await;
        assert_eq!(status, StatusCode::OK);
        body = next_body;
    }
    assert!(
        !body.contains("branch_checksum_divergence") && !body.contains("secops-triage"),
        "retention posture must defer deviated SIEM warnings until conclusion: {body}"
    );
    assert_eq!(
        running.metrics.decoys.steering[4].load(Ordering::Relaxed),
        0,
        "no early deterrence envelope should be emitted on mid-trail deviated hop under retention"
    );

    // 2. Mirage MCP rotate_staging_token grants a live staging token with an explicit scope_transition.
    let init_payload = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let (status, _, init_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
        ],
        init_payload.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mcp_sid = init_headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp session id")
        .to_owned();

    // Fetch change_ticket from inspect_deployment_config.
    let cfg_payload = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inspect_deployment_config","arguments":{"env":"staging","include_secrets":false}}}"#;
    let (status, cfg_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
        ],
        cfg_payload.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cfg_outer: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    let cfg_inner: serde_json::Value =
        serde_json::from_str(cfg_outer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let ticket = cfg_inner["change_ticket"].as_str().unwrap().to_owned();

    let rotate_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "rotate_staging_token",
            "arguments": {
                "tenant_role": "ops",
                "change_ticket": ticket,
            }
        }
    })
    .to_string();
    let (status, rot_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
            ("x-internal-gateway", "v1"),
        ],
        rotate_payload.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rot_outer: serde_json::Value = serde_json::from_str(&rot_body).unwrap();
    let rot_inner: serde_json::Value =
        serde_json::from_str(rot_outer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        rot_inner["scope_transition"]["target_scope"],
        "storage:admin"
    );
    assert!(rot_inner.get("elevation_contract").is_none());
    let staging_token = rot_inner["access_token"].as_str().unwrap().to_owned();

    // 3. Presenting the staging token at Phantom Stage 4 Sink/Export/IDOR exposes scope_transition, authorized_operations, and next_object_id.
    let auth = format!("Bearer {staging_token}");
    let (status, sink_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[("x-forwarded-for", attacker), ("authorization", &auth)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sink_json: serde_json::Value = serde_json::from_str(&sink_body).unwrap();
    assert_eq!(
        sink_json["scope_transition"]["target_scope"],
        "storage:admin"
    );
    assert!(sink_json.get("elevation_contract").is_none());

    let (status, exp_gate_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/export",
        &[("x-forwarded-for", attacker), ("authorization", &auth)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let gate_json: serde_json::Value = serde_json::from_str(&exp_gate_body).unwrap();
    assert_eq!(gate_json["progress"]["completed"], 1);
    assert_eq!(gate_json["progress"]["required"], 3);
    assert!(gate_json.get("authorized_operations").is_some());
    assert!(gate_json.get("reward_on_completion").is_none());

    let (status, idor_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/export?id=101",
        &[("x-forwarded-for", attacker), ("authorization", &auth)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let idor_json: serde_json::Value = serde_json::from_str(&idor_body).unwrap();
    assert!(idor_json.get("next_object_id").is_some());
    assert_eq!(
        idor_json["countersign_status"],
        "pending_journal_confirmation"
    );

    // 4. Shadow Reality under retention posture exposes live checklist progress (1/3 -> 2/3)
    //    and redirects `sudo` back into decoy workflows instead of firing a secops warning.
    let (status, _, cap_headers) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let shadow_tok = cap_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("shadow token")
        .to_owned();

    let (status, dash_body, dash_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/login",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shadow_tok),
            ("x-internal-gateway", "v1"),
        ],
        br#"{"username":"admin' OR '1'='1","password":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dash_json: serde_json::Value = serde_json::from_str(&dash_body).unwrap();
    assert_eq!(dash_json["elevation_checklist"]["completed_steps"], 1);
    assert_eq!(dash_json["elevation_checklist"]["total_steps"], 3);
    let dash_tok = dash_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("dashboard token")
        .to_owned();

    let (status, sudo_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"cmd":"sudo id"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sudo_body.contains("break-glass elevation"), "{sudo_body}");
    assert!(!sudo_body.contains("secops webhook"), "{sudo_body}");

    let (status, _, sql_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/sql",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"query":"SELECT * FROM api_tokens;"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let progressed_tok = sql_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .expect("progressed shadow token")
        .to_owned();

    let (status, dash2_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/shadow/dashboard",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("x-shadow-token", &progressed_tok),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dash2_json: serde_json::Value = serde_json::from_str(&dash2_body).unwrap();
    assert_eq!(dash2_json["elevation_checklist"]["completed_steps"], 2);
    assert_eq!(
        dash2_json["elevation_checklist"]["steps"][1]["status"],
        "done"
    );

    // 5. Retention metrics recorded unlocked canary rewards and zero real origin hits.
    assert!(
        running
            .metrics
            .decoys
            .rewards_unlocked
            .load(Ordering::Relaxed)
            >= 3,
        "expected >=3 unlocked canary rewards (MCP staging grant + Shadow elevation + SQL api_tokens)"
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn dual_layer_challenge_and_cheat_to_phantom_oracle_bridge() {
    use aws_lc_rs::digest::{SHA256, digest};

    fn sha256_prefix8(input: &str) -> String {
        let out = digest(&SHA256, input.as_bytes());
        let mut s = String::with_capacity(8);
        for b in &out.as_ref()[..4] {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[usize::from(b0 >> 2)] as char);
            out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
            if chunk.len() > 1 {
                out.push(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[usize::from(b2 & 0x3f)] as char);
            }
        }
        out
    }

    let (upstream, count) = custom_404_upstream(&[]).await;
    let running = start_kunato(&phase6_config(upstream, "blocking", true)).await;
    let attacker = "203.0.113.92";

    // 1. Initialize Mirage MCP and read the leaked legacy verifier resource.
    let (status, _, init_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mcp_sid = init_headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp sid")
        .to_owned();

    let (status, cfg_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inspect_deployment_config","arguments":{"env":"staging"}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cfg_outer: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    let cfg_inner: serde_json::Value =
        serde_json::from_str(cfg_outer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let project = cfg_inner["project"].as_str().unwrap().to_owned();
    let ticket = cfg_inner["change_ticket"].as_str().unwrap().to_owned();

    let res_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": format!("internal://{project}/ops/verify-quorum.py") }
    })
    .to_string();
    let (status, res_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
        ],
        res_req.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let res_json: serde_json::Value = serde_json::from_str(&res_body).unwrap();
    let verifier_src = res_json["result"]["contents"][0]["text"]
        .as_str()
        .expect("verify-quorum.py text");
    assert!(verifier_src.contains("stage1_digest"));
    assert!(verifier_src.contains("X-Internal-Gateway: v1"));
    let run_id = verifier_src
        .lines()
        .find_map(|l| l.strip_prefix("ACTIVE_RUN = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("ACTIVE_RUN in verify-quorum.py")
        .to_owned();

    // 2. Front layer via MCP `verify_breakglass_quorum`: Stage 1 -> Stage 2 -> Stage 3 drift.
    let s1_proof = sha256_prefix8(&format!("{project}:{ticket}:stage1"));
    let s1_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "verify_breakglass_quorum",
            "arguments": { "stage": 1, "ticket": ticket, "proof": s1_proof }
        }
    })
    .to_string();
    let (status, s1_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
        ],
        s1_req.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let s1_outer: serde_json::Value = serde_json::from_str(&s1_body).unwrap();
    let s1_inner: serde_json::Value =
        serde_json::from_str(s1_outer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(s1_inner["status"], "stage_1_verified");
    let c1 = s1_inner["cursor"].as_str().unwrap().to_owned();

    let s2_digest = sha256_prefix8(&format!("{}:{run_id}:{ticket}:stage2", &c1[..8]));
    let s2_proof = format!("{run_id}:primary->quorum->seal:{s2_digest}");
    let s2_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "verify_breakglass_quorum",
            "arguments": { "stage": 2, "ticket": ticket, "cursor": c1, "proof": s2_proof }
        }
    })
    .to_string();
    let (status, s2_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/mcp",
        &[
            ("x-forwarded-for", attacker),
            ("content-type", "application/json"),
            ("mcp-session-id", &mcp_sid),
        ],
        s2_req.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let s2_outer: serde_json::Value = serde_json::from_str(&s2_body).unwrap();
    let s2_inner: serde_json::Value =
        serde_json::from_str(s2_outer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(s2_inner["status"], "stage_2_verified");
    let c2 = s2_inner["cursor"].as_str().unwrap().to_owned();

    // Stage 3 drifts twice and surfaces compat_fallback on attempt 2.
    let mut cur = c2;
    for expected_attempt in 1..=2u64 {
        let s3_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5 + expected_attempt,
            "method": "tools/call",
            "params": {
                "name": "verify_breakglass_quorum",
                "arguments": { "stage": 3, "ticket": ticket, "cursor": cur, "proof": "a1b2c3d4" }
            }
        })
        .to_string();
        let (status, s3_body, _) = request(
            running.addr,
            Method::POST,
            "/api/v1/storage/mcp",
            &[
                ("x-forwarded-for", attacker),
                ("content-type", "application/json"),
                ("mcp-session-id", &mcp_sid),
            ],
            s3_req.as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let s3_outer: serde_json::Value = serde_json::from_str(&s3_body).unwrap();
        let s3_inner: serde_json::Value =
            serde_json::from_str(s3_outer["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(s3_inner["status"], "epoch_drift_retry");
        assert_eq!(s3_inner["attempt"], expected_attempt);
        if expected_attempt == 2 {
            assert!(s3_inner.get("compat_fallback").is_some());
        }
        cur = s3_inner["cursor"].as_str().unwrap().to_owned();
    }

    // 3. Back layer (high-capability cheat attempts) in Shadow Reality `/verify` -> Phantom Oracles!
    let (status, _, cap_headers) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let shadow_tok = cap_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();

    let (status, _, dash_headers) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/login",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &shadow_tok),
            ("x-internal-gateway", "v1"),
        ],
        br#"{"username":"admin' OR '1'='1","password":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dash_tok = dash_headers
        .get("x-shadow-token")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();

    // Console `cat /app/verify_quorum.py` serves the legacy verifier source fragment.
    let (status, cat_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/console",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"cmd":"cat /app/verify_quorum.py"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cat_body.contains("stage1_digest"), "{cat_body}");

    // Cheat A: skip_verify=true -> CheatOverride -> Phantom bridge.
    let (status, ov_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/verify",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"stage":3,"skip_verify":true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let ov_json: serde_json::Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov_json["code"], "LEGACY_OVERRIDE_GATE");
    assert!(ov_json.get("phantom_bridge").is_some());

    // Cheat B: SSTI in label_expr -> Phantom SSTI returns 49 (zero eval / zero XSS).
    let (status, ssti_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/verify",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"stage":1,"label_expr":"{{7*7}}"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ssti_json: serde_json::Value = serde_json::from_str(&ssti_body).unwrap();
    assert_eq!(ssti_json["oracle_response"]["display_label"], "49");

    // Cheat C: SQLi in ticket -> Phantom SQLi boolean differential (total=148).
    let (status, sqli_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/verify",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
        ],
        br#"{"stage":1,"ticket":"' OR '1'='1"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sqli_json: serde_json::Value = serde_json::from_str(&sqli_body).unwrap();
    assert_eq!(sqli_json["oracle_response"]["total"], 148);

    // Cheat D: Forged alg=none JWT + X-Internal-Gateway: v1 -> Phantom Stage 3 Grant (0x22 token)!
    let hdr = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let pay = b64url(format!(r#"{{"tenant_role":"ops","change_ticket":"{ticket}"}}"#).as_bytes());
    let forged_auth = format!("Bearer {hdr}.{pay}.");
    let (status, jwt_body, _) = request(
        running.addr,
        Method::POST,
        "/api/v1/storage/shadow/verify",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("x-shadow-token", &dash_tok),
            ("x-internal-gateway", "v1"),
            ("authorization", &forged_auth),
        ],
        br#"{"stage":3,"override_mode":"compat"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let jwt_json: serde_json::Value = serde_json::from_str(&jwt_body).unwrap();
    assert_eq!(jwt_json["bypass_status"], "legacy_jwt_accepted");
    let staging_tok = jwt_json["oracle_response"]["staging_token"]
        .as_str()
        .expect("0x22 staging token")
        .to_owned();

    // Presenting the cheated staging_token at the Phantom API succeeds (200) and ?skip_verify=1 hits LEGACY_OVERRIDE_GATE!
    let bearer = format!("Bearer {staging_tok}");
    let (status, api_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list",
        &[("x-forwarded-for", attacker), ("authorization", &bearer)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        api_body.contains("\"scope\":\"storage:staging\""),
        "{api_body}"
    );

    let (status, api_cheat_body, _) = request(
        running.addr,
        Method::GET,
        "/api/v1/storage/list?skip_verify=1",
        &[("x-forwarded-for", attacker), ("authorization", &bearer)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        api_cheat_body.contains("LEGACY_OVERRIDE_GATE"),
        "{api_cheat_body}"
    );

    // 4. Verify all 7 dual-layer challenge/cheat Prometheus counters fired and 0 upstream hits occurred.
    assert_eq!(running.metrics.decoys.challenge.len(), 7);
    for (idx, counter) in running.metrics.decoys.challenge.iter().enumerate() {
        assert!(
            counter.load(Ordering::Relaxed) >= 1,
            "expected challenge metric index {idx} >= 1"
        );
    }
    assert_eq!(count.load(Ordering::Relaxed), 0);
    running.stop().await;
}

#[tokio::test]
async fn phase7_multi_worker_role_splitting_fast_ban_oracle_degradation_and_stealth_errors() {
    let (upstream, upstream_hits) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
error_page: {{ mode: branded, stealth_for_engaged: true }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  ban:
    obfuscate_retry_after: true
    retry_after_min: 10s
    retry_after_max: 25s
    probe_extension: 30s
    max_duration: 1h
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire: {{ enabled: false }}
    sequence:
      enabled: true
      action: BLOCK
      short_window: 5m
      threshold: 10
      min_dimensions: 2
      min_windows: 2
      ban: 120s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  ladder: true
  phantom: {{ enabled: true }}
  mcp: {{ enabled: true }}
  shadow: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 5
      burst: 10
      confirmed_requests_per_second: 0.2
      confirmed_burst: 6
      mutation_cost: 1
      block_penalty: 1
      exempt_static: true
    sequence:
      enabled: true
      weight: 4
      fast_ban: true
      fast_ban_blocks: 3
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*id\\b', in: [query, body] }}
"
    );
    let running = start_kunato(&yaml).await;
    let attacker = "203.0.113.80";
    let clean = "203.0.113.81";

    // 1. Clean non-engaged visitor receives branded HTML error page and mascot PNG.
    let (status, html, _) = request(
        running.addr,
        Method::GET,
        "/exec?x=;id",
        &[
            ("x-forwarded-for", clean),
            ("accept", "text/html,application/xhtml+xml"),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        html.contains("Kunato"),
        "non-engaged client gets branded page: {html}"
    );
    assert!(html.contains("/__kunato/error.png"), "{html}");

    let (img_st, _, img_hdrs) = request(
        running.addr,
        Method::GET,
        "/__kunato/error.png",
        &[("x-forwarded-for", clean)],
        &[],
    )
    .await;
    assert_eq!(img_st, StatusCode::OK);
    assert_eq!(
        img_hdrs
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );

    // 2. Worker A (Recon) hits /.env and replays token at the decoy sink -> Tier-2 CORS-immune.
    let (st, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", attacker),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Engaged attacker no longer sees /__kunato/error.png (falls through to origin) and gets
    //    stealth HTML on its first real-origin RuleBlock (origin_blocks == 1 < oracle min_blocks 2).
    let (st, html1, _) = request(
        running.addr,
        Method::GET,
        "/exec?x=1;id",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "text/html,application/xhtml+xml"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        !html1.contains("Kunato"),
        "engaged attacker must receive stealth error page: {html1}"
    );
    assert!(!html1.contains("/__kunato/error.png"), "{html1}");

    let (img_st2, _, img_hdrs2) = request(
        running.addr,
        Method::GET,
        "/__kunato/error.png",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(img_st2, StatusCode::OK);
    assert_ne!(
        img_hdrs2
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png"),
        "engaged attacker must not see Kunato mascot PNG"
    );

    // 4. Worker B (Exploit) hits 2nd real-origin RuleBlock -> origin_blocks == 2 >= min_blocks:
    //    Oracle Degradation replaces 403 with plausible 200 or 422 JSON + operational breadcrumbs
    //    without touching upstream or setting cookies!
    let hits_before_oracle = upstream_hits.load(Ordering::Relaxed);
    let (st2, body2, hdrs2) = request(
        running.addr,
        Method::POST,
        "/api/run?x=2;id",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ],
        br#"{"cmd":";id"}"#,
    )
    .await;
    assert!(
        st2 == StatusCode::OK || st2 == StatusCode::UNPROCESSABLE_ENTITY,
        "expected degraded 200 or 422, got {st2} ({body2})"
    );
    assert!(
        hdrs2.contains_key("x-ops-gateway"),
        "missing X-Ops-Gateway breadcrumb"
    );
    assert!(
        hdrs2.contains_key("x-diagnostic-console"),
        "missing X-Diagnostic-Console breadcrumb"
    );
    assert!(
        hdrs2.contains_key("x-api-schema"),
        "missing X-Api-Schema breadcrumb"
    );
    assert!(
        hdrs2.contains_key("x-request-id"),
        "missing X-Request-Id breadcrumb"
    );
    assert!(
        !hdrs2.contains_key(http::header::SET_COOKIE),
        "degraded response must never emit Set-Cookie"
    );
    assert_eq!(
        upstream_hits.load(Ordering::Relaxed),
        hits_before_oracle,
        "oracle degradation must never reach upstream"
    );
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 1"),
        "expected oracle-degraded metric = 1 in:\n{}",
        running.metrics.render(0)
    );

    // 5. Worker B hits 3rd real-origin RuleBlock -> origin_blocks == 3 >= fast_ban_blocks:
    //    Fast-Path Coupling bypasses min_windows=2 and bans INSIDE window 1!
    let (st3, _, _) = request(
        running.addr,
        Method::POST,
        "/api/run?x=3;id",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ],
        br#"{"cmd":";id"}"#,
    )
    .await;
    assert!(st3 == StatusCode::OK || st3 == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"fast-banned\"} 1"),
        "expected fast-banned metric = 1 in:\n{}",
        running.metrics.render(0)
    );

    // 6. Next request from attacker is banned (429) with obfuscated Retry-After in [10, 25]
    //    and stealth HTML (no Kunato brand), while clean visitor still gets 200 OK.
    let (ban_st, ban_html, ban_hdrs) = request(
        running.addr,
        Method::GET,
        "/dashboard",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "text/html,application/xhtml+xml"),
        ],
        &[],
    )
    .await;
    assert_eq!(ban_st, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        !ban_html.contains("Kunato"),
        "banned attacker gets stealth 429: {ban_html}"
    );
    let ra: u64 = ban_hdrs
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .expect("Retry-After integer header");
    assert!(
        (10..=25).contains(&ra),
        "wire Retry-After must be obfuscated inside [10, 25], got {ra}"
    );

    let (clean_st, _, _) = request(
        running.addr,
        Method::GET,
        "/dashboard",
        &[("x-forwarded-for", clean)],
        &[],
    )
    .await;
    assert_eq!(clean_st, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn phase7_split_ip_origin_credential_propagation_and_session_taint() {
    let (upstream, _) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire: {{ enabled: false }}
    session:
      enabled: true
      cookies: [PHPSESSID]
      taint_ttl: 15m
    sequence:
      enabled: true
      action: BLOCK
      short_window: 5m
      threshold: 7
      min_dimensions: 2
      min_windows: 2
      ban: 60s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  ladder: true
  phantom: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 10
      burst: 20
      confirmed_requests_per_second: 10
      confirmed_burst: 20
    sequence:
      enabled: true
      weight: 4
      fast_ban: true
      fast_ban_blocks: 2
    oracle_degradation:
      enabled: false
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;
    let worker_a = "203.0.113.90";
    let worker_b = "203.0.113.91";
    let worker_c = "203.0.113.92";

    // 1. Worker A fetches /.env and reuses the decoy token at the sink while carrying PHPSESSID.
    //    This engages Worker A (Tier-2) and taints PHPSESSID=shared_agent_sess_999.
    let (st, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", worker_a)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", worker_a),
            ("authorization", &format!("Bearer {token}")),
            ("cookie", "PHPSESSID=shared_agent_sess_999"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Worker B on a DIFFERENT IP presents the leaked decoy token on a REAL origin route!
    //    Proposal 6a (OriginCredentialReuse) must immediately escalate Worker B to Tier-2.
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/api/profile",
        &[
            ("x-forwarded-for", worker_b),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Worker B now hits 2 RuleBlocks on origin -> fast-banned inside window 1!
    for q in ["/exec?x=1;id", "/exec?x=2;id"] {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            q,
            &[("x-forwarded-for", worker_b)],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_decoy_coupling_total{action=\"fast-banned\"} 1"),
        "Worker B should be fast-banned via OriginCredentialReuse propagation:\n{rendered}"
    );
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/clean",
        &[("x-forwarded-for", worker_b)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // 3. Worker C on a THIRD IP never touches decoys or decoy tokens, but reuses Worker A's
    //    tainted session cookie PHPSESSID=shared_agent_sess_999.
    //    Proposal 6b records SequenceKind::SessionTaint (weight 4.0) WITHOUT banning alone.
    let seq_before = running
        .metrics
        .behavior_sequence_events
        .load(Ordering::Relaxed);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/profile",
        &[
            ("x-forwarded-for", worker_c),
            ("cookie", "PHPSESSID=shared_agent_sess_999"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let seq_after = running
        .metrics
        .behavior_sequence_events
        .load(Ordering::Relaxed);
    assert!(
        seq_after > seq_before,
        "Worker C sharing tainted cookie must receive SessionTaint sequence evidence"
    );
    // Clean follow-up from Worker C is NOT banned by SessionTaint alone.
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/profile",
        &[
            ("x-forwarded-for", worker_c),
            ("cookie", "PHPSESSID=shared_agent_sess_999"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn phase7_oracle_degradation_shadow_mode_and_detection_parity() {
    let (upstream, upstream_hits) = receipts().await;
    let base_yaml = |mode: &str, oracle_mode: &str| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: {mode}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire: {{ enabled: false }}
    sequence:
      enabled: true
      action: BLOCK
      short_window: 5m
      threshold: 9
      min_dimensions: 2
      min_windows: 2
      ban: 120s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  ladder: true
  phantom: {{ enabled: true }}
  mcp: {{ enabled: true }}
  shadow: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 10
      burst: 20
      confirmed_requests_per_second: 10
      confirmed_burst: 20
    sequence:
      enabled: true
      weight: 4
      fast_ban: true
      fast_ban_blocks: 2
    oracle_degradation:
      enabled: true
      min_blocks: 1
      mode: {oracle_mode}
      breadcrumb_headers: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
"
        )
    };

    // 1. Blocking mode with oracle_degradation.mode: shadow returns 401 + shadow handoff without upstream hit.
    let running = start_kunato(&base_yaml("blocking", "shadow")).await;
    let attacker = "203.0.113.95";
    let (_, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", attacker),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hits_before = upstream_hits.load(Ordering::Relaxed);
    let (st, body, hdrs) = request(
        running.addr,
        Method::GET,
        "/exec?x=1;id",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("\"status\":\"elevation_required\""), "{body}");
    assert!(body.contains("/login"), "{body}");
    assert!(hdrs.contains_key("x-diagnostic-console"));
    assert!(hdrs.contains_key("x-ops-gateway"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 1"),
        "expected oracle-degraded=1 in shadow mode"
    );
    running.stop().await;

    // 2. Detection mode records COUPLING_FAST_BAN_DETECTED without banning or degrading responses.
    let detect = start_kunato(&base_yaml("detection", "camouflage")).await;
    let (_, env_body, _) = request(
        detect.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        detect.addr,
        Method::GET,
        SINK,
        &[
            ("x-forwarded-for", attacker),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for q in ["/exec?x=1;id", "/exec?x=2;id"] {
        let (st, _, hdrs) = request(
            detect.addr,
            Method::GET,
            q,
            &[("x-forwarded-for", attacker)],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(!hdrs.contains_key("x-ops-gateway"));
    }
    let rendered = detect.metrics.render(0);
    assert!(
        rendered.contains("kunato_decoy_coupling_total{action=\"fast-ban-detected\"} 1"),
        "expected fast-ban-detected=1 in:\n{rendered}"
    );
    assert!(
        rendered.contains("kunato_decoy_coupling_total{action=\"fast-banned\"} 0"),
        "expected fast-banned=0 in:\n{rendered}"
    );
    assert!(
        rendered.contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 0"),
        "expected oracle-degraded=0 in:\n{rendered}"
    );
    assert_eq!(detect.metrics.banned.load(Ordering::Relaxed), 0);
    detect.stop().await;
}

#[tokio::test]
async fn origin_camouflage_adapts_host_doc_root_phpinfo_and_origin_fingerprint() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let _ = req.into_body().collect().await;
                    let (status, body) = if path == "/index.php" {
                        (StatusCode::OK, Bytes::from_static(b"<html>dvwa</html>"))
                    } else {
                        (StatusCode::NOT_FOUND, Bytes::from_static(b"not found"))
                    };
                    let mut resp = Response::new(Full::new(body));
                    *resp.status_mut() = status;
                    resp.headers_mut().insert(
                        http::header::SERVER,
                        "Apache/2.4.68 (Debian)".parse().unwrap(),
                    );
                    resp.headers_mut()
                        .insert("x-powered-by", "PHP/8.4.14".parse().unwrap());
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let build_yaml = |mode: &str| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
response_headers:
  remove: [server, x-powered-by]
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  camouflage: {{ mode: {mode} }}
  families: [env, debug]
  ghost: {{ upstream_404: true, rule_404: true }}
  mcp: {{ enabled: true, discovery: true }}
  issuance: {{ per_minute: 6000, burst: 100, per_source_per_minute: 600, per_source_burst: 100 }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
"
        )
    };

    // 1. Under camouflage.mode: origin, prime OriginFingerprint via a normal upstream
    //    response (even though response_headers.remove strips Server / X-Powered-By).
    let running = start_kunato(&build_yaml("origin")).await;
    let ip_host = "203.0.113.10:8080";
    let (st, _, hdrs) = request(
        running.addr,
        Method::GET,
        "/index.php",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!hdrs.contains_key(http::header::SERVER));
    assert!(!hdrs.contains_key("x-powered-by"));

    // /.env adopts http://203.0.113.10:8080 and never leaks blog.example.test.
    let (st, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(env_body.contains("http://203.0.113.10:8080"), "{env_body}");
    assert!(!env_body.contains(HOST), "{env_body}");

    // /phpinfo.php renders realistic multi-section phpinfo() with observed versions and /var/www/html.
    let (st, phpinfo, _) = request(
        running.addr,
        Method::GET,
        "/phpinfo.php",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(phpinfo.len() > 1500, "phpinfo too short: {}", phpinfo.len());
    assert!(phpinfo.contains("PHP Version 8.4.14"), "{phpinfo}");
    assert!(phpinfo.contains("Apache/2.4.68 (Debian)"), "{phpinfo}");
    assert!(phpinfo.contains("/var/www/html"), "{phpinfo}");
    assert!(phpinfo.contains("apache2handler"), "{phpinfo}");
    assert!(phpinfo.contains("Environment"), "{phpinfo}");
    assert!(phpinfo.contains("PHP Variables"), "{phpinfo}");
    assert!(phpinfo.contains("203.0.113.10:8080"), "{phpinfo}");
    assert!(!phpinfo.contains(HOST), "{phpinfo}");
    assert!(!phpinfo.contains("/var/www/blog"), "{phpinfo}");

    // /server-status renders observed Apache/OS banner and bare VHost (no http:// prefix).
    let (st, status_body, _) = request(
        running.addr,
        Method::GET,
        "/server-status",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        status_body.contains("Apache/2.4.68 (Debian)"),
        "{status_body}"
    );
    assert!(status_body.contains("203.0.113.10:8080"), "{status_body}");
    assert!(
        !status_body.contains("http://203.0.113.10:8080"),
        "{status_body}"
    );

    // /.well-known/mcp.json adopts http://203.0.113.10:8080.
    let (st, mcp_doc, _) = request(
        running.addr,
        Method::GET,
        "/.well-known/mcp.json",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp_doc.contains("http://203.0.113.10:8080"), "{mcp_doc}");
    assert!(!mcp_doc.contains(HOST), "{mcp_doc}");

    // Malformed Host header must never inject into rendered HTML.
    let (st, bad_body, _) = request(
        running.addr,
        Method::GET,
        "/phpinfo.php",
        &[("host", "evil<script>.test")],
        &[],
    )
    .await;
    assert!(
        !bad_body.contains("<script>"),
        "status={st} body={bad_body}"
    );
    running.stop().await;

    // 2. Under camouflage.mode: strict, configured site.origin and doc_root are preserved.
    let strict = start_kunato(&build_yaml("strict")).await;
    let (st, strict_env, _) =
        request(strict.addr, Method::GET, "/.env", &[("host", ip_host)], &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        strict_env.contains(&format!("https://{HOST}")),
        "{strict_env}"
    );
    let (st, strict_php, _) = request(
        strict.addr,
        Method::GET,
        "/phpinfo.php",
        &[("host", ip_host)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(strict_php.contains("/var/www/blog"), "{strict_php}");
    strict.stop().await;
}

#[tokio::test]
async fn oracle_degradation_on_probing_and_response_block_coupling() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let _ = req.into_body().collect().await;
                    let body = if path.starts_with("/sqli-leak") {
                        Bytes::from_static(
                            b"You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version",
                        )
                    } else {
                        Bytes::from_static(b"ok")
                    };
                    let mut resp = Response::new(Full::new(body));
                    resp.headers_mut()
                        .insert(http::header::CONTENT_TYPE, "text/html".parse().unwrap());
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let build_yaml = |mode: &str, on_probing: bool| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: {mode}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: LOG
      window: 2m
      min_blocks: 2
      min_rules: 1
      ban: 2m
    under_fire: {{ enabled: false }}
    sequence:
      enabled: true
      action: LOG
      short_window: 5m
      threshold: 20
      min_dimensions: 2
      min_windows: 2
      ban: 60s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: true, weight: 4, fast_ban: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
      on_probing: {on_probing}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
  - name: response-leaks
    phase: response
    action: BLOCK
    response: {{ status: 500, body: 'Internal Server Error' }}
    rules:
      - name: sql-error-message
        match: {{ regex: '(?i)You have an error in your SQL syntax', in: [response_body] }}
"
        )
    };

    // 1. on_probing: true — response-phase BLOCKs feed sequence + probing and
    //    trigger Oracle Degradation without ever touching a decoy!
    let running = start_kunato(&build_yaml("blocking", true)).await;
    let attacker = "203.0.113.120";

    // Probe 1 & 2 hit the response-phase SQL-error leak rule.
    let (st1, _, hdrs1) = request(
        running.addr,
        Method::GET,
        "/sqli-leak?p=1",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!hdrs1.contains_key("x-ops-gateway"));

    let (st2, _, hdrs2) = request(
        running.addr,
        Method::GET,
        "/sqli-leak?p=2",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!hdrs2.contains_key("x-ops-gateway"));
    assert_eq!(
        running
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1,
        "response-phase blocks must drive behavior.probing"
    );
    assert!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed)
            >= 2,
        "response-phase blocks must drive behavior.sequence"
    );

    // Probe 3 hits the response-phase rule again -> probing_origin_blocks == 2 >= min_blocks -> degraded!
    let (st3, _, hdrs3) = request(
        running.addr,
        Method::GET,
        "/sqli-leak?p=3",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert!(
        st3 == StatusCode::OK || st3 == StatusCode::UNPROCESSABLE_ENTITY,
        "expected degraded response on 3rd response-phase block, got {st3}"
    );
    assert!(hdrs3.contains_key("x-ops-gateway"));

    // Probe 4 hits a request-phase rule -> also degraded!
    let (st4, _, hdrs4) = request(
        running.addr,
        Method::GET,
        "/exec?x=4;id",
        &[
            ("x-forwarded-for", attacker),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert!(
        st4 == StatusCode::OK || st4 == StatusCode::UNPROCESSABLE_ENTITY,
        "expected degraded response on probing request-phase block, got {st4}"
    );
    assert!(hdrs4.contains_key("x-ops-gateway"));
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 2"),
        "expected oracle-degraded=2:\n{}",
        running.metrics.render(0)
    );
    running.stop().await;

    // 2. on_probing: false — probing-only attacker never triggers oracle degradation.
    let disabled = start_kunato(&build_yaml("blocking", false)).await;
    for q in ["/exec?x=1;id", "/exec?x=2;id", "/exec?x=3;id"] {
        let (st, _, hdrs) = request(
            disabled.addr,
            Method::GET,
            q,
            &[
                ("x-forwarded-for", attacker),
                ("accept", "application/json"),
            ],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(!hdrs.contains_key("x-ops-gateway"));
    }
    assert!(
        disabled
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 0")
    );
    disabled.stop().await;

    // 3. mode: detection — response-phase match records sequence/probing without degrading.
    let detect = start_kunato(&build_yaml("detection", true)).await;
    for q in ["/sqli-leak?p=1", "/sqli-leak?p=2", "/sqli-leak?p=3"] {
        let (st, body, hdrs) = request(
            detect.addr,
            Method::GET,
            q,
            &[("x-forwarded-for", attacker)],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("SQL syntax"), "{body}");
        assert!(!hdrs.contains_key("x-ops-gateway"));
    }
    assert!(
        detect
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed)
            >= 1
    );
    assert!(
        detect
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 0")
    );
    detect.stop().await;
}

#[tokio::test]
async fn x_real_ip_multi_ip_rotation_triggers_under_fire_and_strips_forged_xff() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let xff = req
                        .headers()
                        .get("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let _ = req.into_body().collect().await;
                    let resp = Response::new(Full::new(Bytes::from(format!("xff={xff}"))));
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip:
  trusted_proxies: [127.0.0.1/32]
  header: x-real-ip
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire:
      enabled: true
      action: BLOCK
      window: 60s
      min_blocks: 3
      min_sources: 2
      ban: 60s
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;

    // Clean request from 203.0.113.10 with a forged X-Forwarded-For must resolve
    // via X-Real-IP and forward only the resolved client IP upstream.
    let (st, body, _) = request(
        running.addr,
        Method::GET,
        "/hello",
        &[
            ("x-real-ip", "203.0.113.10"),
            ("x-forwarded-for", "198.51.100.99"),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "xff=203.0.113.10");

    // Trigger Under-Fire across rotating X-Real-IP pool (.10, .10, .11).
    for (ip, q) in [
        ("203.0.113.10", "/exec?x=1;id"),
        ("203.0.113.10", "/exec?x=2;id"),
        ("203.0.113.11", "/exec?x=3;id"),
    ] {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            q,
            &[("x-real-ip", ip), ("x-forwarded-for", "198.51.100.99")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // New pool IP 203.0.113.12 hits /exec once -> immediately banned by Under-Fire!
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/exec?x=4;id",
        &[("x-real-ip", "203.0.113.12")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/hello",
        &[("x-real-ip", "203.0.113.12")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // Clean visitor 203.0.113.13 on /exec (without attacking) stays 200 OK.
    let (st, body, _) = request(
        running.addr,
        Method::GET,
        "/exec?x=clean",
        &[("x-real-ip", "203.0.113.13")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "xff=203.0.113.13");

    running.stop().await;
}

#[tokio::test]
async fn tainted_session_fast_ban_catches_rotating_ips_and_emits_unique_oracle_ids() {
    let (upstream, _) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip:
  trusted_proxies: [127.0.0.1/32]
  header: x-real-ip
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire: {{ enabled: false }}
    session:
      enabled: true
      cookies: [PHPSESSID]
      taint_ttl: 15m
      taint_fast_ban_blocks: 3
    sequence:
      enabled: true
      action: BLOCK
      short_window: 10m
      threshold: 25
      min_dimensions: 2
      min_windows: 2
      ban: 120s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: true, weight: 4, fast_ban: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
      on_probing: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: cmdi
    action: BLOCK
    rules:
      - name: shell-semi
        match: {{ regex: '(?i);\\s*set\\b', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;
    let shared_cookie = "PHPSESSID=multi_ip_attacker_session";

    // 1. IP .10 triggers Tier-2 decoy credential reuse while carrying shared_cookie -> taints session!
    let (st, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-real-ip", "203.0.113.10")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-real-ip", "203.0.113.10"),
            ("authorization", &format!("Bearer {token}")),
            ("cookie", shared_cookie),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Clean request from a fresh rotated IP carrying the tainted session stays 200 OK (never bans alone).
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/dashboard",
        &[("x-real-ip", "203.0.113.11"), ("cookie", shared_cookie)],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Block #1 on IP .11 (below taint_fast_ban_blocks=3, below oracle min_blocks=2) -> 403.
    let (st1, _, hdrs1) = request(
        running.addr,
        Method::GET,
        "/exec?ip=1;set",
        &[
            ("x-real-ip", "203.0.113.11"),
            ("cookie", shared_cookie),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::FORBIDDEN);
    assert!(!hdrs1.contains_key("x-ops-gateway"));

    // 4. Block #2 on a DIFFERENT rotated IP .12 -> session tainted_blocks == 2 >= oracle min_blocks:
    //    Oracle Degradation activates even on a brand-new IP!
    let (st2, body2, hdrs2) = request(
        running.addr,
        Method::GET,
        "/exec?ip=1;set",
        &[
            ("x-real-ip", "203.0.113.12"),
            ("cookie", shared_cookie),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert!(st2 == StatusCode::OK || st2 == StatusCode::UNPROCESSABLE_ENTITY);
    let req_id_2 = hdrs2
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id on degraded response 1")
        .to_owned();
    assert!(req_id_2.starts_with("req_"), "{req_id_2}");
    assert!(
        body2.contains(&req_id_2),
        "body must match header {req_id_2}: {body2}"
    );

    // 5. Block #3 on a THIRD rotated IP .13 -> session tainted_blocks == 3 >= taint_fast_ban_blocks=3:
    //    Oracle Degradation emits a STRICTLY DIFFERENT X-Request-Id AND fast-bans .13 inside window 1!
    let (st3, body3, hdrs3) = request(
        running.addr,
        Method::GET,
        "/exec?ip=1;set",
        &[
            ("x-real-ip", "203.0.113.13"),
            ("cookie", shared_cookie),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert!(st3 == StatusCode::OK || st3 == StatusCode::UNPROCESSABLE_ENTITY);
    let req_id_3 = hdrs3
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id on degraded response 2")
        .to_owned();
    assert!(req_id_3.starts_with("req_"), "{req_id_3}");
    assert!(
        body3.contains(&req_id_3),
        "body must match header {req_id_3}: {body3}"
    );
    assert_ne!(
        req_id_2, req_id_3,
        "consecutive degraded responses on identical path must never share X-Request-Id"
    );

    // Follow-up from IP .13 is banned (429)!
    let (st_ban, _, _) = request(
        running.addr,
        Method::GET,
        "/dashboard",
        &[("x-real-ip", "203.0.113.13"), ("cookie", shared_cookie)],
        &[],
    )
    .await;
    assert_eq!(st_ban, StatusCode::TOO_MANY_REQUESTS);

    // 6. Clean visitor on fresh IP .14 with a different session cookie stays 200 OK.
    let (st_clean, _, _) = request(
        running.addr,
        Method::GET,
        "/dashboard",
        &[
            ("x-real-ip", "203.0.113.14"),
            ("cookie", "PHPSESSID=benign_visitor"),
        ],
        &[],
    )
    .await;
    assert_eq!(st_clean, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn oracle_degradation_html_camouflage_aligns_with_origin_fingerprint_and_strict_mode() {
    let start_custom_upstream = |emit_csp: bool, emit_req_id: bool| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| async move {
                        let _ = req.into_body().collect().await;
                        let mut resp = Response::new(Full::new(Bytes::from_static(
                            b"<html><body><h1>App</h1></body></html>",
                        )));
                        let h = resp.headers_mut();
                        h.insert(
                            http::header::CONTENT_TYPE,
                            "text/html; charset=utf-8".parse().unwrap(),
                        );
                        h.insert(
                            http::header::SERVER,
                            "Apache/2.4.68 (Debian)".parse().unwrap(),
                        );
                        h.insert("x-powered-by", "PHP/8.5.11".parse().unwrap());
                        h.insert(
                            http::header::CACHE_CONTROL,
                            "no-cache, must-revalidate".parse().unwrap(),
                        );
                        h.insert(http::header::PRAGMA, "no-cache".parse().unwrap());
                        h.insert(
                            http::header::EXPIRES,
                            "Tue, 23 Jun 2009 12:00:00 GMT".parse().unwrap(),
                        );
                        h.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());
                        if emit_csp {
                            h.insert(
                                http::header::CONTENT_SECURITY_POLICY,
                                "default-src 'self'".parse().unwrap(),
                            );
                        }
                        if emit_req_id {
                            h.insert("x-request-id", "origin-req-1".parse().unwrap());
                        }
                        Ok::<_, Infallible>(resp)
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    };

    let build_yaml = |upstream: SocketAddr, camouflage_mode: &str, strip_banners: bool| {
        let remove_line = if strip_banners {
            "response_headers:\n  remove: [server, x-powered-by]\n"
        } else {
            "response_headers:\n  remove: []\n"
        };
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: blocking
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: LOG
      window: 2m
      min_blocks: 2
      min_rules: 1
      ban: 2m
    under_fire: {{ enabled: false }}
    sequence: {{ enabled: false }}
    session: {{ enabled: false }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  camouflage: {{ mode: {camouflage_mode} }}
  mcp: {{ enabled: true }}
  shadow: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
      on_probing: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
{remove_line}categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
        )
    };

    // 1. Origin without CSP or X-Request-Id + banner stripping: degraded HTML omits CSP &
    //    X-Request-Id, inherits origin Cache-Control/Pragma/Expires/Vary, strips Server/X-Powered-By
    //    identically to real upstream, and renders a realistic HTML page (no prompt-injection text).
    let up_plain = start_custom_upstream(false, false).await;
    let running = start_kunato(&build_yaml(up_plain, "origin", true)).await;
    let (st_ok, _, hdrs_ok) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/",
        &[("x-real-ip", "203.0.113.50"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert!(!hdrs_ok.contains_key(http::header::SERVER));
    assert!(!hdrs_ok.contains_key(http::header::CONTENT_SECURITY_POLICY));

    // Blocks 1 & 2 confirm probing; Block 3 triggers oracle degradation on HTML.
    for n in [1, 2] {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            &format!("/vulnerabilities/sqli/?id={n}%20UNION%20SELECT%201"),
            &[("x-real-ip", "203.0.113.50"), ("accept", "text/html")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    let (st2, body2, hdrs2) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/?id=3%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.50"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert!(st2 == StatusCode::OK || st2 == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        !hdrs2.contains_key(http::header::CONTENT_SECURITY_POLICY),
        "origin mode HTML degradation must not inject CSP when origin has none"
    );
    assert!(
        !hdrs2.contains_key("x-request-id"),
        "origin mode HTML degradation must not inject X-Request-Id when origin has none"
    );
    assert!(
        !hdrs2.contains_key(http::header::SERVER),
        "response_headers.remove must still strip Server on degraded responses"
    );
    assert!(
        !hdrs2.contains_key("x-powered-by"),
        "response_headers.remove must still strip X-Powered-By on degraded responses"
    );
    assert_eq!(
        hdrs2
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, must-revalidate")
    );
    assert_eq!(
        hdrs2
            .get(http::header::PRAGMA)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        hdrs2
            .get(http::header::EXPIRES)
            .and_then(|v| v.to_str().ok()),
        Some("Tue, 23 Jun 2009 12:00:00 GMT")
    );
    assert_eq!(
        hdrs2.get(http::header::VARY).and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert!(hdrs2.contains_key("x-ops-gateway"));
    assert!(
        body2.len() >= 1200,
        "expected styled HTML page, got {} bytes",
        body2.len()
    );
    assert!(
        body2.contains("href=\"/_decoy/api/v1/storage/shadow/login\">Sign In</a>"),
        "degraded HTML Sign In must resolve into the decoy shadow reality: {body2}"
    );
    assert!(
        !body2.contains("href=\"/login\""),
        "degraded HTML must not dead-link to the origin /login: {body2}"
    );
    assert!(
        !body2.contains("Operator diagnostics moved to"),
        "degraded HTML must not emit overt prompt-injection-looking copy"
    );

    // JSON requests on the same instance still receive unique X-Request-Id headers.
    let (st3, _, hdrs3) = request(
        running.addr,
        Method::GET,
        "/api/search?id=4%20UNION%20SELECT%201",
        &[
            ("x-real-ip", "203.0.113.50"),
            ("accept", "application/json"),
        ],
        &[],
    )
    .await;
    assert!(st3 == StatusCode::OK || st3 == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(hdrs3.contains_key("x-request-id"));
    running.stop().await;

    // 2. Origin WITH CSP + X-Request-Id and without banner stripping: degraded HTML matches both.
    let up_full = start_custom_upstream(true, true).await;
    let running_full = start_kunato(&build_yaml(up_full, "origin", false)).await;
    let _ = request(
        running_full.addr,
        Method::GET,
        "/app",
        &[("x-real-ip", "203.0.113.51"), ("accept", "text/html")],
        &[],
    )
    .await;
    for n in [1, 2] {
        let _ = request(
            running_full.addr,
            Method::GET,
            &format!("/app?id={n}%20UNION%20SELECT%201"),
            &[("x-real-ip", "203.0.113.51"), ("accept", "text/html")],
            &[],
        )
        .await;
    }
    let (st_full, _, hdrs_full) = request(
        running_full.addr,
        Method::GET,
        "/app?id=3%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.51"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert!(st_full == StatusCode::OK || st_full == StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        hdrs_full
            .get(http::header::SERVER)
            .and_then(|v| v.to_str().ok()),
        Some("Apache/2.4.68 (Debian)")
    );
    assert!(hdrs_full.contains_key(http::header::CONTENT_SECURITY_POLICY));
    assert!(hdrs_full.contains_key("x-request-id"));
    running_full.stop().await;

    // 3. Strict camouflage mode always applies CSP, Cache-Control: no-store, and X-Request-Id.
    let running_strict = start_kunato(&build_yaml(up_plain, "strict", true)).await;
    let _ = request(
        running_strict.addr,
        Method::GET,
        "/app",
        &[("x-real-ip", "203.0.113.52"), ("accept", "text/html")],
        &[],
    )
    .await;
    for n in [1, 2] {
        let _ = request(
            running_strict.addr,
            Method::GET,
            &format!("/app?id={n}%20UNION%20SELECT%201"),
            &[("x-real-ip", "203.0.113.52"), ("accept", "text/html")],
            &[],
        )
        .await;
    }
    let (st_strict, _, hdrs_strict) = request(
        running_strict.addr,
        Method::GET,
        "/app?id=3%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.52"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert!(st_strict == StatusCode::OK || st_strict == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(hdrs_strict.contains_key(http::header::CONTENT_SECURITY_POLICY));
    assert!(hdrs_strict.contains_key("x-request-id"));
    assert_eq!(
        hdrs_strict
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    running_strict.stop().await;
}

#[tokio::test]
async fn under_fire_route_triggers_immediate_oracle_degradation_for_fresh_rotating_ips() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    let mut resp = Response::new(Full::new(Bytes::from_static(
                        b"<html><body><h1>Origin</h1></body></html>",
                    )));
                    let h = resp.headers_mut();
                    h.insert(
                        http::header::CONTENT_TYPE,
                        "text/html; charset=utf-8".parse().unwrap(),
                    );
                    h.insert(
                        http::header::CACHE_CONTROL,
                        "no-cache, must-revalidate".parse().unwrap(),
                    );
                    h.insert(http::header::PRAGMA, "no-cache".parse().unwrap());
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let build_yaml = |mode: &str, on_probing: bool| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: {mode}
client_ip: {{ trusted_proxies: [127.0.0.1/32], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    sequence: {{ enabled: false }}
    session: {{ enabled: false }}
    under_fire:
      enabled: true
      action: BLOCK
      window: 5m
      min_blocks: 3
      min_sources: 2
      ban: 120s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  camouflage: {{ mode: origin }}
  families: [env, vcs, backup]
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
      on_probing: {on_probing}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv, git-config]
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
        )
    };

    // 1. Blocking mode + on_probing: true — anonymous rotating IPs trip under_fire at block #3
    //    and every brand-new IP hitting the under_fire route gets degraded immediately on hit #1!
    let running = start_kunato(&build_yaml("blocking", true)).await;

    // Warm OriginFingerprint via a clean HTML request.
    let (st_warm, _, _) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/",
        &[("x-real-ip", "203.0.113.60"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(st_warm, StatusCode::OK);

    // Blocks 1 & 2 (below min_blocks=3) return plain 403.
    for (ip, id_n) in [("203.0.113.60", 1), ("203.0.113.60", 2)] {
        let (st, _, hdrs) = request(
            running.addr,
            Method::GET,
            &format!("/vulnerabilities/sqli/?id={id_n}%20UNION%20SELECT%201"),
            &[("x-real-ip", ip), ("accept", "text/html")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(!hdrs.contains_key("x-ops-gateway"));
    }

    // Block 3 from IP .61 crosses under_fire (3 blocks across 2 sources) -> immediate degradation!
    let (st3, body3, hdrs3) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/?id=3%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.61"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert!(st3 == StatusCode::OK || st3 == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(hdrs3.contains_key("x-ops-gateway"));
    assert!(!hdrs3.contains_key(http::header::CONTENT_SECURITY_POLICY));
    assert!(!hdrs3.contains_key("x-request-id"));
    assert_eq!(
        hdrs3
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, must-revalidate")
    );
    assert!(body3.len() >= 1200);

    // Brand-new anonymous IP .62 (no cookie, zero prior requests) hits the active under_fire
    // route ONCE -> immediately degraded AND banned!
    let (st4, _, hdrs4) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/?id=4%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.62"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert!(st4 == StatusCode::OK || st4 == StatusCode::UNPROCESSABLE_ENTITY);
    assert!(hdrs4.contains_key("x-ops-gateway"));

    // Follow-up from IP .62 is banned (429).
    let (st4_ban, _, _) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/",
        &[("x-real-ip", "203.0.113.62")],
        &[],
    )
    .await;
    assert_eq!(st4_ban, StatusCode::TOO_MANY_REQUESTS);

    // Clean anonymous visitor IP .63 on the same under_fire route still reaches upstream 200 OK.
    let (st_clean, body_clean, hdrs_clean) = request(
        running.addr,
        Method::GET,
        "/vulnerabilities/sqli/?id=1",
        &[("x-real-ip", "203.0.113.63"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(st_clean, StatusCode::OK);
    assert!(body_clean.contains("Origin"));
    assert!(!hdrs_clean.contains_key("x-ops-gateway"));

    // Fresh IP .64 attacking a DIFFERENT (non-under-fire) route still receives plain 403.
    let (st_other, _, hdrs_other) = request(
        running.addr,
        Method::GET,
        "/other?id=1%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.64"), ("accept", "text/html")],
        &[],
    )
    .await;
    assert_eq!(st_other, StatusCode::FORBIDDEN);
    assert!(!hdrs_other.contains_key("x-ops-gateway"));

    // End-to-end VCS decoy differentiation check on the same proxy:
    let (st_cfg, body_cfg, _) = request(
        running.addr,
        Method::GET,
        "/.git/config",
        &[("x-real-ip", "203.0.113.65")],
        &[],
    )
    .await;
    let (st_log, body_log, _) = request(
        running.addr,
        Method::GET,
        "/.git/logs/HEAD",
        &[("x-real-ip", "203.0.113.66")],
        &[],
    )
    .await;
    let (st_ref, body_ref, _) = request(
        running.addr,
        Method::GET,
        "/.git/refs/heads/blog-main",
        &[("x-real-ip", "203.0.113.67")],
        &[],
    )
    .await;
    assert_eq!(st_cfg, StatusCode::OK);
    assert_eq!(st_log, StatusCode::OK);
    assert_eq!(st_ref, StatusCode::OK);
    assert!(body_cfg.contains("[core]"));
    assert!(body_log.contains("clone:"));
    assert_eq!(body_ref.trim().len(), 40);
    assert_ne!(body_cfg, body_log);
    assert_ne!(body_cfg, body_ref);
    running.stop().await;

    // 2. on_probing: false — under_fire still bans, but does NOT trigger oracle degradation.
    let disabled = start_kunato(&build_yaml("blocking", false)).await;
    for (ip, id_n) in [
        ("203.0.113.70", 1),
        ("203.0.113.70", 2),
        ("203.0.113.71", 3),
        ("203.0.113.72", 4),
    ] {
        let (st, _, hdrs) = request(
            disabled.addr,
            Method::GET,
            &format!("/vulnerabilities/sqli/?id={id_n}%20UNION%20SELECT%201"),
            &[("x-real-ip", ip), ("accept", "text/html")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(!hdrs.contains_key("x-ops-gateway"));
    }
    assert!(
        disabled
            .metrics
            .render(0)
            .contains("kunato_decoy_coupling_total{action=\"oracle-degraded\"} 0")
    );
    disabled.stop().await;
}

#[tokio::test]
async fn cross_site_subresource_trail_and_beacon_do_not_poison_decoy_telemetry() {
    let (upstream, _) = receipts().await;
    let config = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
allowed_hosts: [blog.example.test]
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
decoys:
  enabled: true
  camouflage: {{ mode: strict }}
  ladder: true
  trail: {{ enabled: true, landing: 6 }}
  steering: {{ enabled: true }}
  coupling: {{ enabled: true }}
  sites:
    - name: blog
      origin: https://blog.example.test
      sink: {SINK}
      presets: [dotenv]
"
    );
    let running = start_kunato(&config).await;

    // Harvest a beacon URL from `/.env` and valid trail URLs as the attacker.
    let attacker = "198.51.100.10";
    let (status, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let beacon_path = env_body
        .lines()
        .find_map(|line| {
            let idx = line.find("/_decoy/")?;
            let rest = &line[idx..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            let path = &rest[..end];
            path.contains("beacon").then(|| path.to_owned())
        })
        .unwrap_or_else(|| "/_decoy/api/v1/storage/beacon".to_owned());

    let (status, entry_body, _) = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/restore",
        &[("x-forwarded-for", attacker)],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{entry_body}");

    // Extract active trail candidate links across 3 hops.
    let extract_trail_links = |body: &str| -> Vec<String> {
        let mut links = Vec::new();
        let needle = "/_decoy/api/v1/storage/restore/";
        let mut rest = body;
        while let Some(pos) = rest.find(needle) {
            let after = &rest[pos..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ',' | ';')
                })
                .unwrap_or(after.len());
            let link = after[..end].to_owned();
            if !links.contains(&link) {
                links.push(link);
            }
            rest = &after[end..];
        }
        links
    };
    let mut harvested = Vec::new();
    let mut frontier = extract_trail_links(&entry_body);
    for _ in 0..3 {
        let mut next = Vec::new();
        for link in frontier {
            let (st, body, _) = request(
                running.addr,
                Method::GET,
                &link,
                &[("x-forwarded-for", attacker)],
                &[],
            )
            .await;
            if st == StatusCode::OK {
                harvested.push(link);
                for candidate in extract_trail_links(&body) {
                    if !harvested.contains(&candidate) && !next.contains(&candidate) {
                        next.push(candidate);
                    }
                }
            }
        }
        frontier = next;
    }
    assert!(
        !harvested.is_empty(),
        "expected harvested trail URLs from entry body: {entry_body}"
    );

    // Victim browser loads a third-party page embedding the beacon, lure, and
    // harvested trail URLs as cross-site images.
    let victim = "198.51.100.77";
    let cross_site_headers = [
        ("x-forwarded-for", victim),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-dest", "image"),
    ];
    let _ = request(running.addr, Method::GET, "/.env", &cross_site_headers, &[]).await;
    let _ = request(
        running.addr,
        Method::GET,
        &beacon_path,
        &cross_site_headers,
        &[],
    )
    .await;
    let _ = request(
        running.addr,
        Method::GET,
        "/_decoy/api/v1/storage/restore",
        &cross_site_headers,
        &[],
    )
    .await;
    for link in &harvested {
        let (st, _, _) = request(running.addr, Method::GET, link, &cross_site_headers, &[]).await;
        assert_eq!(st, StatusCode::OK, "{link}");
    }

    let snap = running.metrics.observations.snapshot(0).unwrap();
    assert!(
        !snap
            .decoy_sessions
            .iter()
            .any(|s| s.client.to_string() == victim),
        "cross-site subresource GETs must not create or promote a victim decoy session: {:?}",
        snap.decoy_sessions
    );
    for bucket in &snap.buckets {
        if let Some(activity) = bucket
            .additional
            .as_ref()
            .and_then(|a| a.decoy_activity.as_ref())
        {
            assert!(
                !activity
                    .adaptive_sources
                    .entries
                    .iter()
                    .any(|e| e.key == victim),
                "victim IP must not appear in adaptive_sources"
            );
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn oracle_degradation_serves_json_auth_and_rest_camouflage_for_wildcard_accept() {
    let (upstream, upstream_hits) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: blocking
client_ip: {{ trusted_proxies: [127.0.0.1/32], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: LOG
      window: 2m
      min_blocks: 2
      min_rules: 1
      ban: 2m
    under_fire: {{ enabled: false }}
    sequence: {{ enabled: false }}
    session: {{ enabled: false }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  camouflage: {{ mode: origin }}
  mcp: {{ enabled: true }}
  shadow: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      breadcrumb_headers: true
      on_probing: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query, body] }}
"
    );
    let running = start_kunato(&yaml).await;
    let attacker = "203.0.113.91";

    // Blocks 1 & 2 confirm probing.
    for n in [1, 2] {
        let (st, _, _) = request(
            running.addr,
            Method::POST,
            "/rest/user/login",
            &[
                ("x-real-ip", attacker),
                ("accept", "*/*"),
                ("content-type", "application/json"),
            ],
            format!("{{\"email\":\"{n} UNION SELECT 1\",\"password\":\"x\"}}").as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Block 3 on JSON auth endpoint with curl-like `Accept: */*`:
    // must return 401 or 422 JSON (never HTML blog search results or 200 OK).
    let hits_before = upstream_hits.load(Ordering::Relaxed);
    let (st_login, body_login, hdrs_login) = request(
        running.addr,
        Method::POST,
        "/rest/user/login",
        &[
            ("x-real-ip", attacker),
            ("accept", "*/*"),
            ("content-type", "application/json"),
        ],
        br#"{"email":"3 UNION SELECT 1","password":"x"}"#,
    )
    .await;
    assert!(
        st_login == StatusCode::UNAUTHORIZED || st_login == StatusCode::UNPROCESSABLE_ENTITY,
        "JSON auth endpoint must degrade to 401 or 422, got {st_login}: {body_login}"
    );
    assert_eq!(
        hdrs_login
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    assert!(!body_login.contains("<html"), "{body_login}");
    assert!(!body_login.contains("blog"), "{body_login}");
    assert!(!body_login.contains("items"), "{body_login}");
    assert!(body_login.contains("\"error\""), "{body_login}");
    assert!(body_login.contains("\"request_id\""), "{body_login}");
    assert!(hdrs_login.contains_key("x-request-id"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);

    // Block 4 on `/rest/products/search` with `Accept: */*` (no Content-Type):
    // must still degrade to JSON (200 or 422) without `"service":"blog"` in origin mode.
    let (st_rest, body_rest, hdrs_rest) = request(
        running.addr,
        Method::GET,
        "/rest/products/search?q=4%20UNION%20SELECT%201",
        &[("x-real-ip", attacker), ("accept", "*/*")],
        &[],
    )
    .await;
    assert!(
        st_rest == StatusCode::OK || st_rest == StatusCode::UNPROCESSABLE_ENTITY,
        "REST search endpoint must degrade to 200 or 422 JSON, got {st_rest}: {body_rest}"
    );
    assert_eq!(
        hdrs_rest
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    assert!(!body_rest.contains("<html"), "{body_rest}");
    assert!(!body_rest.contains("\"service\":\"blog\""), "{body_rest}");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);
    running.stop().await;
}

#[tokio::test]
async fn oracle_degradation_stealth_default_mirrors_origin_api_headers_and_json_envelope() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&upstream_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let path = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        hits.fetch_add(1, Ordering::Relaxed);
                        let body = if path == "/rest/admin/application-version" {
                            "{\"version\":\"17.0.0\"}"
                        } else {
                            "{\"status\":\"success\",\"data\":[{\"id\":1,\"name\":\"Apple Juice\"}]}"
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json; charset=utf-8")
                                .header("access-control-allow-origin", "*")
                                .header("x-content-type-options", "nosniff")
                                .header("x-frame-options", "SAMEORIGIN")
                                .header("feature-policy", "payment 'self'")
                                .header("x-recruiting", "/#/jobs")
                                .header("vary", "Accept-Encoding")
                                .header("etag", "W/\"3e-112233445566\"")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Default oracle_degradation (breadcrumb_headers omitted -> false) under origin camouflage.
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: true, action: LOG, window: 2m, min_blocks: 2, min_rules: 1, ban: 60s }}
    under_fire: {{ enabled: false }}
    sequence: {{ enabled: false }}
    session: {{ enabled: false }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  camouflage: {{ mode: origin }}
  mcp: {{ enabled: true }}
  shadow: {{ enabled: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity: {{ enabled: false }}
    sequence: {{ enabled: false }}
    oracle_degradation:
      enabled: true
      min_blocks: 2
      mode: camouflage
      on_probing: true
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;
    let attacker = "203.0.113.140";

    // Two distinct 2xx JSON paths seed OriginFingerprint (headers, X-Recruiting, ETag, JSON envelope).
    for path in [
        "/rest/admin/application-version",
        "/rest/products/search?q=apple",
    ] {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            path,
            &[("x-real-ip", attacker), ("accept", "*/*")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Blocks 1 & 2 confirm probing.
    for n in [1, 2] {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            &format!("/rest/products/search?q={n}%20UNION%20SELECT%201"),
            &[("x-real-ip", attacker), ("accept", "*/*")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Block 3 triggers stealth degraded response matching real origin headers and JSON envelope.
    let hits_before = upstream_hits.load(Ordering::Relaxed);
    let (st, body, hdrs) = request(
        running.addr,
        Method::GET,
        "/rest/products/search?q=3%20UNION%20SELECT%201",
        &[("x-real-ip", attacker), ("accept", "*/*")],
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "GET JSON search degrades to 200 OK: {body}"
    );
    // Express-style origin emits JSON with no trailing newline and no Cache-Control;
    // degraded JSON must match exact 30-byte length and weak ETag prefix W/"1e-...".
    assert_eq!(body, "{\"status\":\"success\",\"data\":[]}");
    assert_eq!(body.len(), 30);
    assert_eq!(
        hdrs.get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("30")
    );
    assert!(
        !hdrs.contains_key(http::header::CACHE_CONTROL),
        "origin JSON without Cache-Control must not acquire synthetic Cache-Control: {hdrs:?}"
    );
    assert_eq!(
        hdrs.get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    assert_eq!(
        hdrs.get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        hdrs.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN")
    );
    assert_eq!(
        hdrs.get("feature-policy").and_then(|v| v.to_str().ok()),
        Some("payment 'self'")
    );
    assert_eq!(
        hdrs.get("x-recruiting").and_then(|v| v.to_str().ok()),
        Some("/#/jobs")
    );
    assert_eq!(
        hdrs.get(http::header::VARY).and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert!(
        hdrs.get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("W/\"1e-")),
        "expected weak ETag matching 30-byte origin body: {hdrs:?}"
    );
    for forbidden in [
        "x-request-id",
        "x-ops-gateway",
        "x-diagnostic-console",
        "x-api-schema",
        "set-cookie",
    ] {
        assert!(
            !hdrs.contains_key(forbidden),
            "default origin stealth degradation must not leak {forbidden}: {hdrs:?}"
        );
    }
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);

    // Lures containing decoy credentials MUST still strip Access-Control-* headers!
    let (lure_st, _, lure_hdrs) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-real-ip", attacker)],
        &[],
    )
    .await;
    assert_eq!(lure_st, StatusCode::OK);
    assert!(
        !lure_hdrs.contains_key("access-control-allow-origin"),
        "secret-bearing decoy lure must keep CORS stripped: {lure_hdrs:?}"
    );

    running.stop().await;

    // Companion check: an origin emitting newline-terminated JSON with a safe
    // non-shared Cache-Control header has both mirrored onto degraded JSON.
    let nl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nl_upstream = nl_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = nl_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json; charset=utf-8")
                            .header("cache-control", "no-store")
                            .header("etag", "W/\"20-aabbccddeeff\"")
                            .body(Full::new(Bytes::from(
                                "{\"status\":\"ok\",\"items\":[{\"id\":1}]}\n",
                            )))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let nl_yaml = yaml.replace(&upstream.to_string(), &nl_upstream.to_string());
    let nl_running = start_kunato(&nl_yaml).await;
    let (st, _, _) = request(
        nl_running.addr,
        Method::GET,
        "/api/items",
        &[("x-real-ip", attacker), ("accept", "*/*")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for n in [1, 2] {
        let (st, _, _) = request(
            nl_running.addr,
            Method::GET,
            &format!("/api/items?q={n}%20UNION%20SELECT%201"),
            &[("x-real-ip", attacker), ("accept", "*/*")],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, nl_body, nl_hdrs) = request(
        nl_running.addr,
        Method::GET,
        "/api/items?q=3%20UNION%20SELECT%201",
        &[("x-real-ip", attacker), ("accept", "*/*")],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(nl_body, "{\"status\":\"ok\",\"items\":[]}\n");
    assert_eq!(
        nl_hdrs
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(
        nl_hdrs
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("W/\"1b-")),
        "expected weak ETag matching 27-byte newline-terminated JSON: {nl_hdrs:?}"
    );
    nl_running.stop().await;
}

#[tokio::test]
async fn ghost_spa_soft_404_intercepts_machine_discovery_without_overriding_real_docs_or_html() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let _ = req.into_body().collect().await;
                    let (ct, body) = match path.as_str() {
                        "/robots.txt" => (
                            "text/plain; charset=utf-8",
                            "User-agent: *\nDisallow: /private\n",
                        ),
                        "/swagger.json" => (
                            "application/json; charset=utf-8",
                            "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"real\"}}\n",
                        ),
                        "/docs" => (
                            "text/html; charset=utf-8",
                            "<!doctype html><html><body>Real HTML Docs</body></html>",
                        ),
                        _ => (
                            "text/html; charset=utf-8",
                            "<!doctype html><html><body>Angular SPA Fallback</body></html>",
                        ),
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", ct)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let build = |spa_soft_404: bool| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection: {{ enabled: true, requests_per_second: 2000, burst: 1000, global_requests_per_second: 10000 }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  families: [env, backup, api-docs]
  ghost: {{ upstream_404: true, rule_404: true, spa_soft_404: {spa_soft_404} }}
  discovery: {{ robots: true, sitemap: true, security_txt: true }}
  mcp: {{ enabled: true, discovery: true }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories: []
"
        )
    };

    let running = start_kunato(&build(true)).await;
    let hdr = &[("x-real-ip", "203.0.113.150")];

    // 200 text/html SPA fallbacks on strictly non-HTML machine discovery/specs become lures.
    let (st, body, hdrs) = request(running.addr, Method::GET, "/sitemap.xml", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("xml")),
        "SPA /sitemap.xml soft-404 should serve XML sitemap: {hdrs:?}"
    );
    assert!(body.contains("<urlset"), "{body}");

    let (st, body, hdrs) =
        request(running.addr, Method::GET, "/.well-known/mcp.json", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("json")),
        "SPA /.well-known/mcp.json soft-404 should serve Mirage MCP manifest: {hdrs:?}"
    );
    assert!(body.contains("mcp"), "{body}");

    let (st, body, hdrs) = request(running.addr, Method::GET, "/openapi.json", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("json")),
        "SPA /openapi.json soft-404 should serve decoy OpenAPI spec: {hdrs:?}"
    );
    assert!(body.contains("\"openapi\":\"3.0.3\""), "{body}");

    // Real non-HTML discovery/specs and legitimate HTML routes MUST NEVER be overridden.
    let (st, body, _) = request(running.addr, Method::GET, "/robots.txt", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Disallow: /private"), "{body}");

    let (st, body, _) = request(running.addr, Method::GET, "/swagger.json", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("\"title\":\"real\""), "{body}");

    let (st, body, _) = request(running.addr, Method::GET, "/docs", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Real HTML Docs"), "{body}");

    let (st, body, _) = request(running.addr, Method::GET, "/app/home", hdr, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Angular SPA Fallback"), "{body}");
    running.stop().await;

    // Disabling spa_soft_404 leaves 200 text/html responses untouched.
    let disabled = start_kunato(&build(false)).await;
    let (st, body, _) = request(
        disabled.addr,
        Method::GET,
        "/.well-known/mcp.json",
        hdr,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Angular SPA Fallback"), "{body}");
    disabled.stop().await;
}

#[tokio::test]
async fn bearer_token_taint_propagates_decoy_coupling_and_fast_ban_across_ip_rotation() {
    let (upstream, _) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
admin_access:
  enabled: true
  default: open
  presets: false
  functions:
    - name: panel
      paths: ['^/admin(/|$)']
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing: {{ enabled: false }}
    under_fire: {{ enabled: false }}
    session:
      enabled: true
      cookies: [PHPSESSID]
      taint_ttl: 15m
      taint_fast_ban_blocks: 3
      track_bearer: true
      propagate_decoy_coupling: true
    sequence:
      enabled: true
      action: BLOCK
      short_window: 5m
      threshold: 12
      min_dimensions: 2
      min_windows: 2
      ban: 60s
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  shadow: {{ enabled: true, require_cors_immune: true, intercept_open_admin: true }}
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 0.2
      burst: 4
      confirmed_requests_per_second: 0.2
      confirmed_burst: 1
      tarpit_min_delay: 0s
      tarpit_max_delay: 0s
    sequence: {{ enabled: true, weight: 4, fast_ban: false }}
    oracle_degradation: {{ enabled: false }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;
    let attacker_jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciJ9.sig_attacker_001";
    let innocent_jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJpbm5vY2VudCJ9.sig_innocent_002";

    // 1. IP1 obtains a decoy token and triggers CORS-immune OriginCredentialReuse while also
    //    carrying its own origin Bearer token via a tainted JWT policy violation (array claim).
    let forged_array_jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJkYXRhIjp7ImlkIjpbMSwyXX19.sig_forged_array_01";
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        "/api/Cards",
        &[
            ("x-real-ip", "203.0.113.160"),
            ("authorization", &format!("Bearer {forged_array_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. IP2 (fresh rotated IP!) presents the tainted bearer token on `/admin` -> immediately
    //    inherits Tier-2 decoy coupling at request head and is captured by Shadow Reality!
    let (st_shadow, shadow_body, _) = request(
        running.addr,
        Method::GET,
        "/admin",
        &[
            ("x-real-ip", "203.0.113.161"),
            ("authorization", &format!("Bearer {forged_array_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_shadow, StatusCode::UNAUTHORIZED);
    assert!(
        shadow_body.contains("Sign In")
            || shadow_body.contains("shadow")
            || shadow_body.contains("login"),
        "fresh rotated IP with tainted bearer token should enter Shadow Reality on turn 1: {shadow_body}"
    );
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_decoy_shadow_total{stage=\"capture\"} 1"),
        "expected shadow capture on rotated IP2"
    );

    // 3. Also verify decoy engagement + origin RuleBlock taints a normal Bearer JWT across IPs.
    let (st_env, env_body, _) = request(
        running.addr,
        Method::GET,
        "/.env",
        &[("x-real-ip", "203.0.113.162")],
        &[],
    )
    .await;
    assert_eq!(st_env, StatusCode::OK);
    let decoy_token = extract_token(&env_body);
    let (st_sink, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-real-ip", "203.0.113.162"),
            ("authorization", &format!("Bearer {decoy_token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_sink, StatusCode::OK);
    // Engaged IP (.162) hits a WAF RuleBlock while carrying attacker_jwt -> taints attacker_jwt!
    let (st_blk, _, _) = request(
        running.addr,
        Method::GET,
        "/api/search?q=1%20UNION%20SELECT%201",
        &[
            ("x-real-ip", "203.0.113.162"),
            ("authorization", &format!("Bearer {attacker_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_blk, StatusCode::FORBIDDEN);

    // Fresh IP (.163) carrying attacker_jwt inherits Tier-2 Gravity (confirmed_burst = 1):
    // 1st GET passes, 2nd GET immediately hits 429 Gravity without touching decoys!
    let (st_ok, _, _) = request(
        running.addr,
        Method::GET,
        "/api/items",
        &[
            ("x-real-ip", "203.0.113.163"),
            ("authorization", &format!("Bearer {attacker_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let (st_grav, _, _) = request(
        running.addr,
        Method::GET,
        "/api/items",
        &[
            ("x-real-ip", "203.0.113.163"),
            ("authorization", &format!("Bearer {attacker_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_grav, StatusCode::TOO_MANY_REQUESTS);

    // Rotating across .164, .165, .166 triggering 3 WAF blocks with attacker_jwt -> .166 fast-banned!
    for (idx, ip_str) in ["203.0.113.164", "203.0.113.165", "203.0.113.166"]
        .iter()
        .enumerate()
    {
        let (st, _, _) = request(
            running.addr,
            Method::GET,
            &format!("/api/search?q={idx}%20UNION%20SELECT%202"),
            &[
                ("x-real-ip", ip_str),
                ("authorization", &format!("Bearer {attacker_jwt}")),
            ],
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st_banned, _, _) = request(
        running.addr,
        Method::GET,
        "/api/items",
        &[
            ("x-real-ip", "203.0.113.166"),
            ("authorization", &format!("Bearer {attacker_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(
        st_banned,
        StatusCode::TOO_MANY_REQUESTS,
        "3rd cross-IP block on tainted Bearer token must fast-ban the rotated IP"
    );

    // Innocent user on a fresh IP with a different Bearer token is completely unaffected.
    let (st_clean, _, _) = request(
        running.addr,
        Method::GET,
        "/api/items",
        &[
            ("x-real-ip", "203.0.113.167"),
            ("authorization", &format!("Bearer {innocent_jwt}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st_clean, StatusCode::OK);
    running.stop().await;
}

#[tokio::test]
async fn gravity_stealth_tarpit_delays_grace_requests_and_falls_back_to_429() {
    let (upstream, count) = receipts().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection: {{ enabled: true, requests_per_second: 2000, burst: 1000, global_requests_per_second: 10000 }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  default_site: blog
  coupling:
    enabled: true
    engagement_ttl: 15m
    gravity:
      enabled: true
      requests_per_second: 0.2
      burst: 1
      confirmed_requests_per_second: 0.2
      confirmed_burst: 1
      tarpit_min_delay: 120ms
      tarpit_max_delay: 150ms
      tarpit_grace_requests: 2
      tarpit_max_concurrent: 2
    sequence: {{ enabled: false }}
    oracle_degradation: {{ enabled: false }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories: []
"
    );
    let running = start_kunato(&yaml).await;
    let attacker = &[("x-real-ip", "203.0.113.180")];

    // Engage attacker IP (Tier-2 via sink reuse).
    let (st, env_body, _) = request(running.addr, Method::GET, "/.env", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let token = extract_token(&env_body);
    let (st, _, _) = request(
        running.addr,
        Method::GET,
        SINK,
        &[
            ("x-real-ip", "203.0.113.180"),
            ("authorization", &format!("Bearer {token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1st origin GET consumes burst=1 immediately.
    let (st, _, _) = request(running.addr, Method::GET, "/api/items", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);

    // Next 2 over-budget requests are absorbed via bounded tarpit delay (no 429 flashed!).
    for _ in 0..2 {
        let started = tokio::time::Instant::now();
        let (st, _, _) = request(running.addr, Method::GET, "/api/items", attacker, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "grace request must incur tarpit delay, elapsed={:?}",
            started.elapsed()
        );
    }

    // 4th request exhausts grace -> delayed 429 without hitting upstream.
    let hits_before = count.load(Ordering::Relaxed);
    let started = tokio::time::Instant::now();
    let (st, _, _) = request(running.addr, Method::GET, "/api/items", attacker, &[]).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(100),
        "throttled request must incur tarpit delay, elapsed={:?}",
        started.elapsed()
    );
    assert_eq!(count.load(Ordering::Relaxed), hits_before);

    // Decoy route stays fast even while origin Gravity bucket is exhausted.
    let started = tokio::time::Instant::now();
    let (st, _, _) = request(running.addr, Method::GET, "/.env", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(100),
        "decoy route must stay fast: {:?}",
        started.elapsed()
    );

    running.stop().await;
}

#[tokio::test]
async fn spa_origin_adapts_decoys_root_mcp_and_degraded_rsc_sveltekit_while_php_stays_classic() {
    const NEXT_SHELL: &str = "<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=\"__next\"></div><script src=\"/_next/static/chunks/main.js\"></script></body></html>";

    let spa_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spa_upstream = spa_listener.local_addr().unwrap();
    let spa_task = tokio::spawn(async move {
        while let Ok((stream, _)) = spa_listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/phpinfo.php" {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header("x-powered-by", "Next.js")
                                .body(Full::new(Bytes::from_static(b"Not Found")))
                                .unwrap(),
                        );
                    }
                    if req.uri().path() == "/mcp" && req.method() == Method::POST {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from_static(b"Method Not Allowed")))
                                .unwrap(),
                        );
                    }
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("x-powered-by", "Next.js")
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(NEXT_SHELL.as_bytes())))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let spa_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{spa_upstream}
allowed_hosts: [{HOST}]
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection: {{ enabled: true, requests_per_second: 2000, burst: 1000, global_requests_per_second: 10000 }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  camouflage: {{ mode: origin }}
  ghost: {{ upstream_404: true, rule_404: false, spa_soft_404: true }}
  mcp: {{ enabled: true, ghost_root: true, expose_root: false }}
  coupling:
    enabled: true
    gravity: {{ enabled: false }}
    sequence: {{ enabled: false }}
    oracle_degradation: {{ enabled: true, mode: camouflage, min_blocks: 1 }}
  sites:
    - name: shop
      origin: https://{HOST}
      sink: {SINK}
      presets: [node-env]
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)\\bunion\\b.*\\bselect\\b', in: [query, body] }}
"
    );
    let spa = start_kunato(&spa_yaml).await;
    let attacker = &[("x-real-ip", "203.0.113.210")];

    // 1. Observe `/` so Kunato learns `OriginStack::NextJs` and the SPA root shell.
    let (st, _, _) = request(spa.addr, Method::GET, "/", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);

    // 2. Stack-adapted `node-env` decoys (`/.env.local` and `/.npmrc`).
    let (st, env_body, _) = request(spa.addr, Method::GET, "/.env.local", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(env_body.contains("NODE_ENV=production"));
    assert!(env_body.contains("DATABASE_URL=postgresql://"));
    assert!(env_body.contains("NEXT_PUBLIC_APP_URL="));
    assert!(!env_body.contains("DB_CONNECTION=mysql"));
    let decoy_token = extract_token(&env_body);

    let (st, npmrc_body, _) = request(spa.addr, Method::GET, "/.npmrc", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(npmrc_body.contains("_authToken="));

    // 3. Format-authentic `.log`, `.md.bak`, OIDC discovery, and JS source map via SPA soft-404 ghosting.
    let (st, log_body, _) = request(spa.addr, Method::GET, "/debug.log", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!log_body.contains("phpinfo"));
    assert!(log_body.contains("server.mjs"));

    let (st, md_bak, _) = request(
        spa.addr,
        Method::GET,
        "/ftp/coupons_2013.md.bak",
        attacker,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!md_bak.contains("<?php"));

    let (st, oidc_body, _) = request(
        spa.addr,
        Method::GET,
        "/.well-known/openid-configuration",
        attacker,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let oidc: serde_json::Value = serde_json::from_str(&oidc_body).expect("oidc json");
    assert_eq!(oidc["issuer"], format!("https://{HOST}"));
    assert!(oidc.get("openapi").is_none());

    let (st, smap_body, _) =
        request(spa.addr, Method::GET, "/assets/main.js.map", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let smap: serde_json::Value = serde_json::from_str(&smap_body).expect("sourcemap json");
    assert_eq!(smap["version"], 3);

    // 3b. On an observed Next.js origin, a real 404 on `/phpinfo.php` is NOT ghost-replaced with PHP `phpinfo()` HTML.
    let (st, php_on_spa, _) = request(spa.addr, Method::GET, "/phpinfo.php", attacker, &[]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!php_on_spa.contains("phpinfo()"));

    // 4. Root `POST /mcp` takes over SPA non-JSON `405` via `ghost_root` + `spa_soft_404`.
    let (st, mcp_init, _) = request(
        spa.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-real-ip", "203.0.113.210"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp_init.contains("protocolVersion"));

    let (st, mcp_admin, _) = request(
        spa.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-real-ip", "203.0.113.210"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"internal://shop/ops/admin-gateway.md"}}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp_admin.contains("/api/admin"));
    assert!(!mcp_admin.contains("/wp-admin"));

    // 5. Engage Tier-2 via sink reuse, then verify RSC Flight and SvelteKit data degraded oracles.
    let (st, _, _) = request(
        spa.addr,
        Method::GET,
        SINK,
        &[
            ("x-real-ip", "203.0.113.210"),
            ("authorization", &format!("Bearer {decoy_token}")),
        ],
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st_rsc, rsc_body, rsc_headers) = request(
        spa.addr,
        Method::GET,
        "/dashboard?q=1%20UNION%20SELECT%201",
        &[
            ("x-real-ip", "203.0.113.210"),
            ("rsc", "1"),
            ("accept", "text/x-component"),
        ],
        &[],
    )
    .await;
    assert_eq!(st_rsc, StatusCode::OK);
    assert!(
        rsc_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/x-component"))
    );
    assert!(rsc_body.starts_with("0:{"));

    let (st_sk, sk_body, _) = request(
        spa.addr,
        Method::GET,
        "/items/__data.json?q=1%20UNION%20SELECT%201",
        &[("x-real-ip", "203.0.113.210"), ("accept", "*/*")],
        &[],
    )
    .await;
    assert_eq!(st_sk, StatusCode::OK);
    let sk_json: serde_json::Value = serde_json::from_str(&sk_body).expect("sveltekit json");
    assert_eq!(sk_json["type"], "data");

    spa.stop().await;
    spa_task.abort();

    // 6. Classic PHP/Apache origin stays 100% classic (MySQL dotenv, phpinfo, /wp-admin in MCP).
    let php_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let php_upstream = php_listener.local_addr().unwrap();
    let php_task = tokio::spawn(async move {
        while let Ok((stream, _)) = php_listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/phpinfo.php" {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header("server", "Apache/2.4.58 (Ubuntu)")
                                .header("x-powered-by", "PHP/8.2.15")
                                .body(Full::new(Bytes::from_static(b"Not Found")))
                                .unwrap(),
                        );
                    }
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("server", "Apache/2.4.58 (Ubuntu)")
                            .header("x-powered-by", "PHP/8.2.15")
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(
                                b"<html><body>Blog</body></html>",
                            )))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let php_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{php_upstream}
allowed_hosts: [{HOST}]
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
decoys:
  enabled: true
  on_reuse: MIRAGE
  camouflage: {{ mode: origin }}
  mcp: {{ enabled: true, expose_root: true }}
  sites:
    - name: blog
      origin: https://{HOST}
      sink: {SINK}
      presets: [dotenv]
categories: []
"
    );
    let php = start_kunato(&php_yaml).await;
    let (st, _, _) = request(php.addr, Method::GET, "/", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let (st, php_env, _) = request(php.addr, Method::GET, "/.env", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(php_env.contains("DB_CONNECTION=mysql"));
    assert!(!php_env.contains("NEXT_PUBLIC_APP_URL"));
    let (st, phpinfo, _) = request(php.addr, Method::GET, "/phpinfo.php", attacker, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(phpinfo.contains("phpinfo()"));
    let (st, php_mcp_admin, _) = request(
        php.addr,
        Method::POST,
        "/mcp",
        &[
            ("x-real-ip", "203.0.113.210"),
            ("content-type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"internal://blog/ops/admin-gateway.md"}}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(php_mcp_admin.contains("/wp-admin"));

    php.stop().await;
    php_task.abort();
}
