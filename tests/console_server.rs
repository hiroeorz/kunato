use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use kunato::console::collector::{Collector, CollectorConfig, CollectorHealth};
use kunato::console::runtime::{ConsoleRuntime, LiveState};
use kunato::console::server::ConsoleServer;
use kunato::console::{StorageConfig, WriterConfig};
use kunato::observations::{self, Observations};
use kunato::proxy::{BodyExt, Full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn fast_writer() -> WriterConfig {
    WriterConfig {
        metric_flush: Duration::from_millis(1),
        event_flush: Duration::from_millis(1),
        min_commit_interval: Duration::from_millis(1),
        ..WriterConfig::default()
    }
}

async fn requests(history: &Arc<Observations>, count: usize, rejected: bool) {
    for _ in 0..count {
        observations::observe(history.clone(), async {
            if rejected {
                observations::reject(kunato::console::model::RejectionReason::Rule);
            }
            http::Response::builder()
                .status(if rejected { 403 } else { 200 })
                .body(())
                .unwrap()
        })
        .await;
    }
}

fn console_yaml(dir: &std::path::Path, extra: &str) -> String {
    format!(
        "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
admin: {{ listen: 127.0.0.1:9090 }}
console:
  enabled: true
  listen: 127.0.0.1:0
  source: 127.0.0.1:9090
  instance: test-console
  storage_dir: {}
{extra}",
        dir.display()
    )
}

struct Running {
    address: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

async fn start(
    yaml: &str,
    live: watch::Receiver<Option<Arc<LiveState>>>,
    reader: kunato::console::HistoryReader,
) -> Running {
    let console = kunato::config::parse(yaml)
        .expect("valid console config")
        .console;
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (_edr, edr_rx) = watch::channel(None);
    let server = ConsoleServer::bind(&console, live, edr_rx, reader, shutdown_rx.clone())
        .await
        .expect("bind console");
    let address = server.local_addr().expect("address");
    let task = tokio::spawn(server.run(shutdown_rx));
    Running {
        address,
        shutdown,
        task,
    }
}

type HttpClient = Client<HttpConnector, Full<Bytes>>;

fn client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build_http()
}

async fn request(
    client: &HttpClient,
    address: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
) -> (StatusCode, String, Option<String>) {
    let mut builder = Request::builder()
        .uri(format!("http://{address}{path}"))
        .method(method);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let body = body.map_or_else(
        || Full::new(Bytes::new()),
        |body| Full::new(Bytes::from(body.to_owned())),
    );
    let response = client
        .request(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let cookie = response
        .headers()
        .get(http::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned(), cookie)
}

async fn raw(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    String::from_utf8_lossy(&response).into_owned()
}

fn http_get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
}

async fn seeded_collector(
    dir: &std::path::Path,
) -> (
    kunato::console::HistoryReader,
    kunato::observations::StatisticsSnapshot,
    CollectorHealth,
    u64,
) {
    let mut storage = StorageConfig::new(dir.join("history"));
    storage.event_retention = Duration::from_secs(3600);
    let config = CollectorConfig {
        instance: "test-console".to_owned(),
        ..CollectorConfig::default()
    };
    let mut collector = Collector::start(storage, fast_writer(), config)
        .await
        .expect("collector");
    let reader = collector.history_reader();
    let history = Arc::new(Observations::new());
    requests(&history, 4, true).await;
    let packet = history.snapshot(0).expect("snapshot");
    collector.receive(packet.clone()).await.expect("receive");
    let health = collector.health();
    let report = collector
        .shutdown(Duration::from_secs(2))
        .await
        .expect("shutdown");
    assert!(!report.timed_out);
    let minute_start = packet.buckets[0].start_ms;
    (reader, packet, health, minute_start)
}

#[tokio::test]
async fn edr_api_serves_the_published_view_and_rejects_writes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, _packet, _health, _) = seeded_collector(temp.path()).await;
    let yaml = console_yaml(temp.path(), "  edr: { enabled: true }\n");
    let console = kunato::config::parse(&yaml).expect("config").console;
    let (_live, live_rx) = watch::channel(None);
    let (edr_tx, edr_rx) = watch::channel(None);
    edr_tx
        .send(Some(Arc::new(kunato::console::edr::failed(
            console.edr,
            "test failure",
        ))))
        .expect("view");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let server = ConsoleServer::bind(&console, live_rx, edr_rx, reader, shutdown_rx.clone())
        .await
        .expect("bind");
    let address = server.local_addr().expect("address");
    let task = tokio::spawn(server.run(shutdown_rx));
    let client = client();

    let (status, body, _) = request(&client, address, Method::GET, "/api/v1/edr", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["enabled"], true);
    assert!(value["now_ms"].is_u64());
    assert_eq!(value["view"]["state"], "failed");
    assert_eq!(value["view"]["error"], "test failure");
    assert_eq!(value["view"]["detectors"].as_array().map(Vec::len), Some(4));

    let (status, _, _) = request(&client, address, Method::POST, "/api/v1/edr", &[], None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let _ = shutdown.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn serves_history_live_state_and_assets() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, minute_start) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet.clone()),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let running = start(&console_yaml(temp.path(), ""), rx, reader).await;
    let client = client();

    let (status, body, _) = request(&client, running.address, Method::GET, "/", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Kunato console"), "{body}");
    assert!(
        body.contains(
            r#"<button type="button" class="period-option" data-period-ms="604800000" aria-pressed="true""#
        ),
        "{body}"
    );
    assert!(!body.contains(r#"id="range""#), "{body}");

    for (path, marker) in [
        ("/core.js", "Shared console state"),
        ("/topology.js", "Real-time monitor topology"),
        ("/charts.js", "Metrics view rendering"),
        ("/edr.js", "EDR view rendering"),
        ("/app.js", "Console bootstrap"),
    ] {
        let (status, body, _) =
            request(&client, running.address, Method::GET, path, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert!(body.starts_with("\"use strict\";"), "{path}: {body}");
        assert!(body.contains(marker), "{path}: {body}");
    }

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/world-map.js",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("KUNATO_WORLD_MAP"), "{body}");

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/health",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health: serde_json::Value = serde_json::from_str(&body).expect("health json");
    assert_eq!(health["version"], 1);
    assert_eq!(health["collection"]["connected"], true);
    assert_eq!(health["console"]["instance"], "test-console");

    let path = format!(
        "/api/v1/history?from_ms={minute_start}&until_ms={}&limit=10",
        packet.observed_at_ms + 60_000
    );
    let (status, body, _) = request(&client, running.address, Method::GET, &path, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: serde_json::Value = serde_json::from_str(&body).expect("history json");
    assert!(
        page["buckets"]
            .as_array()
            .is_some_and(|buckets| !buckets.is_empty()),
        "{body}"
    );
    assert_eq!(page["instance"], "test-console");
    assert!(
        page["buckets"][0]["reasons"]["rule"]["sum"]
            .as_u64()
            .is_some_and(|sum| sum >= 4),
        "{body}"
    );

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/history?range_ms=3600000&limit=10",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: serde_json::Value = serde_json::from_str(&body).expect("history json");
    let until = page["until_ms"].as_u64().expect("until_ms");
    let from = page["from_ms"].as_u64().expect("from_ms");
    assert_eq!(from, until - 3_600_000, "{body}");
    assert!(
        page["buckets"]
            .as_array()
            .is_some_and(|buckets| !buckets.is_empty()),
        "{body}"
    );

    for path in [
        "/api/v1/history?range_ms=3600000&from_ms=0",
        "/api/v1/history?range_ms=3600000&until_ms=180000",
        "/api/v1/history?range_ms=0",
        "/api/v1/history?range_ms=3000000000",
    ] {
        let (status, body, _) =
            request(&client, running.address, Method::GET, path, &[], None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
    }

    let path = format!(
        "/api/v1/history?from_ms={minute_start}&until_ms={}&site=default",
        packet.observed_at_ms + 60_000
    );
    let (status, body, _) = request(&client, running.address, Method::GET, &path, &[], None).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert!(body.contains("per-site"), "{body}");

    let path = format!(
        "/api/v1/correlations?from_ms={minute_start}&until_ms={}",
        packet.observed_at_ms + 60_000
    );
    let (status, body, _) = request(&client, running.address, Method::GET, &path, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"records\""), "{body}");

    let (status, _, _) = request(
        &client,
        running.address,
        Method::POST,
        "/api/v1/history",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn streams_the_latest_state_over_sse() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let running = start(&console_yaml(temp.path(), ""), rx, reader).await;

    let mut stream = TcpStream::connect(running.address).await.expect("connect");
    stream
        .write_all(http_get("/api/v1/live").as_bytes())
        .await
        .expect("write");
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("stream timeout")
            .expect("stream read");
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buffer);
        if text.contains("event: state") && text.contains("\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    assert!(text.contains("content-type: text/event-stream"), "{text}");
    assert!(text.contains("id: "), "{text}");
    assert!(text.contains("\"snapshot\""), "{text}");
    assert!(text.contains("\"replayed\":true"), "{text}");

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn rejects_forwarding_markers_and_foreign_hosts() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let running = start(&console_yaml(temp.path(), ""), rx, reader).await;

    let response = raw(
        running.address,
        "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");

    let response = raw(
        running.address,
        "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 421"), "{response}");

    let response = raw(
        running.address,
        "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn auth_session_flow_and_bearer_access() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let yaml = console_yaml(
        temp.path(),
        "  auth:
    enabled: true
",
    );
    let running = start(&yaml, rx, reader).await;
    let client = client();

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/health",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/live",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let token_path = temp.path().join("console-token");
    let token = std::fs::read_to_string(&token_path).expect("token file");
    let token = token.trim();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (status, _, _) = request(&client, running.address, Method::GET, "/login", &[], None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body, cookie) = request(
        &client,
        running.address,
        Method::POST,
        "/api/v1/session",
        &[("content-type", "application/json".to_owned())],
        Some(&format!("{{\"token\":\"{token}\"}}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = cookie.expect("session cookie");
    assert!(cookie.starts_with("kunato_console="), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    let session = cookie.split(';').next().expect("cookie pair");

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/health",
        &[("cookie", session.to_owned())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/health",
        &[("authorization", format!("Bearer {token}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut live_stream = TcpStream::connect(running.address).await.expect("connect");
    live_stream
        .write_all(
            format!(
                "GET /api/v1/live HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {session}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write live request");
    let mut live_bytes = Vec::new();
    let mut live_chunk = [0u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(3), live_stream.read(&mut live_chunk))
            .await
            .expect("live stream timeout")
            .expect("live stream read");
        assert!(read > 0, "the stream must open before logout");
        live_bytes.extend_from_slice(&live_chunk[..read]);
        let text = String::from_utf8_lossy(&live_bytes);
        if text.contains("event: state") && text.contains("\n\n") {
            break;
        }
    }

    let (status, _, _) = request(
        &client,
        running.address,
        Method::DELETE,
        "/api/v1/session",
        &[("cookie", session.to_owned())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let read = live_stream
                .read(&mut live_chunk)
                .await
                .expect("stream read");
            if read == 0 {
                break true;
            }
        }
    })
    .await
    .expect("the revoked stream must close");
    assert!(closed, "the SSE stream must end after session revocation");

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/health",
        &[("cookie", session.to_owned())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn auth_limits_repeated_failed_logins() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let yaml = console_yaml(
        temp.path(),
        "  auth:
    enabled: true
",
    );
    let running = start(&yaml, rx, reader).await;

    for attempt in 0..6 {
        let response = raw(
            running.address,
            "POST /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"token\":\"wrong\"}",
        )
        .await;
        if attempt < 5 {
            assert!(
                response.starts_with("HTTP/1.1 401"),
                "{attempt}: {response}"
            );
        } else {
            assert!(
                response.starts_with("HTTP/1.1 429"),
                "{attempt}: {response}"
            );
            assert!(
                response.to_lowercase().contains("retry-after:"),
                "{response}"
            );
        }
    }

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn wrong_bearer_attempts_are_limited_like_logins() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let yaml = console_yaml(
        temp.path(),
        "  auth:
    enabled: true
",
    );
    let running = start(&yaml, rx, reader).await;

    for attempt in 0..6 {
        let response = raw(
            running.address,
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
        )
        .await;
        if attempt < 5 {
            assert!(
                response.starts_with("HTTP/1.1 401"),
                "{attempt}: {response}"
            );
        } else {
            assert!(
                response.starts_with("HTTP/1.1 429"),
                "{attempt}: {response}"
            );
            assert!(
                response.to_lowercase().contains("retry-after:"),
                "{response}"
            );
        }
    }

    // The limiter throttles guessing, not the operator: the correct token
    // keeps working while the address is over the failure limit.
    let token_path = temp.path().join("console-token");
    let token = std::fs::read_to_string(&token_path).expect("token file");
    let token = token.trim();
    let response = raw(
        running.address,
        &format!(
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "correct bearer must not be limited: {response}"
    );

    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn ip_info_accepts_raw_ipv6_literals() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, _packet, _health, _) = seeded_collector(temp.path()).await;
    let (_live_tx, live_rx) = watch::channel(None);
    let running = start(&console_yaml(temp.path(), ""), live_rx, reader).await;
    let client = client();

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info?ip=2001:db8::1",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["ip"], "2001:db8::1");
    assert_eq!(value["state"], "not_global");

    // The strict parser still rejects percent-encoded values; the bundled UI
    // sends raw literals (see `ipQueryValue` in app.js).
    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info?ip=2001%3Adb8%3A%3A1",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    running.stop().await;
}

#[tokio::test]
async fn source_allowlist_denies_loopback_when_not_listed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));
    let yaml = console_yaml(
        temp.path(),
        "  allowed_clients: ['192.0.2.0/24']
",
    );
    let running = start(&yaml, rx, reader).await;
    let response = raw(running.address, &http_get("/")).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    running.stop().await;
    drop(tx);
}

#[tokio::test]
async fn tls_serves_a_combined_key_and_chain_bundle() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, packet, health, _) = seeded_collector(temp.path()).await;
    let live = LiveState {
        snapshot: Some(packet),
        health,
    };
    let (tx, rx) = watch::channel(Some(Arc::new(live)));

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let bundle = temp.path().join("combined.pem");
    let mut pem = certified.signing_key.serialize_pem();
    pem.push_str(&certified.cert.pem());
    std::fs::write(&bundle, pem).expect("bundle");

    let yaml = console_yaml(
        temp.path(),
        &format!(
            "  tls:
    cert_file: {}
  auth:
    enabled: true
",
            bundle.display()
        ),
    );
    let running = start(&yaml, rx, reader).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certified.cert.der().clone())
        .expect("trust anchor");
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let stream = TcpStream::connect(running.address).await.expect("connect");
    let mut stream = connector.connect(name, stream).await.expect("handshake");
    stream
        .write_all(b"GET /api/v1/session HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"tls\":true"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("strict-transport-security: max-age=31536000"),
        "{response}"
    );

    let token = std::fs::read_to_string(temp.path().join("console-token")).expect("token file");
    let body = format!("{{\"token\":\"{}\"}}", token.trim());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certified.cert.der().clone())
        .expect("trust anchor");
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let stream = TcpStream::connect(running.address).await.expect("connect");
    let mut stream = connector.connect(name, stream).await.expect("handshake");
    stream
        .write_all(
            format!(
                "POST /api/v1/session HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .as_bytes(),
        )
        .await
        .expect("write login");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read login");
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("set-cookie: __Host-kunato_console="),
        "{response}"
    );
    for attribute in ["Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(response.contains(attribute), "{attribute}: {response}");
    }

    running.stop().await;
    drop(tx);
}

async fn spawn_snapshot_source(
    snapshot: kunato::observations::StatisticsSnapshot,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let json = Arc::new(serde_json::to_vec(&snapshot).expect("snapshot json"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("source bind");
    let address = listener.local_addr().expect("source address");
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let json = Arc::clone(&json);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |_request| {
                    let json = Arc::clone(&json);
                    async move {
                        Ok::<_, std::convert::Infallible>(http::Response::new(
                            kunato::proxy::full_body(json.as_ref().clone()),
                        ))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, task)
}

#[tokio::test]
async fn runtime_runs_the_console_edr_task_and_saves_its_state() {
    use kunato::edr::live::{LiveConfig, LiveEdr};

    let temp = tempfile::tempdir().expect("tempdir");
    let history = Arc::new(Observations::new());
    requests(&history, 2, false).await;
    let packet = history.snapshot(0).expect("snapshot");
    let (source, source_task) = spawn_snapshot_source(packet).await;
    let storage = temp.path().join("console");

    let yaml = format!(
        "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
admin: {{ listen: 127.0.0.1:9090 }}
console:
  enabled: true
  listen: 127.0.0.1:0
  source: {source}
  instance: runtime-edr-test
  storage_dir: {}
  edr:
    enabled: true
    window: 1h
    baseline: 1h
",
        storage.display()
    );
    let config = kunato::config::parse(&yaml).expect("config");
    let geoip = config.geoip.clone();
    let runtime = ConsoleRuntime::start(config.console, geoip)
        .await
        .expect("runtime");
    let address = runtime.address;
    let client = client();

    let mut connected = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (status, body, _) =
            request(&client, address, Method::GET, "/api/v1/health", &[], None).await;
        if status == StatusCode::OK {
            let value: serde_json::Value = serde_json::from_str(&body).expect("health");
            if value["collection"]["connected"] == true {
                connected = true;
                break;
            }
        }
    }
    assert!(connected, "console did not connect to the snapshot source");
    let (status, body, _) = request(&client, address, Method::GET, "/api/v1/edr", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).expect("EDR view");
    assert_eq!(value["enabled"], true);
    assert!(value["view"].is_object(), "published EDR view: {body}");
    assert_eq!(value["view"]["detectors"].as_array().map(Vec::len), Some(4));
    assert!(
        matches!(
            value["view"]["state"].as_str(),
            Some("starting" | "running")
        ),
        "state: {}",
        value["view"]["state"]
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    runtime.shutdown().await.expect("shutdown");
    source_task.abort();

    let state_path = storage.join("edr-state.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&state_path)
                .expect("EDR state file")
                .mode()
                & 0o077,
            0,
            "EDR state must not be group/world accessible"
        );
    }
    let state = LiveEdr::load(
        &state_path,
        LiveConfig {
            window: Duration::from_secs(3600),
            baseline: Duration::from_secs(3600),
            poll_interval: Duration::from_secs(1),
            ring: Duration::from_secs(720),
            thresholds: Default::default(),
        },
    )
    .expect("load state")
    .expect("saved state");
    assert!(state.retained_minutes() > 0);
}
#[tokio::test]
async fn runtime_collects_from_the_loopback_snapshot_source() {
    let temp = tempfile::tempdir().expect("tempdir");
    let history = Arc::new(Observations::new());
    requests(&history, 2, false).await;
    let packet = history.snapshot(0).expect("snapshot");
    let (source, source_task) = spawn_snapshot_source(packet).await;

    let yaml = format!(
        "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
admin: {{ listen: 127.0.0.1:9090 }}
console:
  enabled: true
  listen: 127.0.0.1:0
  source: {source}
  instance: runtime-test
  storage_dir: {}
",
        temp.path().join("console").display()
    );
    let config = kunato::config::parse(&yaml).expect("config");
    let geoip = config.geoip.clone();
    let runtime = ConsoleRuntime::start(config.console, geoip)
        .await
        .expect("runtime");
    let address = runtime.address;
    let client = client();

    let mut connected = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (status, body, _) =
            request(&client, address, Method::GET, "/api/v1/health", &[], None).await;
        if status == StatusCode::OK {
            let value: serde_json::Value = serde_json::from_str(&body).expect("health");
            if value["collection"]["connected"] == true {
                connected = true;
                break;
            }
        }
    }
    assert!(connected, "console did not connect to the snapshot source");
    runtime.shutdown().await.expect("shutdown");
    source_task.abort();
}

#[tokio::test]
async fn ip_info_serves_embedded_asn_and_rejects_invalid_addresses() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, _packet, _health, _) = seeded_collector(temp.path()).await;
    let (_live_tx, live_rx) = watch::channel(None);
    let running = start(&console_yaml(temp.path(), ""), live_rx, reader).await;
    let client = client();

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info?ip=8.8.8.8",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["ip"], "8.8.8.8");
    assert_eq!(value["state"], "ok");
    assert_eq!(value["asn"], 15169);
    assert_eq!(value["source"], "embedded");
    assert_eq!(value["database"], "DB-IP ASN Lite");
    assert!(value["built_at_ms"].is_u64());
    assert_eq!(value["stale"], false);

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info?ip=203.0.113.1",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["state"], "not_global");
    assert!(value["asn"].is_null());

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info?ip=not-an-ip",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/ip-info",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = request(
        &client,
        running.address,
        Method::POST,
        "/api/v1/ip-info?ip=8.8.8.8",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    running.stop().await;
}

#[tokio::test]
async fn rdap_api_is_disabled_by_default_and_rejects_invalid_addresses() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, _packet, _health, _) = seeded_collector(temp.path()).await;
    let (_live_tx, live_rx) = watch::channel(None);
    let running = start(&console_yaml(temp.path(), ""), live_rx, reader).await;
    let client = client();

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/rdap?ip=8.8.8.8",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["enabled"], false);
    assert_eq!(value["state"], "disabled");
    assert!(value["record"].is_null());

    let (status, _, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/rdap?ip=not-an-ip",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = request(
        &client,
        running.address,
        Method::POST,
        "/api/v1/rdap?ip=8.8.8.8",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    running.stop().await;
}

#[tokio::test]
async fn rdap_api_reports_non_global_addresses_without_a_network_query() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (reader, _packet, _health, _) = seeded_collector(temp.path()).await;
    let (_live_tx, live_rx) = watch::channel(None);
    let yaml = console_yaml(temp.path(), "  ip_info: { rdap: { enabled: true } }\n");
    let running = start(&yaml, live_rx, reader).await;
    let client = client();

    let (status, body, _) = request(
        &client,
        running.address,
        Method::GET,
        "/api/v1/rdap?ip=203.0.113.1",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(value["enabled"], true);
    assert_eq!(value["state"], "not_global");
    assert!(value["record"].is_null());

    running.stop().await;
}
