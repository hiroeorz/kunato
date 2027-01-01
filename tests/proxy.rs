use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use kunato::admin::AdminServer;
use kunato::admin_access::AccessState;
use kunato::config;
use kunato::metrics::Metrics;
use kunato::proxy::server::Server;
use kunato::proxy::{BodyExt, Full};
use kunato::snapshot::Snapshot;

#[path = "proxy/decoys.rs"]
mod decoys;
#[path = "proxy/observations.rs"]
mod observations;

struct PendingBody;

impl Body for PendingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

struct OneShotBody(Option<Frame<Bytes>>);

impl Body for OneShotBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.get_mut().0.take().map(Ok))
    }
}

async fn spawn_header_echo_upstream(header: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| async move {
                    let value = request
                        .headers()
                        .get(header)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(value))))
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

const SESSION_SET_COOKIES: [&str; 2] = [
    "session_id=opaque%2Bvalue%3D--signature; Path=/; HttpOnly; Secure; SameSite=Lax",
    "_goodify_space_session=encrypted%2Fvalue%3D; Path=/; Expires=Thu, 22 Oct 2026 12:00:00 GMT; HttpOnly; Secure",
];

async fn spawn_cookie_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    assert_eq!(request.version(), Version::HTTP_11);
                    let cookies = request
                        .headers()
                        .get_all("cookie")
                        .iter()
                        .map(|value| value.as_bytes())
                        .collect::<Vec<_>>()
                        .join(b"\n".as_slice());
                    let mut response = Response::new(Full::new(Bytes::from(cookies)));
                    for cookie in SESSION_SET_COOKIES {
                        response
                            .headers_mut()
                            .append("set-cookie", HeaderValue::from_static(cookie));
                    }
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    addr
}

async fn spawn_upstream(status: StatusCode, body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |_request: Request<Incoming>| async move {
                    let mut response =
                        Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                    *response.status_mut() = status;
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn spawn_rules_server(rules: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind rules server");
    let addr = listener.local_addr().expect("rules server address");
    let rules = Arc::new(rules);
    let checksum = Arc::new(sha256_hex(&rules).into_bytes());

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let rules = Arc::clone(&rules);
            let checksum = Arc::clone(&checksum);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| {
                    let rules = Arc::clone(&rules);
                    let checksum = Arc::clone(&checksum);
                    async move {
                        let body = match request.uri().path() {
                            "/rules.yaml" => Some(rules.as_ref().clone()),
                            "/rules.yaml.sha256" => Some(checksum.as_ref().clone()),
                            _ => None,
                        };
                        let found = body.is_some();
                        let payload = body.map(Bytes::from).unwrap_or_else(Bytes::new);
                        let mut response = Response::new(Full::new(payload));
                        if !found {
                            *response.status_mut() = StatusCode::NOT_FOUND;
                        }
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_body_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| async move {
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .map(|collected| collected.to_bytes())
                        .unwrap_or_default();
                    Ok::<_, Infallible>(Response::new(Full::new(body)))
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_encoded_response_upstream(
    status: StatusCode,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Vec<u8>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let headers = headers.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |_request: Request<Incoming>| {
                    let headers = headers.clone();
                    let body = body.clone();
                    async move {
                        let mut response = Response::new(Full::new(Bytes::from(body)));
                        *response.status_mut() = status;
                        for (name, value) in headers {
                            response.headers_mut().insert(name, value);
                        }
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_html_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(|request: Request<Incoming>| async move {
                    let (status, body) = match request.uri().path() {
                        "/files/" => (
                            StatusCode::OK,
                            "<html><head><title>Index of /files/</title></head>\
                             <body><h1>Index of /files/</h1></body></html>",
                        ),
                        "/dashboard/" => (
                            StatusCode::OK,
                            "<html><head><title>Dashboard</title></head>\
                             <body><h1>Dashboard</h1></body></html>",
                        ),
                        _ => (
                            StatusCode::NOT_FOUND,
                            "<html><head><title>Not Found</title></head></html>",
                        ),
                    };
                    let mut response =
                        Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                    *response.status_mut() = status;
                    response.headers_mut().insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_default_page_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(|request: Request<Incoming>| async move {
                    let (status, body) = match request.uri().path() {
                        "/" => (
                            StatusCode::OK,
                            "<html><head><title>Apache2 Ubuntu Default Page: It works</title></head>\
                             <body><h1>It works!</h1></body></html>",
                        ),
                        "/index.nginx-debian.html" => (
                            StatusCode::OK,
                            "<html><head><title>Welcome to nginx!</title></head>\
                             <body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web \
                             server is successfully installed and working.</p></body></html>",
                        ),
                        "/iisstart.htm" => (
                            StatusCode::OK,
                            "<html><head><title>IIS Windows Server</title></head>\
                             <body><h1>Internet Information Services</h1></body></html>",
                        ),
                        "/index.html" | "/dashboard" => (
                            StatusCode::OK,
                            "<html><head><title>Application</title></head>\
                             <body><h1>Application</h1></body></html>",
                        ),
                        _ => (
                            StatusCode::NOT_FOUND,
                            "<html><head><title>Not Found</title></head></html>",
                        ),
                    };
                    let mut response =
                        Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                    *response.status_mut() = status;
                    response.headers_mut().insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_stalling_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                if String::from_utf8_lossy(&request[..read]).starts_with("GET /ok ") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .await;
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
                    .await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });

    addr
}

async fn spawn_identifying_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |_request: Request<Incoming>| async move {
                    let mut response = Response::new(Full::new(Bytes::from_static(b"ok")));
                    response
                        .headers_mut()
                        .insert("server", HeaderValue::from_static("upstream/1.0"));
                    response
                        .headers_mut()
                        .insert("x-powered-by", HeaderValue::from_static("php"));
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    addr
}

async fn spawn_upgrade_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |mut request: Request<Incoming>| async move {
                    let path = request.uri().path().to_owned();
                    if !matches!(
                        path.as_str(),
                        "/ws" | "/ws-push" | "/ws-push-fragmented" | "/graphql"
                    ) {
                        return Ok::<_, Infallible>(upstream_error(StatusCode::NOT_FOUND));
                    }
                    let forwarded_for = request.headers().contains_key("x-forwarded-for");
                    let forwarded_host = request
                        .headers()
                        .get("x-forwarded-host")
                        .is_some_and(|value| value.as_bytes() == b"kunato.test");
                    if !forwarded_for
                        || !forwarded_host
                        || request.headers().contains_key("x-client-hop")
                    {
                        return Ok(upstream_error(StatusCode::BAD_REQUEST));
                    }

                    let mut response = Response::new(Full::new(Bytes::new()));
                    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    if let Some(value) = request.headers().get("x-forwarded-for") {
                        response
                            .headers_mut()
                            .insert("x-forwarded-for", value.clone());
                    }
                    if let Some(value) = request.headers().get("cf-connecting-ip") {
                        response
                            .headers_mut()
                            .insert("cf-connecting-ip", value.clone());
                    }
                    response.headers_mut().insert(
                        "connection",
                        HeaderValue::from_static("upgrade, x-upstream-hop"),
                    );
                    response.headers_mut().insert(
                        "x-upstream-hop",
                        HeaderValue::from_static("connection-local-value"),
                    );
                    response
                        .headers_mut()
                        .insert("upgrade", HeaderValue::from_static("websocket"));
                    let accept = request
                        .headers()
                        .get("sec-websocket-key")
                        .cloned()
                        .unwrap_or_else(|| HeaderValue::from_static("kunato"));
                    response
                        .headers_mut()
                        .insert("sec-websocket-accept", accept);

                    let on_upgrade = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let Ok(upgraded) = on_upgrade.await else {
                            return;
                        };
                        let mut upgraded = TokioIo::new(upgraded);
                        match path.as_str() {
                            "/ws-push" => {
                                let pushed = server_ws_frame(0x1, b"pushed payload", true);
                                if upgraded.write_all(&pushed).await.is_err() {
                                    return;
                                }
                            }
                            "/ws-push-fragmented" => {
                                let first = server_ws_frame(0x1, b"frag", false);
                                let second = server_ws_frame(0x0, b"mented", true);
                                if upgraded.write_all(&first).await.is_err() {
                                    return;
                                }
                                if upgraded.write_all(&second).await.is_err() {
                                    return;
                                }
                            }
                            _ => {}
                        }
                        loop {
                            let mut head = [0u8; 2];
                            if upgraded.read_exact(&mut head).await.is_err() {
                                break;
                            }
                            let masked = head[1] & 0x80 != 0;
                            let len7 = head[1] & 0x7f;
                            let mut len = u64::from(len7);
                            if len7 == 126 {
                                let mut extended = [0u8; 2];
                                if upgraded.read_exact(&mut extended).await.is_err() {
                                    break;
                                }
                                len = u64::from(u16::from_be_bytes(extended));
                            } else if len7 == 127 {
                                let mut extended = [0u8; 8];
                                if upgraded.read_exact(&mut extended).await.is_err() {
                                    break;
                                }
                                len = u64::from_be_bytes(extended);
                            }
                            let mut mask = [0u8; 4];
                            if masked && upgraded.read_exact(&mut mask).await.is_err() {
                                break;
                            }
                            let mut payload = vec![0u8; len as usize];
                            if upgraded.read_exact(&mut payload).await.is_err() {
                                break;
                            }
                            if masked {
                                for (index, byte) in payload.iter_mut().enumerate() {
                                    *byte ^= mask[index % 4];
                                }
                            }
                            let mut echoed = vec![head[0]];
                            if len < 126 {
                                echoed.push(len as u8);
                            } else if len < 65536 {
                                echoed.push(126);
                                echoed.extend_from_slice(&(len as u16).to_be_bytes());
                            } else {
                                echoed.push(127);
                                echoed.extend_from_slice(&len.to_be_bytes());
                            }
                            echoed.extend_from_slice(&payload);
                            if upgraded.write_all(&echoed).await.is_err() {
                                break;
                            }
                        }
                    });
                    Ok(response)
                });
                let _ = http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await;
            });
        }
    });

    addr
}

fn upstream_error(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

async fn websocket_handshake(addr: SocketAddr, path: &str) -> (String, TcpStream) {
    websocket_handshake_with_headers(addr, path, &[]).await
}

fn client_ws_frame(opcode: u8, payload: &[u8], fin: bool) -> Vec<u8> {
    assert!(payload.len() <= 125, "test frame too large");
    let mask = [0x01, 0x02, 0x03, 0x04];
    let mut frame = vec![(if fin { 0x80 } else { 0 }) | opcode];
    frame.push(0x80 | payload.len() as u8);
    frame.extend_from_slice(&mask);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    frame
}

fn server_ws_frame(opcode: u8, payload: &[u8], fin: bool) -> Vec<u8> {
    assert!(payload.len() <= 125, "test frame too large");
    let mut frame = vec![(if fin { 0x80 } else { 0 }) | opcode];
    frame.push(payload.len() as u8);
    frame.extend_from_slice(payload);
    frame
}

async fn websocket_handshake_with_headers(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
) -> (String, TcpStream) {
    let mut stream = TcpStream::connect(addr).await.expect("connect kunato");
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nhost: kunato.test\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n"
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write handshake");
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        let read = stream.read(&mut byte).await.expect("read handshake");
        if read == 0 || response.len() > 8192 {
            break;
        }
        response.push(byte[0]);
    }
    (String::from_utf8_lossy(&response).into_owned(), stream)
}

async fn read_server_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.expect("read frame head");
    let opcode = head[0] & 0x0f;
    let mut len = usize::from(head[1] & 0x7f);
    if len == 126 {
        let mut extended = [0u8; 2];
        stream
            .read_exact(&mut extended)
            .await
            .expect("read frame length");
        len = usize::from(u16::from_be_bytes(extended));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .expect("read frame payload");
    (opcode, payload)
}

struct Running {
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    config: Arc<Snapshot<config::CompiledConfig>>,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

struct RunningWithAdmin {
    addr: SocketAddr,
    admin_addr: SocketAddr,
    config: Arc<Snapshot<config::CompiledConfig>>,
    shutdown: watch::Sender<bool>,
    server_task: JoinHandle<()>,
    admin_task: JoinHandle<()>,
}

impl RunningWithAdmin {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.server_task.await;
        let _ = self.admin_task.await;
    }
}

async fn start_kunato_with_admin(yaml: &str) -> RunningWithAdmin {
    let compiled = config::parse(yaml).expect("valid config");
    let listen = compiled.listen;
    let admin_config = compiled.admin.clone();
    let config = Arc::new(Snapshot::new(compiled));
    let metrics = Arc::new(Metrics::new());
    let server = Server::bind(listen, config.clone(), metrics.clone(), None)
        .await
        .expect("bind kunato");
    let addr = server.local_addr().expect("local address");
    let admin = AdminServer::bind(
        &admin_config,
        config.clone(),
        metrics.clone(),
        server.protection(),
        server.maintenance(),
        server.admin_access(),
    )
    .await
    .expect("bind admin");
    let admin_addr = admin.local_addr().expect("admin address");

    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.run(shutdown_rx.clone()));
    let admin_task = tokio::spawn(admin.run(shutdown_rx));
    RunningWithAdmin {
        addr,
        admin_addr,
        config,
        shutdown,
        server_task,
        admin_task,
    }
}

async fn start_kunato(yaml: &str) -> Running {
    let compiled = config::parse(yaml).expect("valid config");
    let listen = compiled.listen;
    let config = Arc::new(Snapshot::new(compiled));
    let metrics = Arc::new(Metrics::new());
    let server = Server::bind(listen, config.clone(), metrics.clone(), None)
        .await
        .expect("bind kunato");
    let addr = server.local_addr().expect("local address");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    Running {
        addr,
        metrics,
        config,
        shutdown,
        task,
    }
}

async fn send(addr: SocketAddr, method: Method, path: &str, body: &str) -> (StatusCode, String) {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", addr.to_string())
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .expect("build request");

    let response = client.request(request).await.expect("request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn send_h1_with_host(
    addr: SocketAddr,
    method: Method,
    uri: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect kunato");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .expect("build request");

    let response = sender.send_request(request).await.expect("request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn send_h2c_with_authority(
    addr: SocketAddr,
    authority: &str,
    path: &str,
) -> (StatusCode, String) {
    send_h2c_request(addr, authority, None, path).await
}

async fn send_h2c_request(
    addr: SocketAddr,
    authority: &str,
    host: Option<&str>,
    path: &str,
) -> (StatusCode, String) {
    let (status, body, _) = send_h2c_with_headers(addr, authority, host, path, &[]).await;
    (status, body)
}

async fn send_h2c_with_headers(
    addr: SocketAddr,
    authority: &str,
    host: Option<&str>,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String, http::HeaderMap) {
    let stream = TcpStream::connect(addr).await.expect("connect kunato");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("http2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut builder = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri(format!("http://{authority}{path}"));
    if let Some(host) = host {
        builder = builder.header("host", host);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::new()))
        .expect("build request");

    let response = sender.send_request(request).await.expect("request");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

async fn read_status(stream: &mut TcpStream) -> StatusCode {
    let mut response = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
            .await
            .expect("read timeout")
            .expect("read response");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        if response.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response);
    let code: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("status line");
    StatusCode::from_u16(code).expect("valid status")
}

async fn send_raw_request(addr: SocketAddr, request: &str) -> StatusCode {
    let mut stream = TcpStream::connect(addr).await.expect("connect kunato");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    read_status(&mut stream).await
}

fn config_with_allowed_hosts(upstream: SocketAddr, allowed: &str) -> String {
    format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nallowed_hosts: {allowed}\ncategories: []\n"
    )
}

async fn send_bytes(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", addr.to_string());
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::from(body)))
        .expect("build request");

    let response = client.request(request).await.expect("request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, bytes.to_vec())
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut index = 0;
        while index < 256 {
            let mut crc = index as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
        }
        table
    };
    let mut crc = 0xffff_ffff;
    for &byte in bytes {
        crc = (crc >> 8) ^ TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    crc ^ 0xffff_ffff
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("zlib write");
    encoder.finish().expect("zlib finish")
}

fn nested_query(depth: usize) -> String {
    let mut query = String::new();
    for _ in 0..depth {
        query.push_str("{ a ");
    }
    query.push_str(&"}".repeat(depth));
    query
}

fn multipart_upload(filename: &str, content_type: &str, value: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"--X\r\n");
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
    body.extend_from_slice(value);
    body.extend_from_slice(b"\r\n--X--\r\n");
    body
}

fn zip_with_stored_file(name: &str, data: &[u8]) -> Vec<u8> {
    let crc = crc32(data);
    let mut archive = Vec::new();
    archive.extend_from_slice(b"PK\x03\x04");
    archive.extend_from_slice(&20u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&crc.to_le_bytes());
    archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
    archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
    archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(name.as_bytes());
    archive.extend_from_slice(data);
    let directory_offset = archive.len();
    archive.extend_from_slice(b"PK\x01\x02");
    archive.extend_from_slice(&20u16.to_le_bytes());
    archive.extend_from_slice(&20u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&crc.to_le_bytes());
    archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
    archive.extend_from_slice(&(data.len() as u32).to_le_bytes());
    archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u32.to_le_bytes());
    archive.extend_from_slice(&0u32.to_le_bytes());
    archive.extend_from_slice(name.as_bytes());
    let directory_size = archive.len() - directory_offset;
    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&1u16.to_le_bytes());
    archive.extend_from_slice(&1u16.to_le_bytes());
    archive.extend_from_slice(&(directory_size as u32).to_le_bytes());
    archive.extend_from_slice(&(directory_offset as u32).to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn zip_bomb(entries: usize, entry_size: usize) -> Vec<u8> {
    use std::io::Write;

    let payload = vec![0u8; entry_size];
    let crc = crc32(&payload);
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for index in 0..entries {
        let name = format!("entry{index}.bin");
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload).expect("write deflate");
        let compressed = encoder.finish().expect("finish deflate");
        let offset = archive.len() as u32;
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&8u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(name.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name.as_bytes());
        archive.extend_from_slice(&compressed);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&8u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let directory_offset = archive.len() as u32;
    let directory_size = central.len() as u32;
    archive.extend_from_slice(&central);
    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&(entries as u16).to_le_bytes());
    archive.extend_from_slice(&(entries as u16).to_le_bytes());
    archive.extend_from_slice(&directory_size.to_le_bytes());
    archive.extend_from_slice(&directory_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn json_query_body(query: &str) -> Vec<u8> {
    format!(
        "{{\"query\":{}}}",
        serde_json::to_string(query).expect("encode query")
    )
    .into_bytes()
}

async fn send_with_headers(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, http::HeaderMap) {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", addr.to_string())
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .expect("build request");

    let response = client.request(request).await.expect("request");
    (response.status(), response.headers().clone())
}

async fn send_h2c(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, String) {
    let client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http();
    let request = Request::builder()
        .version(Version::HTTP_2)
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .expect("build request");

    let response = client.request(request).await.expect("request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn write_test_certificate(
    dir: &tempfile::TempDir,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    rustls::pki_types::CertificateDer<'static>,
) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate cert");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");
    (cert_path, key_path, certified.cert.der().clone())
}

async fn start_http3_kunato(
    upstream: SocketAddr,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    categories: &str,
) -> Running {
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
tls:
  cert_file: {}
  key_file: {}
http3: {{ enabled: true }}
{categories}
",
        cert_path.display(),
        key_path.display()
    );
    start_kunato(&yaml).await
}

async fn send_h3(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, String, http::HeaderMap) {
    send_h3_with_authority(addr, certificate, "localhost", method, path, body).await
}

async fn send_h3_with_authority(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    authority: &str,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, String, http::HeaderMap) {
    let request = Request::builder()
        .method(method)
        .uri(format!("https://{authority}{path}"))
        .body(())
        .expect("build request");
    send_h3_request(addr, certificate, request, body).await
}

async fn send_h3_request(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    request: Request<()>,
    body: &str,
) -> (StatusCode, String, http::HeaderMap) {
    send_h3_request_inner(addr, certificate, request, body, true).await
}

async fn send_h3_request_inner(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    request: Request<()>,
    body: &str,
    finish_body: bool,
) -> (StatusCode, String, http::HeaderMap) {
    send_h3_request_from_source(
        addr,
        certificate,
        request,
        body,
        finish_body,
        "127.0.0.1:0".parse().expect("client address"),
    )
    .await
}

async fn send_h3_request_from_source(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    request: Request<()>,
    body: &str,
    finish_body: bool,
    source: SocketAddr,
) -> (StatusCode, String, http::HeaderMap) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
            .expect("QUIC client config"),
    ));

    let mut endpoint = quinn::Endpoint::client(source).expect("create client endpoint");
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("start connection")
        .await
        .expect("QUIC handshake");
    let (mut h3_connection, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .expect("HTTP/3 handshake");
    let _connection_task = tokio::spawn(async move { h3_connection.wait_idle().await });

    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send request");
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body.as_bytes()))
            .await
            .expect("send body");
    }
    if finish_body {
        stream.finish().await.expect("finish request");
    }

    let response = stream.recv_response().await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let mut received = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("response body") {
        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (
        status,
        String::from_utf8_lossy(&received).into_owned(),
        headers,
    )
}

async fn send_h3_from(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    source: SocketAddr,
    method: Method,
    path: &str,
    body: &str,
) -> (StatusCode, String, http::HeaderMap) {
    let request = Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .body(())
        .expect("build request");
    send_h3_request_from_source(addr, certificate, request, body, true, source).await
}

/// Read only the response head and close the QUIC connection. Used to model a
/// client that stops reading when the upstream withholds the response body.
async fn send_h3_headers_then_close(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    source: SocketAddr,
    path: &str,
) -> StatusCode {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
            .expect("QUIC client config"),
    ));

    let mut endpoint = quinn::Endpoint::client(source).expect("create client endpoint");
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("start connection")
        .await
        .expect("QUIC handshake");
    let (mut h3_connection, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .expect("HTTP/3 handshake");
    let _connection_task = tokio::spawn(async move { h3_connection.wait_idle().await });

    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost{path}"))
        .body(())
        .expect("build request");
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send request");
    stream.finish().await.expect("finish request");
    let response = stream.recv_response().await.expect("response");
    let status = response.status();
    drop(stream);
    drop(send_request);
    connection.close(0u32.into(), b"test close");
    endpoint.wait_idle().await;
    status
}

async fn send_h3_wait_for_stream_end(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    source: SocketAddr,
    path: &str,
) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
            .expect("QUIC client config"),
    ));

    let mut endpoint = quinn::Endpoint::client(source).expect("create client endpoint");
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("start connection")
        .await
        .expect("QUIC handshake");
    let (mut h3_connection, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .expect("HTTP/3 handshake");
    let _connection_task = tokio::spawn(async move { h3_connection.wait_idle().await });

    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost{path}"))
        .body(())
        .expect("build request");
    let mut stream = send_request
        .send_request(request)
        .await
        .expect("send request");
    stream.finish().await.expect("finish request");
    let _response = stream.recv_response().await.expect("response");

    let ended = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match stream.recv_data().await {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false);

    drop(stream);
    drop(send_request);
    connection.close(0u32.into(), b"test close");
    endpoint.wait_idle().await;
    ended
}

/// Connect a raw QUIC (HTTP/3 ALPN) client without speaking HTTP/3.
///
/// `window` overrides the stream receive window the client grants, which is how
/// a peer can leave the server's control stream without flow-control credit.
async fn connect_raw_quic(
    addr: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    source: SocketAddr,
    window: Option<u64>,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
        .expect("QUIC client config");
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic));
    if let Some(window) = window {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(quinn::VarInt::from_u64(window).expect("window"));
        transport.keep_alive_interval(Some(Duration::from_millis(300)));
        client_config.transport_config(Arc::new(transport));
    }
    let mut endpoint = quinn::Endpoint::client(source).expect("client endpoint");
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("start QUIC connection")
        .await
        .map_err(|err| err.to_string())?;
    Ok((endpoint, connection))
}

/// Append a QPACK prefix integer (RFC 9204 section 4.1.1) with `prefix_bits`.
fn qpack_prefix(block: &mut Vec<u8>, base: u8, prefix_bits: u8, mut value: usize) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        block.push(base | value as u8);
        return;
    }
    block.push(base | max as u8);
    value -= max;
    while value >= 128 {
        block.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    block.push(value as u8);
}

/// Encode one QPACK literal field line with a literal name (no indexing).
fn qpack_literal_field(block: &mut Vec<u8>, name: &str, value: &str) {
    // 001 N H + three-bit name length, then name, then a seven-bit value length.
    qpack_prefix(block, 0x20, 3, name.len());
    block.extend_from_slice(name.as_bytes());
    qpack_prefix(block, 0x00, 7, value.len());
    block.extend_from_slice(value.as_bytes());
}

/// Send one HTTP/3 request header block with an explicit field list and keep
/// the client control stream alive.
async fn send_raw_h3_headers(
    connection: &quinn::Connection,
    fields: &[(&str, &str)],
) -> quinn::SendStream {
    let mut control = connection.open_uni().await.expect("control stream");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("client settings");
    let (mut send, _recv) = connection.open_bi().await.expect("request stream");
    let mut block = vec![0x00, 0x00];
    for (name, value) in fields {
        qpack_literal_field(&mut block, name, value);
    }
    let mut frame = vec![0x01, block.len() as u8];
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.expect("request head");
    control
}

#[tokio::test]
async fn http3_content_length_mismatch_is_rejected_before_forwarding() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");
    let bodies: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let upstream_bodies = Arc::clone(&bodies);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let bodies = Arc::clone(&upstream_bodies);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let bodies = Arc::clone(&bodies);
                    async move {
                        let bytes = request
                            .into_body()
                            .collect()
                            .await
                            .expect("read upstream body")
                            .to_bytes();
                        bodies
                            .lock()
                            .expect("lock")
                            .push(String::from_utf8_lossy(&bytes).into_owned());
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"origin"))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, cert) = write_test_certificate(&dir);
    let extra = r#"
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: { regex: '(?i)\bunion\b.*\bselect\b', in: [body] }
"#;
    let running = start_http3_kunato(upstream, &cert_path, &key_path, extra).await;

    // Longer body than Content-Length: without H3 agreement, hyper truncates
    // `union selectx` to `union select` while the WAF inspected `union selectx`.
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/search")
        .header(http::header::CONTENT_LENGTH, "12")
        .body(())
        .expect("build request");
    let (status, _, _) =
        send_h3_request(running.addr, cert.clone(), request, "union selectx").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        bodies.lock().expect("lock").is_empty(),
        "overlong H3 body must not reach upstream: {:?}",
        bodies.lock().expect("lock")
    );

    // Shorter body than Content-Length must also be rejected.
    let short_request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/search")
        .header(http::header::CONTENT_LENGTH, "20")
        .body(())
        .expect("build request");
    let (status, _, _) = send_h3_request(running.addr, cert.clone(), short_request, "hello").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        bodies.lock().expect("lock").is_empty(),
        "short H3 body must not reach upstream"
    );

    // Matching Content-Length succeeds and forwards intact.
    let ok_request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/search")
        .header(http::header::CONTENT_LENGTH, "5")
        .body(())
        .expect("build request");
    let (status, _, _) = send_h3_request(running.addr, cert, ok_request, "hello").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(*bodies.lock().expect("lock"), vec!["hello".to_owned()]);

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn http3_header_block_without_path_is_rejected_before_forwarding() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream_hits = Arc::clone(&hits);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&upstream_hits);
            tokio::spawn(async move {
                let service = service_fn(move |_request: Request<Incoming>| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"origin"))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
tls:
  cert_file: {}
  key_file: {}
http3: {{ enabled: true }}
categories: []
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let (endpoint, connection) = connect_raw_quic(
        running.addr,
        certificate.clone(),
        "127.0.0.6:0".parse().expect("client source"),
        None,
    )
    .await
    .expect("client connection");
    // :method and :authority only: no :scheme and no :path, which h3 accepts.
    let control = send_raw_h3_headers(
        &connection,
        &[(":method", "GET"), (":authority", "example.test")],
    )
    .await;

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "a header block without :path must not be forwarded as /"
    );

    // A well-formed head on the same listener still reaches the origin.
    let (status, _, _) = send_h3(running.addr, certificate, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(hits.load(Ordering::Relaxed) >= 1);

    drop(control);
    drop(connection);
    drop(endpoint);
    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn http3_rejects_an_oversized_headers_frame_before_buffering_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
tls:
  cert_file: {}
  key_file: {}
http3: {{ enabled: true }}
timeouts: {{ header_read: 10s, connection_idle: 30s, shutdown_grace: 500ms }}
limits: {{ max_header_bytes: 32768 }}
categories: []
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;
    let (_endpoint, connection) = connect_raw_quic(
        running.addr,
        certificate,
        "127.0.0.4:0".parse().expect("client source"),
        None,
    )
    .await
    .expect("client connection");

    // A client control stream with a minimal SETTINGS frame, like a normal h3
    // client, so the server accepts request streams.
    let mut control = connection.open_uni().await.expect("control stream");
    control
        .write_all(&[0x00, 0x04, 0x00])
        .await
        .expect("client settings");

    let (mut send, _recv) = connection.open_bi().await.expect("request stream");
    // HEADERS declaring 256 MiB (four-byte varint) against a 32 KiB limit, then
    // payload that the server must never retain.
    send.write_all(&[0x01, 0x90, 0x00, 0x00, 0x00])
        .await
        .expect("oversized headers declaration");
    let _ = send.write_all(&vec![0u8; 64 * 1024]).await;

    let rejected = tokio::select! {
        _ = send.stopped() => true,
        _ = connection.closed() => true,
        _ = tokio::time::sleep(Duration::from_secs(3)) => false,
    };
    assert!(
        rejected,
        "the server must reject an oversized HEADERS frame instead of buffering it"
    );
    running.stop().await;
}

#[tokio::test]
async fn http3_idle_connection_releases_its_slot_without_control_credit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
tls:
  cert_file: {}
  key_file: {}
http3: {{ enabled: true }}
protection: {{ max_connections: 1 }}
timeouts: {{ header_read: 2s, connection_idle: 3s, shutdown_grace: 500ms }}
categories: []
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    // The attacker grants only the SETTINGS-sized window, never reads the
    // server control stream, and keeps the connection alive with 300 ms pings.
    // Closing an idle h3 connection writes GOAWAY on that control stream, so an
    // unbounded close would hold the only connection slot forever.
    let (attack_endpoint, attack_connection) = connect_raw_quic(
        running.addr,
        certificate.clone(),
        "127.0.0.2:0".parse().expect("attack source"),
        Some(31),
    )
    .await
    .expect("attack connection");

    tokio::time::sleep(Duration::from_millis(3500)).await;

    let admitted = tokio::time::timeout(
        Duration::from_secs(3),
        connect_raw_quic(
            running.addr,
            certificate,
            "127.0.0.3:0".parse().expect("second source"),
            None,
        ),
    )
    .await;
    assert!(
        matches!(admitted, Ok(Ok(_))),
        "an idle HTTP/3 connection must not hold the shared connection slot: {admitted:?}"
    );

    drop(attack_connection);
    drop(attack_endpoint);
    running.stop().await;
}

#[tokio::test]
async fn http3_total_response_deadline_ends_a_dripping_stream() {
    let upstream = spawn_stalling_upstream().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ntls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\ntimeouts: {{ connection_idle: 30s, response_body: 500ms, shutdown_grace: 500ms }}\ncategories: []\n",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    assert!(
        send_h3_wait_for_stream_end(
            running.addr,
            certificate,
            "127.0.0.1:0".parse().expect("client address"),
            "/stall",
        )
        .await,
        "the total response deadline must end a stalled HTTP/3 body"
    );

    running.stop().await;
}

#[tokio::test]
async fn authority_form_request_target_is_rejected_before_forwarding() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let control = send_raw_request(
        running.addr,
        "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(control, StatusCode::OK);

    // RFC 9112 section 3.2.3 permits authority-form only for CONNECT. Without
    // this check the request is forwarded as `GET /`, so a path-scoped rule
    // never sees the target the origin serves.
    let status = send_raw_request(
        running.addr,
        "GET example.test:80 HTTP/1.1\r\nHost: example.test:80\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn fragment_suffix_is_dropped_before_forwarding() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = listener.local_addr().expect("upstream address");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept upstream");
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.expect("read request");
            if read == 0 {
                break;
            }
            head.extend_from_slice(&chunk[..read]);
        }
        let head = String::from_utf8_lossy(&head);
        let request_line = head.lines().next().unwrap_or_default().to_owned();
        let _ = tx.send(request_line);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write response");
    });

    let running = start_kunato(&config_with_allowed_hosts(upstream, "kunato.test")).await;

    // CVE-2026-149647 (Symfony PSR-7 bridge): PHP's parse_str() sees query
    // parameters after `#`, while UriSigner and HttpCache read the URI query
    // before it. The fragment must not reach the upstream request line.
    let status = send_raw_request(
        running.addr,
        "GET /_fragment?id=1#&_path=/admin HTTP/1.1\r\nHost: kunato.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let request_line = tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .expect("upstream request timeout")
        .expect("upstream request line");
    assert_eq!(request_line, "GET /_fragment?id=1 HTTP/1.1");

    running.stop().await;
}

#[tokio::test]
async fn pass_through_forwards_to_upstream() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn http1_cookie_fields_are_coalesced() {
    let upstream = spawn_cookie_echo_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    for cookies in [
        vec![],
        vec![("cookie", "session_id=opaque%2Bvalue%3D--signature")],
        vec![
            ("cookie", "session_id=opaque%2Bvalue%3D--signature"),
            ("cookie", "_goodify_space_session=encrypted%2Fvalue%3D"),
        ],
    ] {
        let (status, body) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/account",
            "kunato.test",
            &cookies,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let expected = match cookies.len() {
            0 => "",
            1 => "session_id=opaque%2Bvalue%3D--signature",
            _ => {
                "session_id=opaque%2Bvalue%3D--signature; _goodify_space_session=encrypted%2Fvalue%3D"
            }
        };
        assert_eq!(body, expected);
    }

    running.stop().await;
}

#[tokio::test]
async fn http2_cookie_fields_are_coalesced_and_set_cookie_fields_stay_separate() {
    let upstream = spawn_cookie_echo_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body, headers) = send_h2c_with_headers(
        running.addr,
        "kunato.test",
        None,
        "/account",
        &[
            ("cookie", "session_id=opaque%2Bvalue%3D--signature"),
            ("cookie", "_goodify_space_session=encrypted%2Fvalue%3D"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        "session_id=opaque%2Bvalue%3D--signature; _goodify_space_session=encrypted%2Fvalue%3D"
    );
    let cookies: Vec<_> = headers
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().expect("ASCII cookie"))
        .collect();
    assert_eq!(cookies, SESSION_SET_COOKIES);

    running.stop().await;
}

#[tokio::test]
async fn http3_cookie_fields_are_coalesced_and_set_cookie_fields_stay_separate() {
    let upstream = spawn_cookie_echo_upstream().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    let request = Request::builder()
        .uri("https://localhost/account")
        .header("cookie", "session_id=opaque%2Bvalue%3D--signature")
        .header("cookie", "_goodify_space_session=encrypted%2Fvalue%3D")
        .body(())
        .expect("build request");
    let (status, body, headers) = send_h3_request(running.addr, certificate, request, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        "session_id=opaque%2Bvalue%3D--signature; _goodify_space_session=encrypted%2Fvalue%3D"
    );
    let cookies: Vec<_> = headers
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().expect("ASCII cookie"))
        .collect();
    assert_eq!(cookies, SESSION_SET_COOKIES);

    running.stop().await;
}

#[tokio::test]
async fn websocket_handshake_cookie_fields_are_coalesced() {
    let upstream = spawn_cookie_echo_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/ws",
        "kunato.test",
        &[
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("cookie", "session_id=opaque%2Bvalue%3D--signature"),
            ("cookie", "_goodify_space_session=encrypted%2Fvalue%3D"),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        "session_id=opaque%2Bvalue%3D--signature; _goodify_space_session=encrypted%2Fvalue%3D"
    );

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_forwards_listed_and_rejects_unlisted_hosts() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let (status, body) =
        send_h1_with_host(running.addr, Method::GET, "/", "example.com", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    let (status, body) =
        send_h1_with_host(running.addr, Method::GET, "/", "evil.example", &[], "").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(
        !body.contains("example.com"),
        "the response must not disclose the allowlist"
    );

    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_host_rejected_total 1")
    );
    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_wildcards_and_ports() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(
        upstream,
        "['*.example.com', 127.0.0.1]",
    ))
    .await;

    for host in ["api.example.com", "a.b.example.com", "127.0.0.1:8080"] {
        let (status, _) = send_h1_with_host(running.addr, Method::GET, "/", host, &[], "").await;
        assert_eq!(status, StatusCode::OK, "host {host}");
    }
    for host in ["example.com", "evil.example"] {
        let (status, _) = send_h1_with_host(running.addr, Method::GET, "/", host, &[], "").await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "host {host}");
    }

    running.stop().await;
}

#[tokio::test]
async fn host_checking_is_disabled_without_allowed_hosts() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) =
        send_h1_with_host(running.addr, Method::GET, "/", "evil.example", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_checks_the_http2_authority() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[allowed.example]")).await;

    let (status, body) = send_h2c_with_authority(running.addr, "allowed.example", "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    let (status, _) = send_h2c_with_authority(running.addr, "evil.example", "/").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_checks_both_http2_host_sources() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(
        upstream,
        "[example.com, other.example]",
    ))
    .await;

    // A different :authority and Host header are a routing ambiguity even
    // when both names are allowlisted: the path rules saw one host and the
    // upstream would receive another.
    let (status, _) =
        send_h2c_request(running.addr, "other.example", Some("example.com"), "/").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) =
        send_h2c_request(running.addr, "evil.example", Some("example.com"), "/").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let (status, _) =
        send_h2c_request(running.addr, "example.com", Some("evil.example"), "/").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_checks_the_http3_authority() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "allowed_hosts: [allowed.example]\n",
    )
    .await;

    let (status, body, _) = send_h3_with_authority(
        running.addr,
        certificate.clone(),
        "allowed.example",
        Method::GET,
        "/",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    let (status, _, _) = send_h3_with_authority(
        running.addr,
        certificate,
        "evil.example",
        Method::GET,
        "/",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_checks_an_absolute_form_authority() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "http://evil.example/",
        "example.com",
        &[],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "http://example.com/",
        "evil.example",
        &[],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "http://example.com/",
        "example.com",
        &[],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_rejects_duplicate_host_headers() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let status = send_raw_request(
        running.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_rejects_a_missing_host_with_400() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let status = send_raw_request(running.addr, "GET / HTTP/1.0\r\n\r\n").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_host_rejected_total 1")
    );

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_enforces_a_configured_port() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "['example.com:8443']")).await;

    let (status, _) =
        send_h1_with_host(running.addr, Method::GET, "/", "example.com:8443", &[], "").await;
    assert_eq!(status, StatusCode::OK);

    for host in ["example.com", "example.com:443"] {
        let (status, _) = send_h1_with_host(running.addr, Method::GET, "/", host, &[], "").await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "host {host}");
    }

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_rejects_before_reading_the_body() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nallowed_hosts: [example.com]\ntimeouts: {{ body_read: 200ms }}\ncategories: []\n"
    ))
    .await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 10\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write request");
    assert_eq!(
        read_status(&mut stream).await,
        StatusCode::MISDIRECTED_REQUEST
    );

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_ignores_x_forwarded_host() {
    let upstream = spawn_header_echo_upstream("x-forwarded-host").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let (status, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "example.com",
        &[("x-forwarded-host", "evil.example")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "example.com");

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "evil.example",
        &[("x-forwarded-host", "example.com")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn a_request_without_a_host_is_rejected_before_forwarding() {
    let upstream = spawn_header_echo_upstream("x-forwarded-host").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    for request in [
        "GET / HTTP/1.0\r\nX-Forwarded-Host: evil.example\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
    ] {
        let status = send_raw_request(running.addr, request).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a request without Host must not reach the upstream with a synthesized Host: {request:?}"
        );
    }

    running.stop().await;
}

#[tokio::test]
async fn ambiguous_multipart_boundaries_are_rejected_before_rule_evaluation() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ form: {{ enabled: false }} }}
protection: {{ enabled: false }}
categories:
  - name: body-guard
    action: BLOCK
    rules:
      - name: body-never
        match: {{ regex: never-matches-this, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;
    let body = "--a\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nvalue\r\n--a--\r\n";
    let (status, _) = send_h1_with_host(
        running.addr,
        Method::POST,
        "/upload",
        "example.test",
        &[(
            "content-type",
            "multipart/form-data; boundary=a; boundary=b",
        )],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn a_host_conditioned_rule_cannot_be_bypassed_without_a_host() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection: {{ enabled: false }}
categories:
  - name: host-guard
    action: BLOCK
    rules:
      - name: host-protected
        match: {{ headers: {{ Host: '^protected\\.example$' }} }}
"
    );
    let running = start_kunato(&yaml).await;

    let status = send_raw_request(
        running.addr,
        "GET /nohost HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let status = send_raw_request(
        running.addr,
        "GET /withhost HTTP/1.1\r\nHost: protected.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_cannot_be_bypassed_by_an_allow_rule_or_disabled_protection() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
allowed_hosts: [example.com]
protection: {{ enabled: false }}
categories:
  - name: allow-all
    action: ALLOW
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) =
        send_h1_with_host(running.addr, Method::GET, "/", "evil.example", &[], "").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let (status, body) =
        send_h1_with_host(running.addr, Method::GET, "/", "example.com", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_rejects_a_websocket_handshake_for_an_unlisted_host() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;

    let (handshake, _stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 421"),
        "unexpected handshake: {handshake}"
    );

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_forwards_a_listed_websocket_handshake() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[kunato.test]")).await;

    let (handshake, _stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );

    running.stop().await;
}

#[tokio::test]
async fn allowed_hosts_hot_reload_swaps_the_policy() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&config_with_allowed_hosts(upstream, "[example.com]")).await;
    let generation = running
        .metrics
        .observations
        .snapshot(0)
        .unwrap()
        .source
        .generation;

    let (status, _) =
        send_h1_with_host(running.addr, Method::GET, "/", "example.com", &[], "").await;
    assert_eq!(status, StatusCode::OK);

    running.config.store(Arc::new(
        config::parse(&config_with_allowed_hosts(upstream, "[other.example]"))
            .expect("valid config"),
    ));

    let (status, _) =
        send_h1_with_host(running.addr, Method::GET, "/", "example.com", &[], "").await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    let (status, _) =
        send_h1_with_host(running.addr, Method::GET, "/", "other.example", &[], "").await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        running
            .metrics
            .observations
            .snapshot(0)
            .unwrap()
            .source
            .generation,
        generation
    );
    assert_eq!(
        running
            .metrics
            .observations
            .snapshot(0)
            .unwrap()
            .counters
            .requests,
        Some(3)
    );
    running.stop().await;
}

#[tokio::test]
async fn block_rule_rejects_matching_request() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: sql-injection
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/?q=union%20select", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = send(running.addr, Method::GET, "/safe", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn detection_mode_forwards_matching_request_and_counts_it() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
categories:
  - name: protected
    action: BLOCK
    rules:
      - name: secret
        match: {{ path: ^/secret }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/secret", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");
    assert_eq!(running.metrics.blocked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.detected.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn detection_mode_forwards_matching_response_unchanged() {
    let upstream = spawn_upstream(StatusCode::OK, "the secret is out").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
categories:
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leak
        match: {{ regex: secret }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "the secret is out");
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.response_detected.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn allow_marker_cannot_be_shadowed_by_duplicate_header_values() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: trusted-marker
    action: ALLOW
    rules:
      - name: marker
        match: {{ headers: {{ x-marker: '^tokenfree$' }} }}
  - name: protected
    action: BLOCK
    rules:
      - name: no-secret
        match: {{ path: ^/secret }}
"
    );
    let running = start_kunato(&yaml).await;

    // Without the marker the BLOCK stands.
    let (status, _) = send(running.addr, Method::GET, "/secret", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A trusted request with the marker is allowed.
    let (status, body) = send_bytes(
        running.addr,
        Method::GET,
        "/secret",
        Vec::new(),
        &[("x-marker", "tokenfree")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    // A second copy of the same header must agree too, so the marker cannot
    // shadow the BLOCK by appending a forged value.
    for extra in ["bogus", "tokenfreebogus"] {
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/secret",
            Vec::new(),
            &[("x-marker", "tokenfree"), ("x-marker", extra)],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "extra value {extra}");
    }

    running.stop().await;
}

#[tokio::test]
async fn allow_query_marker_cannot_be_appended_to_blocked_path() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: trusted-marker
    action: ALLOW
    rules:
      - name: marker
        match: {{ regex: '^q=tokenfree$', in: [query] }}
  - name: protected
    action: BLOCK
    rules:
      - name: no-secret
        match: {{ path: ^/secret }}
"
    );
    let running = start_kunato(&yaml).await;

    // The exact marker query is trusted.
    let (status, body) = send(running.addr, Method::GET, "/secret?q=tokenfree", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    // Appending the marker anywhere else keeps the BLOCK.
    for appended in ["/secret?q=tokenfree&z=1", "/secret?a=zz&q=tokenfree"] {
        let (status, _) = send(running.addr, Method::GET, appended, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{appended}");
    }

    // Encoded forms of the marker do not pass either: the raw query must agree.
    let (status, _) = send(running.addr, Method::GET, "/secret?q=token%66ree", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn response_header_policy_rewrites_upstream_headers() {
    let upstream = spawn_identifying_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
response_headers:
  remove: [server, x-powered-by]
  set: {{ x-served-by: kunato }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let (status, headers) = send_with_headers(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("server"));
    assert!(!headers.contains_key("x-powered-by"));
    assert_eq!(
        headers
            .get("x-served-by")
            .and_then(|value| value.to_str().ok()),
        Some("kunato")
    );

    running.stop().await;
}

#[tokio::test]
async fn response_header_policy_applies_to_block_responses() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
response_headers:
  set: {{ server: hidden }}
categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, headers) = send_with_headers(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get("server").and_then(|value| value.to_str().ok()),
        Some("hidden")
    );

    running.stop().await;
}

#[tokio::test]
async fn response_header_policy_applies_to_http3() {
    let upstream = spawn_identifying_upstream().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "response_headers:\n  remove: [server, x-powered-by]\n",
    )
    .await;

    let (status, _, headers) = send_h3(running.addr, certificate, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("server"));
    assert!(!headers.contains_key("x-powered-by"));

    running.stop().await;
}

#[tokio::test]
async fn allow_short_circuits_later_blocks() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: trusted
    action: ALLOW
    rules:
      - name: local
        match: {{ source_ip: 127.0.0.1 }}
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/anything", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn rule_action_overrides_log_category() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: scanners
    action: LOG
    rules:
      - name: sensitive-files
        action: BLOCK
        match: {{ path: /admin }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send(running.addr, Method::GET, "/public", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn oversized_body_without_body_rules_is_streamed() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let body: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
    let (status, echoed) =
        send_bytes(running.addr, Method::POST, "/upload", body.clone(), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body);

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_applies_after_rule_evaluation() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\ncategories:\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: prefix-signature\n        match: {{ regex: 'BLOCKME', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    // A matching BLOCK rule still decides, with its configured response.
    let mut body = b"BLOCKME".to_vec();
    body.extend_from_slice(&vec![b'x'; 64 * 1024]);
    let (status, _) = send_bytes(running.addr, Method::POST, "/upload", body, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Padding the body past the limit used to hide the signature from the
    // body rules; with no rule deciding, strict inspection rejects instead.
    let mut body = b"AAAAAAAA".to_vec();
    body.extend_from_slice(b"BLOCKME");
    let (status, _) = send_bytes(running.addr, Method::POST, "/upload", body, &[]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_body_rejected_total 1"),
        "{rendered}"
    );
    assert!(
        rendered.contains("kunato_request_truncated_total 2"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn content_route_skips_body_rules_but_keeps_query_rules() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\ncontent_routes:\n  - path: ^/admin/posts(?:/|$)\n    methods: [POST, PUT, PATCH]\ncategories:\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: signature\n        match: {{ regex: 'BLOCKME', in: [query, body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(
        running.addr,
        Method::POST,
        "/admin/posts/waf-in-rust",
        "BLOCKME",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Exempting the body also exempts it from the strict-inspection limit.
    let large = "x".repeat(64);
    let (status, _) = send(
        running.addr,
        Method::POST,
        "/admin/posts/waf-in-rust",
        &large,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send(running.addr, Method::POST, "/search", &large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let (status, _) = send(running.addr, Method::POST, "/search", "BLOCKME").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send(
        running.addr,
        Method::POST,
        "/admin/posts/waf-in-rust?q=BLOCKME",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send(
        running.addr,
        Method::DELETE,
        "/admin/posts/waf-in-rust",
        "BLOCKME",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_allows_a_matching_allow_rule() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\ncategories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: local\n        match: {{ source_ip: 127.0.0.1/32 }}\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: body-signature\n        match: {{ regex: 'BLOCKME', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        b"123456789".to_vec(),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_body_rejected_total 0"),
        "{rendered}"
    );
    assert!(
        rendered.contains("kunato_request_truncated_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn stalled_encoded_bodies_do_not_exhaust_the_inspection_budget() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8388608 }}\ntimeouts: {{ body_read: 5s }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let mut held = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(running.addr)
            .await
            .expect("connect kunato");
        let request = "POST /hold HTTP/1.1\r\nhost: kunato.test\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n1\r\nA\r\n";
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write held request");
        held.push(stream);
    }
    for _ in 0..50 {
        if running
            .metrics
            .render(0)
            .contains("kunato_requests_total 4")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    drop(held);
    running.stop().await;
}

#[tokio::test]
async fn default_hardening_does_not_limit_binary_uploads() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 32 }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = vec![0xAB; 4096];
    let (status, echoed) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.clone(),
        &[("content-type", "application/x-kunato-test-binary")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body);
    running.stop().await;
}

#[tokio::test]
async fn stream_body_inspection_only_inspects_the_prefix() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8, body_inspection: stream }}\ncategories:\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: prefix-signature\n        match: {{ regex: 'BLOCKME', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let mut body = b"BLOCKME".to_vec();
    body.extend_from_slice(&vec![b'x'; 64 * 1024]);
    let (status, _) = send_bytes(running.addr, Method::POST, "/upload", body, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut body = b"AAAAAAAA".to_vec();
    body.extend_from_slice(b"BLOCKME");
    let (status, _) = send_bytes(running.addr, Method::POST, "/upload", body, &[]).await;
    assert_eq!(status, StatusCode::OK);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_body_rejected_total 0"),
        "{rendered}"
    );

    running.stop().await;
}

fn saml_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let mut buffer = [0u8; 3];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let value =
            (u32::from(buffer[0]) << 16) | (u32::from(buffer[1]) << 8) | u32::from(buffer[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                output.push(ALPHABET[((value >> (18 - index * 6)) & 0x3f) as usize] as char);
            } else {
                output.push('=');
            }
        }
    }
    output
}

fn saml_response_xml(reference: Option<&str>) -> String {
    let signature = reference.map_or_else(String::new, |reference| {
        format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
             <ds:SignedInfo><ds:Reference URI=\"{reference}\"/></ds:SignedInfo>\
             <ds:SignatureValue>c2lnbmF0dXJl</ds:SignatureValue></ds:Signature>"
        )
    });
    format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_response\" \
         Version=\"2.0\" IssueInstant=\"2026-11-14T00:00:00Z\">\
         <saml:Issuer>https://idp.example</saml:Issuer>{signature}\
         <saml:Assertion ID=\"_assertion\" Version=\"2.0\">\
         <saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">alice@example.com</saml:NameID></saml:Subject>\
         </saml:Assertion></samlp:Response>"
    )
}

fn saml_json(xml: &str) -> Vec<u8> {
    format!(
        "{{\"SAMLResponse\":\"{}\",\"RelayState\":\"state\"}}",
        saml_base64(xml.as_bytes())
    )
    .into_bytes()
}

#[tokio::test]
async fn saml_signature_wrapping_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let body = saml_json(&saml_response_xml(Some("#_other")));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 1"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_json_that_serde_json_cannot_parse_fails_closed() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let doctype = "<!DOCTYPE samlp:Response [<!ENTITY x SYSTEM \"file:///nonexistent\">]>\
         <samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         ID=\"_response\" Version=\"2.0\"><saml:Assertion \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assertion\">\
         <saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>\
         </saml:Assertion></samlp:Response>";
    let encoded = saml_base64(doctype.as_bytes());
    let deep = format!(
        "{{\"SAMLResponse\":\"{encoded}\",\"pad\":{}{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    for body in [
        format!("{{\"SAMLResponse\":\"{encoded}\",\"n\":1e400}}").into_bytes(),
        deep.into_bytes(),
    ] {
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/saml/keycloak",
            body,
            &[("content-type", "application/json")],
        )
        .await;
        assert!(
            matches!(status, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
            "an unparseable SAML body must fail closed, got {status}"
        );
    }

    running.stop().await;
}

#[tokio::test]
async fn repeated_saml_fields_share_a_request_wide_budget() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let xml = saml_response_xml(None);
    let mut body = String::new();
    for index in 0..5 {
        if index > 0 {
            body.push('&');
        }
        body.push_str("SAMLResponse=");
        body.push_str(
            &saml_base64(xml.as_bytes())
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D"),
        );
    }
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/keycloak",
        body.into_bytes(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn saml_escaped_field_name_is_still_inspected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    // A mid-name escape is a SAMLResponse for every form/JSON parser but not a
    // literal `SAML` window for the old prefilter, which skipped the guard.
    let xml = saml_response_xml(Some("#_other"));
    let encoded = saml_base64(xml.as_bytes());
    let json = format!("{{\"S\\u0041MLResponse\":\"{encoded}\",\"RelayState\":\"state\"}}");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        json.into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let form = format!(
        "SAM%4CResponse={}&RelayState=state",
        encoded
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        form.into_bytes(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 2"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_assertion_under_a_wrapped_response_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    // The assertion sits under an element named `Response`, so an immediate
    // parent-name check accepted it; it is not a direct child of the message
    // response, which is what the strict placement check requires.
    let xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_response\" \
         Version=\"2.0\"><samlp:Extensions><samlp:Response>\
         <saml:Assertion ID=\"_assertion\" Version=\"2.0\"><saml:Subject>\
         <saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">\
         alice@example.com</saml:NameID></saml:Subject></saml:Assertion>\
         </samlp:Response></samlp:Extensions></samlp:Response>";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        saml_json(xml),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 1"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_message_past_the_inspection_prefix_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nlimits: {{ max_body_bytes: 256 }}\n"
    );
    let running = start_kunato(&yaml).await;

    // The SAML field sits after the 256-byte inspection prefix, so the prefix
    // alone cannot be decoded; strict mode must not forward the body.
    let encoded = saml_base64(b"<!DOCTYPE Response><samlp:Response/>");
    let body = format!(
        "{{\"padding\":\"{}\",\"SAMLResponse\":\"{encoded}\"}}",
        "A".repeat(300)
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body.into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 1"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_valid_response_is_forwarded() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let body = saml_json(&saml_response_xml(Some("#_response")));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 0"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_log_mode_forwards_structural_findings() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ saml: {{ mode: log }} }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = saml_json(&saml_response_xml(Some("#_other")));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 0"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_malformed_message_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        b"SAMLResponse=not-base64!".to_vec(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    running.stop().await;
}

#[tokio::test]
async fn saml_unsigned_response_is_logged_not_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let body = saml_json(&saml_response_xml(None));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let metrics = running.metrics.render(0);
    assert!(
        metrics.contains("kunato_saml_rejected_total 0"),
        "{metrics}"
    );
    running.stop().await;
}

#[tokio::test]
async fn saml_inspection_can_be_disabled() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ saml: {{ mode: off }} }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = saml_json(&saml_response_xml(Some("#_other")));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/saml/callback",
        body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_spoofed_content() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload(
        "photo.jpg",
        "image/jpeg",
        b"\xff\xd8\xff\xe0<?php system($_GET['cmd']); ?>",
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upload_rejected_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_content_that_is_not_the_claimed_format() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    for (filename, content_type, value) in [
        ("photo.jpg", "image/jpeg", b"puts \"hi\"".as_slice()),
        ("report.pdf", "application/pdf", b"puts 1\n"),
        ("pixel.png", "image/png", b"\xff\xd8\xff\xe0JFIF"),
    ] {
        let body = multipart_upload(filename, content_type, value);
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/upload",
            body,
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{filename}");
    }

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upload_rejected_total 3"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_raw_bodies_to_script_paths() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::PUT,
        "/upload/polyglot.php",
        b"<?php eval($_GET['cmd']);?>".to_vec(),
        &[("content-type", "application/x-httpd-php")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_bytes(
        running.addr,
        Method::PUT,
        "/upload/tool",
        b"\x7fELF\x02\x01\x01".to_vec(),
        &[("content-type", "application/x-shellscript")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_bytes(
        running.addr,
        Method::PUT,
        "/api/items.php",
        b"{\"query\":\"annual report\"}".to_vec(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upload_rejected_total 2"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_short_tag_polyglots() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload(
        "photo.jpg",
        "image/jpeg",
        b"\xff\xd8\xff\xe0JFIF<? system($_GET['cmd']); ?>",
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let body = multipart_upload(
        "photo.jpg",
        "image/jpeg",
        b"\xff\xd8\xff\xe0JFIF<?/*x*/system($_GET['cmd']);",
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let body = multipart_upload(
        "report.docx",
        "application/octet-stream",
        &zip_with_stored_file("word/document.xml", b"<?xml version=\"1.0\"?><Types/>"),
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_accepts_benign_and_explicit_uploads() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    for (filename, content_type, value) in [
        (
            "photo.jpg",
            "image/jpeg",
            b"\xff\xd8\xff\xe0JFIF".as_slice(),
        ),
        ("report.pdf", "application/pdf", b"%PDF-1.7\n"),
        ("tool", "application/octet-stream", b"\x7fELF\x02\x01\x01"),
        (
            "page.html",
            "text/html",
            b"<!doctype html><script>alert(1)</script>",
        ),
    ] {
        let body = multipart_upload(filename, content_type, value);
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/upload",
            body,
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{filename} ({content_type})");
    }

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upload_rejected_total 0"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_archive_expansion_bombs() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  upload_expansion:\n    max_bytes: 1024\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, &vec![b'a'; 64 * 1024]).expect("write gzip");
    let compressed = encoder.finish().expect("finish gzip");
    let body = multipart_upload("bomb.tar.gz", "application/gzip", &compressed);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upload_rejected_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_strict_blocks_generic_executables() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: strict }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload("tool", "application/octet-stream", b"\x7fELF\x02\x01\x01");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let body = multipart_upload(
        "page.html",
        "text/html",
        b"<!doctype html><script>alert(1)</script>",
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_defaults_to_strict() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    for (filename, content_type, value) in [
        ("photo.jpg", "text/html", b"<?php echo 1;".as_slice()),
        ("tool", "application/octet-stream", b"\x7fELF\x02\x01\x01"),
    ] {
        let body = multipart_upload(filename, content_type, value);
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/upload",
            body,
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{filename} ({content_type})");
    }

    let body = multipart_upload("photo.jpg", "image/jpeg", b"\xff\xd8\xff\xe0JFIF");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_accepts_real_world_images_with_marker_bytes() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    for (filename, content_type, value) in [
        (
            "photo.png",
            "image/png",
            include_bytes!("fixtures/real-world-infographic.png").as_slice(),
        ),
        (
            "diagram.webp",
            "image/webp",
            include_bytes!("fixtures/real-world-response-diagram.webp").as_slice(),
        ),
    ] {
        let body = multipart_upload(filename, content_type, value);
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/upload",
            body,
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{filename}");
    }

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_is_not_bypassed_by_allow_rules() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: local\n        match: {{ source_ip: 127.0.0.1/32 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload("photo.jpg", "image/jpeg", b"<?php echo 1;");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_decodes_compressed_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: mismatch }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload("photo.jpg", "image/jpeg", b"<?php echo 1;");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        gzip(&body),
        &[
            ("content-type", "multipart/form-data; boundary=X"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn upload_inspection_rejects_truncated_uploads_in_strict_mode() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 64 }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let body = multipart_upload("photo.jpg", "image/jpeg", &[b'A'; 256]);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn graphql_depth_and_field_limits_reject_complex_queries() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let (status, body) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body("{ viewer { name } }"),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&nested_query(21)),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut fragments = String::from("query { ...F0 }");
    for level in 0..21 {
        fragments.push_str(&format!(
            " fragment F{level} on Query {{ a {{ ...F{} }} }}",
            level + 1
        ));
    }
    fragments.push_str(" fragment F21 on Query { a }");
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&fragments),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut aliases = String::from("query {");
    for index in 0..1001 {
        aliases.push_str(&format!(" a{index}: field"));
    }
    aliases.push('}');
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&aliases),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let multipart = b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\r\n\x89PNG\r\n\x1a\n\r\n--X--\r\n";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        multipart.to_vec(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert!(
        running
            .metrics
            .render(0)
            .contains("kunato_graphql_rejected_total 4")
    );

    running.stop().await;
}

#[tokio::test]
async fn graphql_envelope_cannot_hide_a_top_level_query() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let deep = nested_query(21);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&deep),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A GraphQL-over-HTTP endpoint executes the top-level `query` and ignores
    // `type`/`payload`; the shallow payload must not hide the deep document.
    let hidden = format!(
        "{{\"query\":{},\"type\":\"start\",\"payload\":{{\"query\":{}}}}}",
        serde_json::to_string(&deep).expect("encode"),
        serde_json::to_string("{ viewer { name } }").expect("encode")
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        hidden.into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The shallow payload alone is still accepted.
    let envelope = format!(
        "{{\"type\":\"start\",\"payload\":{{\"query\":{}}}}}",
        serde_json::to_string("{ viewer { name } }").expect("encode")
    );
    let (status, body) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        envelope.into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    running.stop().await;
}

#[tokio::test]
async fn graphql_parser_handles_the_maximum_configured_depth() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nlimits: {{ graphql: {{ max_depth: 1000, max_fields: 10000 }} }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&nested_query(1000)),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    running.stop().await;
}

#[tokio::test]
async fn graphql_inline_fragment_recursion_is_bounded() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let mut query = String::from("{");
    for _ in 0..15_000 {
        query.push_str("...{");
    }
    query.push_str(&"}".repeat(15_001));

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&query),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limits_are_path_scoped_and_configurable() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nlimits: {{ graphql: {{ paths: [/query] }} }}\n"
    );
    let running = start_kunato(&yaml).await;

    let deep = json_query_body(&nested_query(21));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/query",
        deep.clone(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = send_bytes(
        running.addr,
        Method::POST,
        "/ordinary",
        deep.clone(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/api/gql",
        deep.clone(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql;jsessionid=abc",
        deep,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_applies_to_h2c_and_upgrade_handshakes() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let (status, _) = send_h2c(
        running.addr,
        Method::POST,
        "/graphql",
        &String::from_utf8(json_query_body(&nested_query(21))).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let query = nested_query(21)
        .replace('{', "%7B")
        .replace('}', "%7D")
        .replace(' ', "%20");
    let (response, _stream) =
        websocket_handshake(running.addr, &format!("/graphql?query={query}")).await;
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "unexpected handshake response: {response}"
    );

    running.stop().await;
}

#[tokio::test]
async fn graphql_over_websocket_envelopes_are_rejected_before_forwarding() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ graphql: {{ block_introspection: true }} }}\ncategories: []\n"
    ))
    .await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/graphql").await;
    assert!(handshake.starts_with("HTTP/1.1 101"), "{handshake}");

    let payload = br#"{"type":"start","payload":{"query":"{__schema}"}}"#;
    stream
        .write_all(&client_ws_frame(0x1, payload, true))
        .await
        .expect("write frame");

    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x8,
        "expected a close frame, got opcode {opcode:#x}"
    );
    assert!(payload.len() >= 2);
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1008);

    drop(stream);
    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_is_independent_of_protection() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nprotection: {{ enabled: false }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        json_query_body(&nested_query(21)),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_accepts_a_disabled_guard() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nlimits: {{ graphql: {{ enabled: false }} }}\n"
    );
    let running = start_kunato(&yaml).await;

    let deep = json_query_body(&nested_query(21));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        deep,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_decodes_compressed_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let body = gzip(&json_query_body(&nested_query(21)));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        body,
        &[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_rejects_a_truncated_uninspectable_body() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\nlimits: {{ max_body_bytes: 32, body_inspection: stream }}\n"
    );
    let running = start_kunato(&yaml).await;

    let deep = json_query_body(&nested_query(21));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        deep,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_detects_get_queries() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let query = nested_query(21)
        .replace('{', "%7B")
        .replace('}', "%7D")
        .replace(' ', "%20");
    let (status, _) = send(
        running.addr,
        Method::GET,
        &format!("/graphql?query={query}"),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    running.stop().await;
}

#[tokio::test]
async fn graphql_limit_ignores_non_graphql_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let (status, body) = send_bytes(
        running.addr,
        Method::POST,
        "/graphql",
        br#"{"query":"select * from users"}"#.to_vec(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"hello");

    running.stop().await;
}

#[tokio::test]
async fn rate_limit_returns_too_many_requests() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nprotection: {{ requests_per_second: 1, burst: 1 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (first, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(first, StatusCode::OK);

    let (second, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;
}

#[tokio::test]
async fn behavior_enumeration_flags_and_logs() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enabled: true
    window: 60s
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/missing-one", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 0);

    running.stop().await;
}

#[tokio::test]
async fn behavior_enumeration_block_bans_the_source() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: BLOCK, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/missing-one", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 1);

    let (status, _) = send(running.addr, Method::GET, "/missing-two", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn behavior_enumeration_counts_500_scan_responses_and_can_be_disabled() {
    let upstream = spawn_upstream(StatusCode::INTERNAL_SERVER_ERROR, "unexpected failure").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;
    let (status, _) = send(running.addr, Method::GET, "/missing-one", "").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );
    running.stop().await;

    let disabled = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1, count_server_errors: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&disabled).await;
    let (status, _) = send(running.addr, Method::GET, "/missing-one", "").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        0
    );
    running.stop().await;
}

#[tokio::test]
async fn behavior_enumeration_detection_mode_does_not_ban() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: BLOCK, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    for path in ["/missing-one", "/missing-two"] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 0);

    running.stop().await;
}

#[tokio::test]
async fn behavior_auth_block_bans_the_source() {
    let upstream = spawn_upstream(StatusCode::UNAUTHORIZED, "denied").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: true, action: BLOCK, min_failures: 2 }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    for _ in 0..2 {
        let (status, _) = send(running.addr, Method::POST, "/login", "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        running.metrics.behavior_auth_flags.load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 1);

    let (status, _) = send(running.addr, Method::POST, "/login", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn behavior_global_auth_block_covers_auth_paths_only() {
    let upstream = spawn_upstream(StatusCode::UNAUTHORIZED, "denied").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: true, min_failures: 2, action: BLOCK, ban: 60s }}
"
    );
    let running = start_kunato(&yaml).await;

    for _ in 0..2 {
        let (status, _) = send(running.addr, Method::POST, "/login", "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        running
            .metrics
            .behavior_global_auth_flags
            .load(Ordering::Relaxed),
        1
    );

    let (status, _) = send(running.addr, Method::POST, "/login", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let (status, _) = send(running.addr, Method::GET, "/index", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    running.stop().await;
}

#[tokio::test]
async fn behavior_global_auth_detection_mode_does_not_block_auth_paths() {
    let upstream = spawn_upstream(StatusCode::UNAUTHORIZED, "denied").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: true, min_failures: 2, action: BLOCK, ban: 60s }}
"
    );
    let running = start_kunato(&yaml).await;

    for _ in 0..3 {
        let (status, _) = send(running.addr, Method::POST, "/login", "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        running
            .metrics
            .behavior_global_auth_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.banned.load(Ordering::Relaxed), 0);

    let (status, _) = send(running.addr, Method::GET, "/index", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    running.stop().await;
}

#[tokio::test]
async fn behavior_scraping_block_bans_the_source() {
    let upstream = spawn_upstream(StatusCode::OK, "page").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
    scraping: {{ enabled: true, action: BLOCK, min_requests: 2, distinct_paths: 1 }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/one", "").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(running.addr, Method::GET, "/two", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running
            .metrics
            .behavior_scraping_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 1);

    let (status, _) = send(running.addr, Method::GET, "/three", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;
}

#[tokio::test]
async fn behavior_sequence_blocks_a_campaign_across_windows() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: probe
    action: BLOCK
    rules:
      - name: admin
        match: {{ path: '^/admin' }}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
    scraping: {{ enabled: false }}
    sequence:
      enabled: true
      action: BLOCK
      short_window: 1s
      threshold: 3
      min_windows: 2
      min_dimensions: 1
      ban: 60s
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running
            .metrics
            .behavior_sequence_flags
            .load(Ordering::Relaxed),
        0
    );

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 1);

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;
}

#[tokio::test]
async fn behavior_sequence_ignores_a_single_window_burst() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: probe
    action: BLOCK
    rules:
      - name: admin
        match: {{ path: '^/admin' }}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
    scraping: {{ enabled: false }}
    sequence:
      enabled: true
      action: BLOCK
      short_window: 30s
      threshold: 3
      min_windows: 2
      min_dimensions: 1
"
    );
    let running = start_kunato(&yaml).await;

    for _ in 0..3 {
        let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        running
            .metrics
            .behavior_sequence_flags
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 0);

    running.stop().await;
}

#[tokio::test]
async fn behavior_sequence_needs_two_evidence_kinds() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: probe
    action: BLOCK
    rules:
      - name: admin
        match: {{ path: '^/admin' }}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
    scraping: {{ enabled: false }}
    sequence:
      enabled: true
      action: BLOCK
      short_window: 1s
      threshold: 3
      min_windows: 2
      min_dimensions: 2
      ban: 60s
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running
            .metrics
            .behavior_sequence_flags
            .load(Ordering::Relaxed),
        0
    );

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn behavior_auth_failures_only_count_auth_paths() {
    let upstream = spawn_upstream(StatusCode::UNAUTHORIZED, "denied").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ enabled: true, action: LOG, min_failures: 2 }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::POST, "/login", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(running.addr, Method::POST, "/login", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        running
            .metrics
            .behavior_auth_failures
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        running.metrics.behavior_auth_flags.load(Ordering::Relaxed),
        1
    );

    let (status, _) = send(running.addr, Method::POST, "/api/users", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        running
            .metrics
            .behavior_auth_failures
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        running.metrics.behavior_auth_flags.load(Ordering::Relaxed),
        1
    );

    running.stop().await;
}

#[tokio::test]
async fn behavior_enumeration_ignores_locally_blocked_requests() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: block-admin
    action: BLOCK
    rules:
      - name: admin
        match: {{ path: '^/admin' }}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        0
    );
    // The continuity signal deliberately observes Kunato's own rejects.
    assert_eq!(
        running
            .metrics
            .behavior_sequence_events
            .load(Ordering::Relaxed),
        1
    );

    running.stop().await;
}

#[tokio::test]
async fn behavior_is_disabled_with_protection() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  enabled: false
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/missing", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        0
    );

    running.stop().await;
}

#[tokio::test]
async fn behavior_observes_http2_responses() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_h2c(running.addr, Method::GET, "/missing-h2", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );

    running.stop().await;
}

#[tokio::test]
async fn behavior_settings_hot_reload() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let enabled = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ enabled: true, action: LOG, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&enabled).await;

    let (status, _) = send(running.addr, Method::GET, "/missing-one", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );

    let disabled = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection:
  behavior:
    enabled: false
"
    );
    running
        .config
        .store(Arc::new(config::parse(&disabled).expect("valid config")));

    let (status, _) = send(running.addr, Method::GET, "/missing-two", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        running.metrics.behavior_not_found.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        running
            .metrics
            .behavior_enumeration_flags
            .load(Ordering::Relaxed),
        1
    );

    running.stop().await;
}

#[tokio::test]
async fn enforcement_mode_hot_reload_switches_without_restart() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let detection = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
categories:
  - name: protected
    action: BLOCK
    rules:
      - name: secret
        match: {{ path: ^/secret }}
"
    );
    let running = start_kunato(&detection).await;

    let (status, _) = send(running.addr, Method::GET, "/secret", "").await;
    assert_eq!(status, StatusCode::OK);

    let blocking = detection.replace("mode: detection", "mode: blocking");
    running
        .config
        .store(Arc::new(config::parse(&blocking).expect("valid reload")));
    let (status, _) = send(running.addr, Method::GET, "/secret", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running
        .config
        .store(Arc::new(config::parse(&detection).expect("valid reload")));
    let (status, _) = send(running.addr, Method::GET, "/secret", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn ipv6_listener_enforces_rate_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: \"[::1]:0\"\nupstream: http://{upstream}\nprotection: {{ requests_per_second: 1, burst: 1 }}\n"
    );
    let running = start_kunato(&yaml).await;
    assert!(running.addr.is_ipv6());

    let (first, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(first, StatusCode::OK);

    let (second, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;
}

#[tokio::test]
async fn gzip_request_body_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        gzip(b"q=1 union select password"),
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn multi_member_gzip_request_body_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let mut body = gzip(b"benign first member");
    body.extend_from_slice(&gzip(b" union select password"));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        body,
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn multi_frame_zstd_request_body_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let mut body = zstd(b"benign first frame");
    body.extend_from_slice(&zstd(b" union select password"));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        body,
        &[("content-encoding", "zstd")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn stacked_content_encodings_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let body = zlib(&gzip(b"q=1 union select password"));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        body,
        &[("content-encoding", "gzip, deflate")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn compressed_request_body_is_forwarded_unchanged() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: never-matches\n        match: {{ regex: 'never-matches-xyz', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let body = gzip(b"payload for the upstream");
    let (status, echoed) = send_bytes(
        running.addr,
        Method::POST,
        "/echo",
        body.clone(),
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body);

    running.stop().await;
}

#[tokio::test]
async fn truncated_body_cannot_satisfy_an_allow_rule() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_body_bytes: 8, body_inspection: stream }}
categories:
  - name: trusted
    action: ALLOW
    rules:
      - name: trusted-body
        match: {{ regex: '^trusted!.*$', in: [body] }}
  - name: deny
    action: BLOCK
    rules:
      - name: deny-path
        match: {{ path: ^/truncated-allow$ }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/truncated-allow",
        b"trusted!this suffix was not inspected".to_vec(),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn urlencoded_request_body_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-slash\n        match: {{ regex: '(?i)union/select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        b"q=%27+union%2Fselect+1".to_vec(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn json_request_body_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        br#"{"q":"\u0075nion select"}"#.to_vec(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn double_encoded_query_payloads_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [query] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/?q=union%2520select", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = send(running.addr, Method::GET, "/safe", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn plus_separated_query_payloads_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [query] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/?q=union+select+password", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send(running.addr, Method::GET, "/?q=unionxxselect", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn double_encoded_body_payloads_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: sqli\n    action: BLOCK\n    rules:\n      - name: union-select\n        match: {{ regex: '(?i)union\\s+select', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        b"q=1%2520union%2520select%2520password".to_vec(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn multipart_filename_traversal_is_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: traversal\n    action: BLOCK\n    rules:\n      - name: dot-dot-slash\n        match: {{ regex: '\\.\\./', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let body = b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../etc/passwd\"\r\nContent-Type: text/plain\r\n\r\nblob\r\n--X--\r\n";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.to_vec(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let safe = b"--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\nContent-Type: text/plain\r\n\r\nblob\r\n--X--\r\n";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        safe.to_vec(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn rule_limit_blocks_after_burst_but_not_other_paths() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: brute-force\n    action: BLOCK\n    rules:\n      - name: login\n        limit: {{ requests: 2, window: 60s }}\n        match: {{ path: ^/login$ }}\n"
    );
    let running = start_kunato(&yaml).await;

    for _ in 0..2 {
        let (status, _) = send(running.addr, Method::POST, "/login", "user=a").await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = send(running.addr, Method::POST, "/login", "user=a").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send(running.addr, Method::POST, "/other", "user=a").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn threshold_category_blocks_on_enough_signals() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: anomaly\n    action: BLOCK\n    threshold: 2\n    rules:\n      - name: login-path\n        match: {{ path: ^/login$ }}\n      - name: admin-param\n        match: {{ regex: '(?i)admin', in: [query] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/login", "").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send(running.addr, Method::GET, "/login?u=admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn gzip_response_body_is_rule_evaluated() {
    let upstream = spawn_encoded_response_upstream(
        StatusCode::OK,
        vec![(
            HeaderName::from_static("content-encoding"),
            HeaderValue::from_static("gzip"),
        )],
        gzip(b"warning: stack trace leak"),
    )
    .await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: leaks\n    phase: response\n    action: BLOCK\n    rules:\n      - name: stack-trace\n        match: {{ regex: '(?i)stack trace', in: [response_body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn directory_index_response_is_blocked() {
    let upstream = spawn_html_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: directory-index
    phase: response
    action: BLOCK
    rules:
      - name: directory-index-html
        match:
          status: 200
          path: '/$'
          response_headers:
            Content-Type: '(?i)^text/html'
          regex: '(?i)(<title>|<h1>)[^<]{{0,200}}(index of|directory listing)'
          in: [response_body]
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/files/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!body.contains("Index of"), "leaked directory index: {body}");

    let (status, body) = send(running.addr, Method::GET, "/dashboard/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dashboard"));

    running.stop().await;
}

#[tokio::test]
async fn default_pages_are_blocked_and_application_pages_pass() {
    let upstream = spawn_default_page_upstream().await;
    let yaml = format!(
        r#"listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: default-pages
    phase: response
    action: BLOCK
    rules:
      - name: apache-default-page
        match:
          path: '(?i)^/(index\.html)?$'
          response_headers:
            Content-Type: '(?i)^text/html'
          regex: '(?i)(Apache2 (Ubuntu|Debian) Default Page|Apache HTTP Server Test Page|Red Hat Enterprise Linux Test Page|<title>\s*It works!\s*</title>)'
          in: [response_body]
      - name: nginx-default-page
        match:
          path: '(?i)^/(index\.html|index\.nginx-debian\.html)?$'
          response_headers:
            Content-Type: '(?i)^text/html'
          regex: '(?i)(<title>\s*Welcome to nginx!\s*</title>|If you see this page, the nginx web server is successfully installed)'
          in: [response_body]
      - name: iis-default-page
        match:
          path: '(?i)^/(iisstart\.htm)?$'
          response_headers:
            Content-Type: '(?i)^text/html'
          regex: '(?i)<title>\s*(IIS Windows( Server)?|Internet Information Services)\s*</title>'
          in: [response_body]
"#
    );
    let running = start_kunato(&yaml).await;

    for path in ["/", "/index.nginx-debian.html", "/iisstart.htm"] {
        let (status, body) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            !body.contains("It works")
                && !body.contains("Welcome to nginx")
                && !body.contains("IIS Windows"),
            "{path} leaked the default page: {body}"
        );
    }

    for path in ["/index.html", "/dashboard"] {
        let (status, body) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(body.contains("Application"), "{path}: {body}");
    }

    running.stop().await;
}

#[tokio::test]
async fn body_at_limit_is_accepted_without_body_rules() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::POST, "/exact", "12345678").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send(running.addr, Method::POST, "/over", "123456789").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_accepts_a_body_at_the_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\ncategories:\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: prefix-signature\n        match: {{ regex: 'BLOCKME', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::POST, "/exact", "12345678").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send(running.addr, Method::POST, "/over", "123456789").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_body_rejected_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

async fn send_chunked_request(addr: SocketAddr, path: &str, body: &[u8]) -> (StatusCode, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect kunato");
    let mut wire =
        format!("POST {path} HTTP/1.1\r\nhost: kunato.test\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n")
            .into_bytes();
    wire.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
    wire.extend_from_slice(body);
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
    stream
        .write_all(&wire)
        .await
        .expect("write chunked request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let status = StatusCode::from_u16(status).expect("status code");
    let (_, body) = response.split_once("\r\n\r\n").expect("response head");
    (status, body.to_owned())
}

/// A chunked body whose total size equals `max_body_bytes` is inspected in
/// full: no truncation counter, and the replay body must stay byte-exact.
#[tokio::test]
async fn chunked_request_body_at_the_limit_is_not_truncated() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send_chunked_request(running.addr, "/exact", b"12345678").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "12345678");

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_truncated_total 0"),
        "{rendered}"
    );

    let (status, body) = send_chunked_request(running.addr, "/over", b"123456789").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "123456789");

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_truncated_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_rejects_a_chunked_body_over_the_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 8 }}\ncategories:\n  - name: sig\n    action: BLOCK\n    rules:\n      - name: prefix-signature\n        match: {{ regex: 'BLOCKME', in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_chunked_request(running.addr, "/exact", b"12345678").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_chunked_request(running.addr, "/over", b"123456789").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_body_rejected_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

async fn spawn_chunked_response_upstream(raw: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                stream
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n{raw}").as_bytes(),
                    )
                    .await
                    .expect("write chunked response");
            });
        }
    });

    addr
}

#[tokio::test]
async fn chunked_response_body_at_the_limit_is_not_truncated() {
    let exact = spawn_chunked_response_upstream("8\r\n12345678\r\n0\r\n\r\n").await;
    let over = spawn_chunked_response_upstream("8\r\n12345678\r\n1\r\n9\r\n0\r\n\r\n").await;
    let yaml = |response_addr| {
        format!(
            "listen: 127.0.0.1:0\nupstream: http://{response_addr}\nlimits: {{ max_response_body_bytes: 8 }}\ncategories:\n  - name: inspect\n    phase: response\n    action: LOG\n    rules:\n      - name: never\n        match: {{ regex: 'never-matches-xyz', in: [response_body] }}\n"
        )
    };

    let running = start_kunato(&yaml(exact)).await;
    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "12345678");
    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_response_truncated_total 0"),
        "{rendered}"
    );
    running.stop().await;

    let running = start_kunato(&yaml(over)).await;
    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    // The body streamed past the limit keeps every byte the lookahead consumed.
    assert_eq!(body, "123456789");
    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_response_truncated_total 1"),
        "{rendered}"
    );
    running.stop().await;
}

#[tokio::test]
async fn malformed_chunked_body_is_bad_request() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\n");
    let running = start_kunato(&yaml).await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    let request = "POST /upload HTTP/1.1\r\nhost: kunato.test\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\nnot-a-chunk\r\n";
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "unexpected response: {response}"
    );

    // The 400 is a handled request, so the total must include it.
    let rendered = running.metrics.render(0);
    assert!(rendered.contains("kunato_requests_total 1"), "{rendered}");

    running.stop().await;
}

#[tokio::test]
async fn oversized_headers_are_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_header_bytes: 128 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    let request = format!(
        "GET / HTTP/1.1\r\nhost: kunato.test\r\nx-pad: {}\r\nconnection: close\r\n\r\n",
        "a".repeat(256)
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 431"),
        "unexpected response: {response}"
    );

    running.stop().await;
}

#[tokio::test]
async fn oversized_request_target_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_path_bytes: 16 }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/?q=0123456789abcdef", "").await;
    assert_eq!(status, StatusCode::URI_TOO_LONG);

    let (status, _) = send(running.addr, Method::GET, "/?q=short", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn non_canonical_method_case_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\n");
    let running = start_kunato(&yaml).await;

    for method in ["get", "Get", "pOsT"] {
        let mut stream = TcpStream::connect(running.addr)
            .await
            .expect("connect kunato");
        let request =
            format!("{method} / HTTP/1.1\r\nhost: kunato.test\r\nconnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "method `{method}` should be rejected: {response}"
        );
    }

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn host_userinfo_is_rejected_on_http1_and_http2() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    // No `allowed_hosts` in this configuration, so the host policy is off and
    // only the unconditional head check can reject the ambiguous authority.
    for raw in [
        "trusted.test@evil.test",
        "trusted.test@evil.test:8443",
        "[::1]@evil.test",
    ] {
        let status = send_raw_request(
            running.addr,
            &format!("GET / HTTP/1.1\r\nHost: {raw}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "Host `{raw}` must be rejected"
        );
    }

    let (status, body) =
        send_h2c_request(running.addr, "trusted.test@evil.test", None, "/userinfo").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        !body.contains("hello"),
        "the upstream must not answer a userinfo authority: {body}"
    );

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn overlong_method_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let method = "X".repeat(33);
    let status = send_raw_request(
        running.addr,
        &format!("{method} / HTTP/1.1\r\nHost: kunato.test\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Registered extension methods stay well inside the bound.
    for method in ["MKCALENDAR", "BASELINE-CONTROL"] {
        let status = send_raw_request(
            running.addr,
            &format!("{method} / HTTP/1.1\r\nHost: kunato.test\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "`{method}` must be forwarded");
    }

    running.stop().await;
}

#[tokio::test]
async fn continue_expectation_is_not_forwarded() {
    let seen: std::sync::Arc<std::sync::Mutex<Vec<http::HeaderMap>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind recording upstream");
    let upstream = listener.local_addr().expect("upstream address");
    let recorded = std::sync::Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = std::sync::Arc::clone(&recorded);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| {
                    let recorded = std::sync::Arc::clone(&recorded);
                    async move {
                        recorded
                            .lock()
                            .expect("recorded headers")
                            .push(request.headers().clone());
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"hello"))))
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    let yaml = format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n");
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        b"payload".to_vec(),
        &[("expect", "100-continue")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        b"payload".to_vec(),
        &[("expect", "something-else")],
    )
    .await;
    assert_eq!(status, StatusCode::EXPECTATION_FAILED);

    {
        let headers = seen.lock().expect("recorded headers");
        assert_eq!(
            headers.len(),
            1,
            "only the accepted request must be forwarded"
        );
        assert!(
            !headers[0].contains_key("expect"),
            "the expectation must not reach the upstream: {:?}",
            headers[0]
        );
    }

    running.stop().await;
}

#[tokio::test]
async fn connect_requests_are_rejected_before_the_body_is_forwarded() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\ntimeouts: {{ body_read: 2s }}\n"
    ))
    .await;

    let status = send_raw_request(
        running.addr,
        "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\nContent-Length: 18\r\nConnection: close\r\n\r\nGET /smuggled HTTP",
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    running.stop().await;
}

#[tokio::test]
async fn tls_termination_forwards_https_proto() {
    let upstream = spawn_header_echo_upstream("x-forwarded-proto").await;
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate cert");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
tls:
  cert_file: {}
  key_file: {}
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certified.cert.der().clone())
        .expect("trust test certificate");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS handshake");
    tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.expect("read response");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "unexpected response: {response}"
    );
    assert!(
        response.trim_end().ends_with("https"),
        "unexpected response: {response}"
    );

    running.stop().await;
}

#[tokio::test]
async fn http2_cleartext_prior_knowledge_is_proxied() {
    let upstream = spawn_header_echo_upstream("x-forwarded-proto").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) = send_h2c(running.addr, Method::POST, "/echo", "payload").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "http");

    running.stop().await;
}

#[tokio::test]
async fn http2_requests_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: sql-injection
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send_h2c(running.addr, Method::POST, "/", "hello").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    let (status, _) = send_h2c(running.addr, Method::POST, "/", "union select 1").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_rejects_an_http2_body_over_the_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_body_bytes: 8 }}
categories:
  - name: sig
    action: BLOCK
    rules:
      - name: prefix-signature
        match: {{ regex: 'BLOCKME', in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_h2c(running.addr, Method::POST, "/", "12345678").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_h2c(running.addr, Method::POST, "/", "123456789").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn tls_alpn_negotiates_http2() {
    let upstream = spawn_header_echo_upstream("x-forwarded-proto").await;
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate cert");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
tls:
  cert_file: {}
  key_file: {}
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certified.cert.der().clone())
        .expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS handshake");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "server must negotiate h2 over ALPN"
    );

    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("HTTP/2 handshake");
    let connection_task = tokio::spawn(connection);

    let request = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://localhost/")
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let response = sender.send_request(request).await.expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    assert_eq!(String::from_utf8_lossy(&bytes), "https");

    running.stop().await;
    let _ = connection_task.await;
}

#[tokio::test]
async fn tls_h2_connection_without_a_preface_is_closed_by_the_idle_watchdog() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
timeouts: {{ header_read: 2s, connection_idle: 100ms }}
tls:
  cert_file: {}
  key_file: {}
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let mut bytes = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut bytes)).await;
    assert!(
        closed.is_ok(),
        "a TLS/ALPN h2 connection that never sends a preface must not hold a slot"
    );

    running.stop().await;
}

#[tokio::test]
async fn http3_requests_are_proxied_and_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "categories:
  - name: sql-injection
    action: BLOCK
    rules:
      - name: union-select
        match: { regex: '(?i)union\\s+select', in: [body] }
",
    )
    .await;

    let (status, body, _) = send_h3(
        running.addr,
        certificate.clone(),
        Method::POST,
        "/",
        "hello",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    let (status, _, _) = send_h3(
        running.addr,
        certificate,
        Method::POST,
        "/",
        "union select 1",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_rejects_an_http3_body_over_the_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "limits: { max_body_bytes: 8 }
categories:
  - name: sig
    action: BLOCK
    rules:
      - name: prefix-signature
        match: { regex: 'BLOCKME', in: [body] }
",
    )
    .await;

    let (status, _, _) = send_h3(
        running.addr,
        certificate.clone(),
        Method::POST,
        "/",
        "12345678",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_h3(running.addr, certificate, Method::POST, "/", "123456789").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn http3_graphql_limit_rejects_deep_queries() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    let deep = String::from_utf8(json_query_body(&nested_query(21))).expect("json");
    let (status, _, _) = send_h3(
        running.addr,
        certificate.clone(),
        Method::POST,
        "/graphql",
        &deep,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let shallow = String::from_utf8(json_query_body("{ a }")).expect("json");
    let (status, body, _) = send_h3(
        running.addr,
        certificate,
        Method::POST,
        "/graphql",
        &shallow,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello");

    running.stop().await;
}

#[tokio::test]
async fn http3_sets_forwarded_host_and_advertises_alt_svc() {
    let upstream = spawn_header_echo_upstream("x-forwarded-host").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    let (status, body, _) = send_h3(running.addr, certificate.clone(), Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "localhost");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust test certificate");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS handshake");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP/1.1 handshake");
    let connection_task = tokio::spawn(connection);

    let request = Request::builder()
        .uri(format!("https://localhost:{}/", running.addr.port()))
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let response = sender.send_request(request).await.expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let alt_svc = response
        .headers()
        .get("alt-svc")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(
        alt_svc.contains(&format!("h3=\":{}\"", running.addr.port())),
        "unexpected alt-svc: {alt_svc}"
    );

    drop(sender);
    let _ = connection_task.await;
    running.stop().await;
}

#[tokio::test]
async fn http3_oversized_body_without_body_rules_is_streamed() {
    let upstream = spawn_body_echo_upstream().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "limits: { max_body_bytes: 8 }\ncategories: []",
    )
    .await;

    let body: String = (0..4096)
        .map(|index| char::from(b'a' + (index % 26) as u8))
        .collect();
    let (status, echoed, _) =
        send_h3(running.addr, certificate, Method::POST, "/upload", &body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body);

    running.stop().await;
}

#[tokio::test]
async fn http3_client_close_releases_the_connection_budget() {
    let upstream = spawn_stalling_upstream().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ntls:\n  cert_file: {}\n  key_file: {}\nhttp3: {{ enabled: true }}\nprotection: {{ max_connections: 1, max_connections_per_ip: 1 }}\ntimeouts: {{ connection_idle: 2s, shutdown_grace: 500ms }}\ncategories: []\n",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let status = send_h3_headers_then_close(
        running.addr,
        certificate.clone(),
        "127.0.0.1:0".parse().expect("client address"),
        "/stall",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The client is gone while the upstream withholds the body. The request
    // task and its connection guard must be reaped so a second source can be
    // admitted under a one-connection budget.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut admitted = false;
    while Instant::now() < deadline {
        if let Ok((status, body, _)) = tokio::time::timeout(
            Duration::from_secs(1),
            send_h3_from(
                running.addr,
                certificate.clone(),
                "127.0.0.2:0".parse().expect("second client address"),
                Method::GET,
                "/ok",
                "",
            ),
        )
        .await
            && status == StatusCode::OK
            && body == "ok"
        {
            admitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        admitted,
        "the closed HTTP/3 connection retained the shared connection budget"
    );

    running.stop().await;
}

#[tokio::test]
async fn request_hardening_inspects_every_query_decoding_pass() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  hardening:
    duplicate_parameters: {{ enabled: true }}
    redirects: {{ enabled: true, allowed_hosts: [app.test], parameters: [redirect_uri] }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    for path in [
        "/login?redirect_uri%3Dhttps%3A%2F%2Fevil.test%2F",
        "/login?redirect%255Furi=https%253A%252F%252Fevil.test%252F",
    ] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    // A duplicate parameter is rejected with 400 by the hardening policy.
    let (status, _) = send(running.addr, Method::GET, "/?role=one%26role%3Dtwo", "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send(running.addr, Method::GET, "/?role=one", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn request_hardening_canonicalizes_numeric_internal_hosts() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  hardening:
    ssrf: {{ enabled: true, internal_hosts: [169.254.169.254] }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    for path in [
        "/fetch?url=http%3A%2F%2F169.254.169.254%2F",
        "/fetch?url=http%3A%2F%2F2852039166%2F",
        "/fetch?url=http%3A%2F%2F0xA9FEA9FE%2F",
        "/fetch?url=http%3A%2F%2F0251.0376.0251.0376%2F",
    ] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    let (status, _) = send(
        running.addr,
        Method::GET,
        "/fetch?url=http%3A%2F%2F203.0.113.10%2F",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn request_hardening_rejects_alternate_ssrf_and_redirect_spellings() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  hardening:
    ssrf: {{ enabled: true, internal_hosts: [vuln.corp] }}
    redirects: {{ enabled: true, allowed_hosts: [app.test], parameters: [redirect_uri] }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    for path in [
        "/fetch?url=http%3A%2Fvuln.corp%2F",
        "/fetch?url=http%3A%5Cvuln.corp%2F",
        "/fetch?url=http%3Avuln.corp%2F",
    ] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/fetch",
        "kunato.test",
        &[("x-target-url", "http:/vuln.corp/")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for path in [
        "/login?redirect.uri=https%3A%2F%2Fevil.test%2F",
        "/login?redirect+uri=https%3A%2F%2Fevil.test%2F",
        "/login?redirect%2Euri=https%3A%2F%2Fevil.test%2F",
    ] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    let (status, _) = send(
        running.addr,
        Method::GET,
        "/fetch?url=https%3A%2F%2Fexample.com%2F",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn jwt_body_policy_inspects_encoded_separators() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ jwt: {{ enabled: true, allowed_algorithms: [RS256] }} }}\ncategories: []\n"
    ))
    .await;

    let hs = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/token",
        format!("access_token={}", hs.replace('.', "%2E")).into_bytes(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/token",
        format!("{{\"access_token\":\"{}\"}}", hs.replace('.', "\\u002E")).into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let rs = "eyJhbGciOiJSUzI1NiJ9.e30.c2ln";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/token",
        format!("{{\"access_token\":\"{}\"}}", rs.replace('.', "\\u002E")).into_bytes(),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn websocket_upgrade_is_tunneled() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let packet = running.metrics.observations.snapshot(0).unwrap();
    assert_eq!(
        packet
            .buckets
            .iter()
            .filter_map(|bucket| bucket.additional.as_ref())
            .filter_map(|value| value.upstream_statuses.get(&101))
            .sum::<u64>(),
        1
    );

    let frame = client_ws_frame(0x1, b"ping", true);
    let expected = server_ws_frame(0x1, b"ping", true);
    stream.write_all(&frame).await.expect("write frame");
    let mut echo = vec![0u8; expected.len()];
    stream.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(echo, expected);

    drop(stream);
    running.stop().await;
}

#[tokio::test]
async fn jwt_body_policy_forces_body_decoding() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ jwt: {{ enabled: true, allowed_algorithms: [RS256] }}, saml: {{ mode: off }} }}\ncategories: []\n"
    ))
    .await;

    // `text/plain` is not decoded by the form guard or the SAML guard, so only
    // the JWT policy itself can require the body to be decompressed. The
    // padding keeps the compressed stream from storing the token literally.
    let hs = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln";
    let mut plain = vec![b'a'; 4096];
    plain.extend_from_slice(format!("access_token={hs}").as_bytes());
    let body = gzip(&plain);
    assert!(
        !body.windows(3).any(|window| window == b"eyJ"),
        "the fixture must not carry the token literally"
    );
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/token",
        body,
        &[("content-type", "text/plain"), ("content-encoding", "gzip")],
    )
    .await;
    let (benign, _) = send_bytes(
        running.addr,
        Method::POST,
        "/token",
        gzip(b"hello"),
        &[("content-type", "text/plain"), ("content-encoding", "gzip")],
    )
    .await;
    println!("jwt_status={status:?} benign_status={benign:?}");
    assert_eq!(benign, StatusCode::OK);
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn websocket_frames_are_checked_by_the_jwt_policy() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ jwt: {{ enabled: true, allowed_algorithms: [RS256] }} }}\ncategories: []\n"
    ))
    .await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(handshake.starts_with("HTTP/1.1 101"), "{handshake}");

    let payload = b"access_token=eyJhbGciOiJIUzI1NiJ9.e30.c2ln";
    stream
        .write_all(&client_ws_frame(0x1, payload, true))
        .await
        .expect("write frame");
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x8,
        "expected a close frame, got opcode {opcode:#x}"
    );
    assert!(payload.len() >= 2);
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1008);

    drop(stream);
    running.stop().await;
}

#[tokio::test]
async fn websocket_extensions_are_not_negotiated() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let (headers, _stream) = websocket_handshake_with_headers(
        running.addr,
        "/ws",
        &[("sec-websocket-extensions", "permessage-deflate")],
    )
    .await;
    assert!(headers.starts_with("HTTP/1.1 101"), "{headers}");
    assert!(
        !headers
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "{headers}"
    );
    running.stop().await;
}

#[tokio::test]
async fn websocket_draft76_handshake_is_rejected() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let (handshake, _stream) = websocket_handshake_with_headers(
        running.addr,
        "/ws",
        &[
            ("sec-websocket-key1", "9 9 9 9 9 9 9 9 9 9 9"),
            ("sec-websocket-key2", "1 2"),
        ],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 400"), "{handshake}");
    running.stop().await;
}

#[tokio::test]
async fn websocket_rule_limits_apply_per_message() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: ws-limit\n    action: BLOCK\n    rules:\n      - name: limited\n        limit: {{ requests: 1, window: 60s }}\n        match: {{ regex: x, in: [body] }}\n"
    );
    let running = start_kunato(&yaml).await;
    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(handshake.starts_with("HTTP/1.1 101"), "{handshake}");

    let frame = client_ws_frame(0x1, b"x", true);
    let expected = server_ws_frame(0x1, b"x", true);
    stream.write_all(&frame).await.expect("write first");
    let mut echo = vec![0u8; expected.len()];
    stream.read_exact(&mut echo).await.expect("read first echo");
    assert_eq!(echo, expected);

    stream.write_all(&frame).await.expect("write second");
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.expect("read close");
    assert_eq!(head[0], 0x88);
    let mut payload = vec![0u8; usize::from(head[1])];
    stream
        .read_exact(&mut payload)
        .await
        .expect("read close payload");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_application_payload_is_inspected() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: ws-payload
    action: BLOCK
    rules:
      - name: block-script
        match: {{ regex: '(?i)<script', in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let mut attack = client_ws_frame(0x1, b"<scr", false);
    attack.extend(client_ws_frame(0x0, b"ipt>", true));
    stream.write_all(&attack).await.expect("write attack");
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.expect("read close");
    assert_eq!(head[0], 0x88);
    let mut payload = vec![0u8; usize::from(head[1])];
    stream
        .read_exact(&mut payload)
        .await
        .expect("read close payload");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let benign = client_ws_frame(0x1, b"hello", true);
    let expected = server_ws_frame(0x1, b"hello", true);
    stream.write_all(&benign).await.expect("write benign");
    let mut echoed = vec![0u8; expected.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, expected);

    // Post-upgrade WebSocket rule blocks must be visible in Prometheus metrics
    // and console observation snapshots (counters, rule dimensions, and events).
    assert_eq!(
        running.metrics.blocked.load(Ordering::Relaxed),
        1,
        "WebSocket payload block must increment metrics.blocked"
    );
    let snap = running
        .metrics
        .observations
        .snapshot(0)
        .expect("observation snapshot");
    assert_eq!(
        snap.counters.rejected_requests,
        Some(1),
        "WebSocket payload block must increment rejected_requests"
    );
    assert!(
        snap.counters.rule_matches.unwrap_or(0) >= 1,
        "WebSocket payload block must increment rule_matches"
    );
    assert!(
        snap.events
            .iter()
            .any(|event| event.category.as_deref() == Some("ws-payload")
                && event.rule.as_deref() == Some("block-script")),
        "WebSocket payload block must emit an observation event: {:?}",
        snap.events
    );

    running.stop().await;
}

#[tokio::test]
async fn websocket_messages_consume_the_source_rate_budget() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection: {{ requests_per_second: 1, burst: 1 }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    stream
        .write_all(&client_ws_frame(0x1, b"hello", true))
        .await
        .expect("write message");
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x8,
        "a tunnel must not bypass the source rate limit"
    );
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_tunnel_follows_a_hot_reload() {
    let upstream = spawn_upgrade_upstream().await;
    let base = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories: []
"
    );
    let running = start_kunato(&base).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    stream
        .write_all(&client_ws_frame(0x1, b"hello", true))
        .await
        .expect("write benign");
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, b"hello");

    let blocking = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: ws-payload
    action: BLOCK
    rules:
      - name: block-script
        match: {{ regex: '(?i)<script', in: [body] }}
"
    );
    running
        .config
        .store(Arc::new(config::parse(&blocking).expect("valid config")));

    stream
        .write_all(&client_ws_frame(0x1, b"<script>", true))
        .await
        .expect("write attack");
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x8,
        "an established tunnel must apply the reloaded rules"
    );
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_content_route_removal_applies_to_open_tunnels() {
    let upstream = spawn_upgrade_upstream().await;
    let base = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
content_routes:
  - path: ^/ws$
    methods: [GET]
categories:
  - name: ws-payload
    action: BLOCK
    rules:
      - name: block-marker
        match: {{ regex: FORBIDDEN_MARKER, in: [body] }}
"
    );
    let running = start_kunato(&base).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    stream
        .write_all(&client_ws_frame(0x1, b"FORBIDDEN_MARKER", true))
        .await
        .expect("write marker");
    let (opcode, _) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x1,
        "the content route exempts body rules at handshake"
    );

    // The reload removes the route; the open tunnel must re-enable the body
    // rule instead of keeping the handshake-time exemption.
    let without = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: ws-payload
    action: BLOCK
    rules:
      - name: block-marker
        match: {{ regex: FORBIDDEN_MARKER, in: [body] }}
"
    );
    running
        .config
        .store(Arc::new(config::parse(&without).expect("valid config")));

    stream
        .write_all(&client_ws_frame(0x1, b"FORBIDDEN_MARKER", true))
        .await
        .expect("write marker");
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(
        opcode, 0x8,
        "removing the content route must apply to established tunnels"
    );
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_server_payload_is_inspected() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: pushed-marker
        match: {{ regex: pushed, in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws-push").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x8, "expected a close frame");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());
    assert!(
        String::from_utf8_lossy(&payload[2..]).contains("response-leaks/pushed-marker"),
        "unexpected close reason: {:?}",
        String::from_utf8_lossy(&payload[2..])
    );

    running.stop().await;
}

#[tokio::test]
async fn websocket_server_benign_payload_is_forwarded() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches, in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws-push").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, b"pushed payload");

    running.stop().await;
}

#[tokio::test]
async fn websocket_server_fragmented_payload_is_reassembled() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: fragmented-marker
        match: {{ regex: fragmented, in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws-push-fragmented").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x8, "expected a close frame");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_server_fragmented_message_over_the_limit_is_closed() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ websocket_message_bytes: 8 }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws-push-fragmented").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x8, "expected a close frame");
    assert_eq!(&payload[..2], &1009u16.to_be_bytes());

    running.stop().await;
}

#[tokio::test]
async fn websocket_header_only_response_rule_does_not_close_the_tunnel() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: hardening
    phase: response
    action: BLOCK
    rules:
      - name: upgrade-header
        match: {{ response_headers: {{ Upgrade: '(?i)websocket' }} }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws-push").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );
    let (opcode, payload) = read_server_frame(&mut stream).await;
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, b"pushed payload");

    running.stop().await;
}

#[tokio::test]
async fn websocket_handshake_is_rule_evaluated() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: websockets
    action: BLOCK
    rules:
      - name: deny-admin-socket
        match: {{ path: ^/ws }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, _stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 403"),
        "unexpected handshake: {handshake}"
    );

    running.stop().await;
}

#[tokio::test]
async fn websocket_rejected_upstream_passes_through() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (handshake, _stream) = websocket_handshake(running.addr, "/nope").await;
    assert!(
        handshake.starts_with("HTTP/1.1 404"),
        "unexpected handshake: {handshake}"
    );

    running.stop().await;
}

#[tokio::test]
async fn websocket_idle_timeout_closes_tunnel() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ntimeouts: {{ websocket_idle: 200ms }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, mut stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {handshake}"
    );

    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
        .await
        .expect("tunnel did not close");
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "unexpected read: {closed:?}"
    );

    running.stop().await;
}

#[tokio::test]
async fn admin_metrics_endpoint_reports_counters() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
    );

    let compiled = config::parse(&yaml).expect("valid config");
    let admin_config = compiled.admin.clone();
    let config = Arc::new(Snapshot::new(compiled));
    let metrics = Arc::new(Metrics::new());
    let server = Server::bind(
        "127.0.0.1:0".parse().expect("address"),
        config.clone(),
        metrics.clone(),
        None,
    )
    .await
    .expect("bind kunato");
    let protection = server.protection();
    let maintenance = server.maintenance();
    let admin_access = server.admin_access();
    let addr = server.local_addr().expect("local address");

    let admin = AdminServer::bind(
        &admin_config,
        Arc::clone(&config),
        metrics.clone(),
        protection,
        maintenance,
        admin_access,
    )
    .await
    .expect("bind admin");
    let admin_addr = admin.local_addr().expect("admin address");

    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.run(shutdown_rx.clone()));
    let admin_task = tokio::spawn(admin.run(shutdown_rx.clone()));

    let (status, _) = send(addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = send(admin_addr, Method::GET, "/metrics", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("kunato_requests_total 1"), "{body}");
    assert!(body.contains("kunato_blocked_total 1"), "{body}");

    let (status, _) = send(admin_addr, Method::GET, "/other", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let _ = shutdown.send(true);
    let _ = server_task.await;
    let _ = admin_task.await;
}

#[tokio::test]
async fn maintenance_mode_serves_the_page_until_turned_off() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream_hits = Arc::clone(&hits);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&upstream_hits);
            tokio::spawn(async move {
                let service = service_fn(move |_request: Request<Incoming>| {
                    hits.fetch_add(1, Ordering::Relaxed);
                    async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"origin"))))
                    }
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
admin: {{ listen: 127.0.0.1:0 }}
"
    );
    let compiled = config::parse(&yaml).expect("valid config");
    let admin_config = compiled.admin.clone();
    let config = Arc::new(Snapshot::new(compiled));
    let metrics = Arc::new(Metrics::new());
    let server = Server::bind(
        "127.0.0.1:0".parse().expect("address"),
        config.clone(),
        metrics.clone(),
        None,
    )
    .await
    .expect("bind kunato");
    let maintenance = server.maintenance();
    let admin_access = server.admin_access();
    let addr = server.local_addr().expect("local address");
    let admin = AdminServer::bind(
        &admin_config,
        Arc::clone(&config),
        metrics.clone(),
        server.protection(),
        maintenance,
        admin_access,
    )
    .await
    .expect("bind admin");
    let admin_addr = admin.local_addr().expect("admin address");

    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.run(shutdown_rx.clone()));
    let admin_task = tokio::spawn(admin.run(shutdown_rx.clone()));

    let (status, body) = send(addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    kunato::admin_client::run_maintenance(kunato::cli::MaintenanceArgs {
        action: kunato::cli::MaintenanceAction::On,
        listen: admin_addr,
    })
    .await
    .expect("turn maintenance on");

    let (status, body) = send(addr, Method::GET, "/some/page?x=1", "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("/maintenance_in_progress.png"), "{body}");
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "maintenance must not reach the origin"
    );

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/maintenance_in_progress.png"))
        .header("host", addr.to_string())
        .body(Full::new(Bytes::new()))
        .expect("image request");
    let response = client.request(request).await.expect("image response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .expect("content type")
            .to_str()
            .expect("content type text"),
        "image/png"
    );
    let image = response
        .into_body()
        .collect()
        .await
        .expect("image body")
        .to_bytes();
    assert_eq!(&image[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let (status, _) = send(addr, Method::POST, "/submit", "payload").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    kunato::admin_client::run_maintenance(kunato::cli::MaintenanceArgs {
        action: kunato::cli::MaintenanceAction::Off,
        listen: admin_addr,
    })
    .await
    .expect("turn maintenance off");

    let (status, body) = send(addr, Method::GET, "/after", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    let (status, body) = send(admin_addr, Method::GET, "/maintenance", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "off\n");

    let _ = shutdown.send(true);
    let _ = server_task.await;
    let _ = admin_task.await;
    upstream_task.abort();
}

#[tokio::test]
async fn administrative_functions_are_closed_until_opened() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
admin_access:
  enabled: true
  default: close
  presets: false
  functions:
    - name: wordpress-admin
      paths: ['^/wp-admin(?:/|$)']
categories:
  - name: block-admin-query
    action: BLOCK
    rules:
      - name: admin-query
        match: {{ path: '^/wp-admin', regex: BLOCKME, in: [query] }}
"
    );
    let running = start_kunato_with_admin(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/public", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");

    let (status, body) = send(running.addr, Method::GET, "/wp-admin", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "not found");

    let (status, _) = send(running.addr, Method::GET, "/%77p-admin", "").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an encoded path form must not bypass the gate"
    );

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Open,
            client: None,
            function: None,
            ttl: Some(Duration::from_secs(60)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("open administrative access");

    let (status, body) = send(running.admin_addr, Method::GET, "/admin-access", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("default: close"), "{body}");
    assert!(body.contains("function: wordpress-admin"), "{body}");
    assert!(
        body.contains("override: state=open client=* function=*"),
        "{body}"
    );

    let (status, body) = send(running.addr, Method::GET, "/wp-admin/options.php", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");

    let (status, body) = send(running.addr, Method::GET, "/wp-admin?q=BLOCKME", "").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an open override must not bypass rule evaluation"
    );
    assert_eq!(body, "Forbidden");

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Close,
            client: None,
            function: Some("wordpress-admin".to_owned()),
            ttl: Some(Duration::from_secs(60)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("close the function");

    let (status, _) = send(running.addr, Method::GET, "/wp-admin", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, metrics) = send(running.admin_addr, Method::GET, "/metrics", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        metrics.contains("kunato_admin_access_denied_total 3"),
        "{metrics}"
    );
    assert!(
        metrics.contains("kunato_admin_access_allowed_total 2"),
        "{metrics}"
    );

    running.stop().await;
}

#[tokio::test]
async fn administrative_overrides_expire_and_revert_to_the_default() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
admin_access:
  enabled: true
  default: open
  presets: false
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
"
    );
    let running = start_kunato_with_admin(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Close,
            client: None,
            function: None,
            ttl: Some(Duration::from_secs(2)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("close administrative access");

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    tokio::time::sleep(Duration::from_millis(2_200)).await;

    let (status, body) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the override must expire and revert to the open default"
    );
    assert_eq!(body, "origin");

    running.stop().await;
}

#[tokio::test]
async fn an_allow_rule_does_not_bypass_the_administrative_gate() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
admin_access:
  enabled: true
  default: close
  presets: false
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
categories:
  - name: trust-local
    action: ALLOW
    rules:
      - name: local
        match: {{ source_ip: 127.0.0.1/32 }}
"
    );
    let running = start_kunato_with_admin(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an ALLOW rule must not open a declared administrative function"
    );

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Open,
            client: None,
            function: None,
            ttl: Some(Duration::from_secs(60)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("open administrative access");

    let (status, body) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin");

    running.stop().await;
}

#[tokio::test]
async fn administrative_functions_follow_hot_reloads() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
admin_access:
  enabled: true
  default: close
  presets: false
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
"
    );
    let running = start_kunato_with_admin(&yaml).await;

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Open,
            client: None,
            function: Some("admin".to_owned()),
            ttl: Some(Duration::from_secs(60)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("open administrative access");

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::OK);

    let reloaded = config::parse(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin: {{ listen: 127.0.0.1:0 }}
admin_access:
  enabled: true
  default: close
  presets: false
  functions:
    - name: console
      paths: ['^/admin(?:/|$)']
"
    ))
    .expect("valid reloaded config");
    running.config.store(Arc::new(reloaded));

    // Overrides name a function: the old `admin` override no longer matches
    // the reloaded `console` function, so the closed default applies.
    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = send(running.admin_addr, Method::GET, "/admin-access", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("function: console"), "{body}");
    assert!(
        body.contains("override: state=open client=* function=admin"),
        "{body}"
    );

    kunato::admin_client::run_admin_access(kunato::cli::AdminAccessArgs {
        action: kunato::cli::AdminAccessAction::Set {
            state: AccessState::Open,
            client: None,
            function: Some("console".to_owned()),
            ttl: Some(Duration::from_secs(60)),
        },
        listen: running.admin_addr,
    })
    .await
    .expect("open the reloaded function");

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::OK);

    running.stop().await;
}

#[tokio::test]
async fn unreachable_upstream_returns_bad_gateway() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind temp listener");
        listener.local_addr().expect("temp address")
    };

    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{closed}\n")).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    running.stop().await;
}

#[tokio::test]
async fn response_rule_blocks_matching_upstream_body() {
    let upstream = spawn_upstream(StatusCode::OK, "prefix <script>alert(1)</script>").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-xss
    phase: response
    action: BLOCK
    rules:
      - name: reflected-script
        match: {{ path: ^/admin, regex: '(?i)<script', in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "Forbidden");

    let (status, body) = send(running.addr, Method::GET, "/public", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "prefix <script>alert(1)</script>");

    running.stop().await;
}

#[tokio::test]
async fn response_log_rule_passes_through() {
    let upstream = spawn_upstream(StatusCode::OK, "the secret is out").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-leak
    phase: response
    action: LOG
    rules:
      - name: leaked-secret
        match: {{ regex: secret }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "the secret is out");

    running.stop().await;
}

#[tokio::test]
async fn response_rule_matches_status_and_headers() {
    let upstream = spawn_identifying_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: identifying-responses
    phase: response
    action: BLOCK
    rules:
      - name: versioned-server
        match:
          status: 2xx
          response_headers: {{ server: '(?i)upstream/' }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn payload_after_prefix_limit_is_forwarded() {
    let upstream = spawn_upstream(StatusCode::OK, "safe <script>alert(1)</script>").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_response_body_bytes: 4 }}
categories:
  - name: response-xss
    phase: response
    action: BLOCK
    rules:
      - name: reflected-script
        match: {{ regex: '(?i)<script' }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, body) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "safe <script>alert(1)</script>");

    running.stop().await;
}

#[tokio::test]
async fn prefix_hit_blocks_response_larger_than_limit() {
    let upstream = spawn_upstream(StatusCode::OK, "evil script follows here").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_response_body_bytes: 8 }}
categories:
  - name: response-xss
    phase: response
    action: BLOCK
    rules:
      - name: reflected-script
        match: {{ regex: evil }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn response_rule_blocks_over_h2c() {
    let upstream = spawn_upstream(StatusCode::OK, "the secret is out").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leaked-secret
        match: {{ regex: secret }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_h2c(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn non_utf8_header_does_not_bypass_header_rules() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: scanners
    action: BLOCK
    rules:
      - name: sqlmap
        match: {{ headers: {{ user-agent: '(?i)sqlmap' }} }}
"
    );
    let running = start_kunato(&yaml).await;

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/", running.addr))
        .header("host", running.addr.to_string())
        .header(
            "user-agent",
            HeaderValue::from_bytes(b"sqlmap/1.0\xff").expect("valid header bytes"),
        )
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let response = client.request(request).await.expect("request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn normalized_paths_are_rule_evaluated() {
    let upstream = spawn_upstream(StatusCode::OK, "ADMIN-PANEL").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: admin
    action: BLOCK
    rules:
      - name: admin-area
        match: {{ path: '^/admin$' }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/admin", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for path in [
        "//admin",
        "/./admin",
        "/x/../admin",
        "/a/b/../../admin",
        "/%2fadmin",
    ] {
        let (status, _) = send(running.addr, Method::GET, path, "").await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "path {path} bypassed the rule"
        );
    }

    running.stop().await;
}

#[tokio::test]
async fn dual_stack_listener_normalizes_ipv4_mapped_clients() {
    let probe = TcpListener::bind("[::]:0").await;
    let Ok(probe) = probe else {
        return;
    };
    let probe_port = probe.local_addr().expect("probe address").port();
    if TcpStream::connect(("127.0.0.1", probe_port)).await.is_err() {
        return;
    }
    drop(probe);

    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let yaml = format!(
        "listen: \"[::]:0\"
upstream: http://{upstream}
categories:
  - name: local-only
    action: BLOCK
    rules:
      - name: block-loopback
        match: {{ source_ip: 127.0.0.1 }}
"
    );
    let running = start_kunato(&yaml).await;
    assert!(running.addr.is_ipv6());
    let addr = SocketAddr::from(([127, 0, 0, 1], running.addr.port()));

    let (status, _) = send(addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;

    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let running = start_kunato(&format!(
        "listen: \"[::]:0\"\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let addr = SocketAddr::from(([127, 0, 0, 1], running.addr.port()));

    let (status, body) = send(addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "127.0.0.1");

    running.stop().await;
}

#[tokio::test]
async fn decompressed_request_truncation_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_body_bytes: 64 }}
categories:
  - name: signatures
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches-xyz, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        gzip(&vec![b'a'; 4096]),
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_decode_truncated_total 1"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("kunato_request_truncated_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn unsupported_request_encoding_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: signatures
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches-xyz, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        b"compressed payload".to_vec(),
        &[("content-encoding", "compress")],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_decode_skipped_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn malformed_request_encoding_is_rejected() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: signatures
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches-xyz, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/",
        b"not a gzip stream".to_vec(),
        &[("content-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_request_decode_skipped_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn decompressed_response_truncation_is_reported() {
    let upstream = spawn_encoded_response_upstream(
        StatusCode::OK,
        vec![(
            HeaderName::from_static("content-encoding"),
            HeaderValue::from_static("gzip"),
        )],
        gzip(&vec![b'a'; 4096]),
    )
    .await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_response_body_bytes: 64 }}
categories:
  - name: response-signatures
    phase: response
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches-xyz, in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_response_decode_truncated_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn stalled_upstream_response_returns_gateway_timeout() {
    let upstream = spawn_stalling_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
timeouts: {{ upstream_response: 300ms }}
categories:
  - name: response-signatures
    phase: response
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: never-matches-xyz }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);

    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_upstream_timeouts_total 1"),
        "{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn failed_websocket_upgrade_keeps_connection_budget() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection: {{ max_connections_per_ip: 1, max_connections: 8 }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, _held) = websocket_handshake(running.addr, "/nope").await;
    assert!(
        handshake.starts_with("HTTP/1.1 404"),
        "unexpected handshake: {handshake}"
    );

    // The rejection is written before the request is parsed, so the probe must
    // read the status line itself instead of relying on a client that expects
    // its request to be dispatched before any response bytes arrive.
    let status = send_raw_request(
        running.addr,
        "GET / HTTP/1.1\r\nhost: kunato.test\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    running.stop().await;
}

#[tokio::test]
async fn tls_connection_limit_closes_without_a_plaintext_response() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate cert");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("write key");

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
tls:
  cert_file: {}
  key_file: {}
protection: {{ max_connections_per_ip: 1, max_connections: 8 }}
categories: []
",
        cert_path.display(),
        key_path.display()
    );
    let running = start_kunato(&yaml).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certified.cert.der().clone())
        .expect("trust test certificate");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(running.addr)
        .await
        .expect("connect held connection");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let _held = connector
        .connect(server_name, stream)
        .await
        .expect("hold the only connection slot");

    // The rejection happens before the TLS handshake, so only a raw connection
    // can observe whether the listener wrote anything at all.
    let mut rejected = TcpStream::connect(running.addr)
        .await
        .expect("connect rejected connection");
    let mut response = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(5), rejected.read_to_end(&mut response)).await;
    assert!(read.is_ok(), "a rejected TLS connection must be closed");
    assert!(
        response.is_empty(),
        "a TLS listener must not answer a connection-limit rejection with plaintext: {}",
        String::from_utf8_lossy(&response)
    );

    running.stop().await;
}

async fn spawn_prefix_stalling_upstream(body: &'static [u8], content_length: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let headers =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {content_length}\r\n\r\n");
                let _ = stream.write_all(headers.as_bytes()).await;
                let _ = stream.write_all(body).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn partial_http2_preface_is_closed_within_the_header_timeout() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ntimeouts: {{ header_read: 100ms }}\n"
    );
    let running = start_kunato(&yaml).await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    stream.write_all(b"P").await.expect("write partial preface");
    let mut response = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    assert!(
        read.is_ok(),
        "a partial preface must not keep the connection spinning past the deadline"
    );

    running.stop().await;
}

#[tokio::test]
async fn websocket_handshake_semantic_404_is_replaced_with_decoy_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind semantic handshake upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(|_request: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(
                                b"<title>Error: Unexpected path: /api/v1/storage/env</title>",
                            )))
                            .expect("response"),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
decoys:
  enabled: true
  camouflage: {{ mode: origin }}
  default_site: blog
  sites:
    - name: blog
      origin: https://kunato.test
      sink: /_decoy/api/v1/storage/list
      presets: [dotenv]
categories: []
"
    );
    let running = start_kunato(&yaml).await;
    let (handshake, _stream) =
        websocket_handshake_with_headers(running.addr, "/api/v1/storage/env", &[]).await;
    assert!(
        handshake.starts_with("HTTP/1.1 404"),
        "upgrade semantic 500 must become decoy 404: {handshake}"
    );
    assert!(
        handshake.to_ascii_lowercase().contains("connection: close"),
        "HTTP/1.1 semantic fallback must close the connection: {handshake}"
    );
    assert!(!handshake.contains("Unexpected path"));
    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn websocket_upstream_error_respects_response_rules() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: upstream-errors
    phase: response
    action: BLOCK
    response: {{ status: 451 }}
    rules:
      - name: not-found
        match: {{ status: 404 }}
"
    );
    let running = start_kunato(&yaml).await;

    let (handshake, _stream) = websocket_handshake(running.addr, "/nope").await;
    assert!(
        handshake.starts_with("HTTP/1.1 451"),
        "non-101 upgrade responses must pass through response rules: {handshake}"
    );

    running.stop().await;
}

#[tokio::test]
async fn request_prefix_at_limit_is_inspected_without_waiting_for_eof() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_body_bytes: 8, body_inspection: stream }}
timeouts: {{ body_read: 300ms }}
categories:
  - name: signatures
    action: BLOCK
    rules:
      - name: prefix-signature
        match: {{ regex: '^ABCDEFGH$', in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    let request =
        "POST /upload HTTP/1.1\r\nhost: kunato.test\r\ncontent-length: 100\r\n\r\nABCDEFGH";
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write partial body");
    let mut response = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    assert!(read.is_ok(), "request evaluation must not wait for EOF");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "the exact-limit prefix must be evaluated: {response}"
    );

    running.stop().await;
}

#[tokio::test]
async fn strict_body_inspection_rejects_without_waiting_for_eof() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_body_bytes: 8 }}
timeouts: {{ body_read: 300ms }}
categories:
  - name: signatures
    action: BLOCK
    rules:
      - name: never-matches
        match: {{ regex: 'NEVERMATCH', in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect kunato");
    let request =
        "POST /upload HTTP/1.1\r\nhost: kunato.test\r\ncontent-length: 100\r\n\r\nABCDEFGH";
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write partial body");
    let mut response = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    assert!(read.is_ok(), "strict rejection must not wait for EOF");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 413"),
        "the oversized body must be rejected before the rest arrives: {response}"
    );

    running.stop().await;
}

#[tokio::test]
async fn response_prefix_at_limit_is_inspected_without_waiting_for_eof() {
    let upstream = spawn_prefix_stalling_upstream(b"ABCDEFGH", 100).await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits: {{ max_response_body_bytes: 8 }}
timeouts: {{ upstream_response: 300ms }}
categories:
  - name: response-signatures
    phase: response
    action: BLOCK
    rules:
      - name: prefix-signature
        match: {{ regex: '^ABCDEFGH$', in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    running.stop().await;
}

#[tokio::test]
async fn http2_authority_is_forwarded_as_host() {
    let upstream = spawn_header_echo_upstream("host").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) = send_h2c(running.addr, Method::GET, "/echo", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, running.addr.to_string());

    running.stop().await;
}

#[tokio::test]
async fn header_only_response_rules_do_not_buffer_streams() {
    let upstream = spawn_stalling_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
timeouts: {{ upstream_response: 100ms }}
categories:
  - name: response-log
    phase: response
    action: LOG
    rules:
      - name: successful-response
        match: {{ status: 200 }}
  - name: response-errors
    phase: response
    action: BLOCK
    response: {{ status: 451 }}
    rules:
      - name: error-status
        match: {{ status: [500-599] }}
"
    );
    assert!(
        !config::parse(&yaml)
            .expect("config")
            .has_response_body_rules()
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send_with_headers(running.addr, Method::GET, "/events", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.response_logged.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.upstream_timeouts.load(Ordering::Relaxed), 0);

    let blocked = yaml.replace("status: [500-599]", "status: 200");
    running
        .config
        .store(Arc::new(config::parse(&blocked).expect("blocked config")));
    let (status, _) = send(running.addr, Method::GET, "/events", "").await;
    assert_eq!(status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);

    running.stop().await;
}

#[tokio::test]
async fn websocket_rejects_a_connection_named_end_to_end_header() {
    let upstream = spawn_upgrade_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let (headers, _stream) = websocket_handshake_with_headers(
        running.addr,
        "/ws",
        &[
            ("connection", "x-client-hop"),
            ("x-client-hop", "private-value"),
        ],
    )
    .await;
    assert!(headers.starts_with("HTTP/1.1 400"), "{headers}");
    running.stop().await;
}

#[tokio::test]
async fn http3_head_blocks_and_errors_have_no_content() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert,
        &key,
        "allowed_hosts: [localhost]
categories:
  - name: denied
    action: BLOCK
    rules:
      - name: private
        match: { path: '^/private$' }",
    )
    .await;

    let (status, body, _) = send_h3(
        running.addr,
        certificate.clone(),
        Method::GET,
        "/private",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "Forbidden");
    let (status, body, _) = send_h3(
        running.addr,
        certificate.clone(),
        Method::HEAD,
        "/private",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.is_empty(), "HEAD block content: {body}");

    let (status, body, _) = send_h3_with_authority(
        running.addr,
        certificate,
        "unlisted.example",
        Method::HEAD,
        "/",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(body.is_empty(), "HEAD error content: {body}");
    running.stop().await;
}

#[tokio::test]
async fn http3_head_response_rules_have_no_content() {
    let upstream = spawn_upstream(StatusCode::INTERNAL_SERVER_ERROR, "upstream error").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert,
        &key,
        "categories:
  - name: response-errors
    phase: response
    action: BLOCK
    response: { status: 451, body: denied }
    rules:
      - name: server-error
        match: { status: [500-599] }",
    )
    .await;
    for method in [Method::GET, Method::HEAD] {
        let (status, body, _) =
            send_h3(running.addr, certificate.clone(), method.clone(), "/", "").await;
        assert_eq!(status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(body, if method == Method::HEAD { "" } else { "denied" });
    }
    running.stop().await;
}

#[tokio::test]
async fn http1_rejects_request_heads_before_reading_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ntimeouts: {{ body_read: 10s }}\ncategories: []\n"
    )).await;
    let long_path = format!("/{}", "a".repeat(8192));
    let padding = "a".repeat(40 * 1024);
    for (request, expected) in [
        (
            format!("POST {long_path} HTTP/1.1\r\nHost: kunato.test\r\nContent-Length: 10\r\n\r\n"),
            StatusCode::URI_TOO_LONG,
        ),
        (
            format!(
                "POST / HTTP/1.1\r\nHost: kunato.test\r\nX-Pad: {padding}\r\nContent-Length: 10\r\n\r\n"
            ),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        ),
        (
            "pOsT / HTTP/1.1\r\nHost: kunato.test\r\nContent-Length: 10\r\n\r\n".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!(
                "GET /ws HTTP/1.1\r\nHost: kunato.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\nX-Pad: {padding}\r\nContent-Length: 10\r\n\r\n"
            ),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        ),
    ] {
        let mut stream = TcpStream::connect(running.addr).await.expect("connect");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("send head");
        let status = tokio::time::timeout(Duration::from_secs(2), read_status(&mut stream))
            .await
            .expect("head rejection must not await a body");
        assert_eq!(status, expected);
    }
    running.stop().await;
}

#[tokio::test]
async fn http2_rejects_request_heads_before_reading_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_path_bytes: 8, max_headers: 3 }}\ntimeouts: {{ body_read: 10s }}\ncategories: []\n"
    )).await;
    for (path, extra_headers, expected) in [
        ("/longpath", false, StatusCode::URI_TOO_LONG),
        ("/", true, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
    ] {
        let stream = TcpStream::connect(running.addr).await.expect("connect");
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .expect("HTTP/2 handshake");
        let task = tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(format!("http://kunato.test{path}"))
            .header("content-length", "10");
        if extra_headers {
            for name in ["x-one", "x-two", "x-three"] {
                builder = builder.header(name, "value");
            }
        }
        let body = PendingBody;
        let request = builder.body(body).expect("request");
        let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(request))
            .await
            .expect("head rejection must not await a body")
            .expect("response");
        assert_eq!(response.status(), expected);
        response.into_body().collect().await.expect("error body");
        task.abort();
    }
    running.stop().await;
}

#[tokio::test]
async fn http3_rejects_request_heads_before_reading_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream, &cert, &key,
        "limits: { max_path_bytes: 8, max_headers: 3 }\ntimeouts: { body_read: 10s }\ncategories: []",
    ).await;
    for (path, extra_headers, expected) in [
        ("/longpath", false, StatusCode::URI_TOO_LONG),
        ("/", true, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
    ] {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(format!("https://localhost{path}"))
            .header("content-length", "10");
        if extra_headers {
            for name in ["x-one", "x-two", "x-three"] {
                builder = builder.header(name, "value");
            }
        }
        let request = builder.body(()).expect("request");
        let (status, _, _) = tokio::time::timeout(
            Duration::from_secs(2),
            send_h3_request_inner(running.addr, certificate.clone(), request, "", false),
        )
        .await
        .expect("head rejection must not await a body");
        assert_eq!(status, expected);
    }
    running.stop().await;
}

fn form_body_with_headers(extra: usize) -> String {
    format!(
        "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"\"\r\n{}\r\n\r\n--X--\r\n",
        "X-Test: ok\r\n".repeat(extra)
    )
}

#[tokio::test]
async fn form_structure_limits_run_before_allow_without_protection() {
    let upstream = spawn_body_echo_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nprotection: {{ enabled: false }}\nlimits: {{ upload_inspection: off, form: {{ max_headers_per_part: 2 }} }}\ncategories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: all\n        match: {{ path: '^/' }}\n"
    )).await;
    let body = form_body_with_headers(2);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.into_bytes(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let valid = form_body_with_headers(1);
    let (status, echoed) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        valid.as_bytes().to_vec(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, valid.as_bytes());
    assert_eq!(running.metrics.form_rejected.load(Ordering::Relaxed), 1);
    running.stop().await;
}

#[tokio::test]
async fn form_structure_checks_decode_gzip_and_preserve_forwarded_bytes() {
    let upstream = spawn_body_echo_upstream().await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ upload_inspection: off, form: {{ max_headers_per_part: 2 }} }}\ncategories: []\n"
    )).await;
    let headers = [
        ("content-type", "multipart/form-data; boundary=X"),
        ("content-encoding", "gzip"),
    ];
    let body = gzip(form_body_with_headers(2).as_bytes());
    let (status, _) = send_bytes(running.addr, Method::POST, "/upload", body, &headers).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let valid = gzip(form_body_with_headers(1).as_bytes());
    let (status, echoed) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        valid.clone(),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, valid);
    running.stop().await;
}

#[tokio::test]
async fn form_checks_require_complete_bodies_even_with_stream_and_allow() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_body_bytes: 32, body_inspection: stream, upload_inspection: off }}\ncategories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: all\n        match: {{ path: '^/' }}\n"
    );
    let running = start_kunato(&yaml).await;
    let body = form_body_with_headers(0);
    let headers = [("content-type", "multipart/form-data; boundary=X")];
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.as_bytes().to_vec(),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    running.stop().await;

    let yaml = yaml.replace(
        "upload_inspection: off",
        "upload_inspection: off, form: { enabled: false }",
    );
    let running = start_kunato(&yaml).await;
    let (status, echoed) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.as_bytes().to_vec(),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body.as_bytes());
    running.stop().await;

    let running = start_kunato(&format!("{yaml}php: {{ enabled: true, paths: [/] }}\n")).await;
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body.as_bytes().to_vec(),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    running.stop().await;
}

#[tokio::test]
async fn form_checks_reject_invalid_multipart_and_urlencoded_depth() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/submit",
        b"--X\r\npartial".to_vec(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = format!("root{}=ok", "%5Ba%5D".repeat(17));
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/submit",
        body.into_bytes(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    running.stop().await;
}

#[tokio::test]
async fn rejects_a_multipart_boundary_the_inspection_cannot_parse() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\n"
    ))
    .await;

    let body = "--dummy\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--dummy--\r\n";
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: kunato.test\r\nContent-Type: multipart/form-data; boundary=dummy; boundary=a b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        send_raw_request(running.addr, &request).await,
        StatusCode::BAD_REQUEST
    );

    // A multipart declaration without any boundary is just as unreadable.
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: kunato.test\r\nContent-Type: multipart/form-data\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        send_raw_request(running.addr, &request).await,
        StatusCode::BAD_REQUEST
    );

    running.stop().await;
}

#[tokio::test]
async fn accepts_a_quoted_multipart_boundary_with_a_space() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\n"
    ))
    .await;

    let body = "--a b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--a b--\r\n";
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: kunato.test\r\nContent-Type: multipart/form-data; boundary=\"a b\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        send_raw_request(running.addr, &request).await,
        StatusCode::OK
    );

    running.stop().await;
}

#[tokio::test]
async fn rejects_bodies_in_a_charset_it_cannot_inspect() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: body-marker
    action: BLOCK
    rules:
      - name: marker
        match: {{ regex: secret, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let body = "{\"q\":\"secret\"}";
    let request = format!(
        "POST /search HTTP/1.1\r\nhost: kunato.test\r\ncontent-type: application/json; charset=utf-16\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        send_raw_request(running.addr, &request).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    running.stop().await;
}

#[tokio::test]
async fn rejects_encoded_bodies_in_a_charset_it_cannot_inspect() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
categories:
  - name: body-marker
    action: BLOCK
    rules:
      - name: marker
        match: {{ regex: secret, in: [body] }}
"
    );
    let running = start_kunato(&yaml).await;

    let mut utf16 = vec![0xFF, 0xFE];
    for unit in "{\"q\":\"secret\"}".encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/search",
        gzip(&utf16),
        &[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let mut bomless = Vec::new();
    for unit in "<?xml".encode_utf16() {
        bomless.extend_from_slice(&unit.to_le_bytes());
    }
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/search",
        gzip(&bomless),
        &[
            ("content-type", "application/xml"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/search",
        gzip(&utf16),
        &[
            ("content-type", "application/json; charset=utf-8"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/search",
        b"<?xml version=\"1.0\" encoding=\"UTF-7\"?><root/>".to_vec(),
        &[("content-type", "application/xml")],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let multipart = b"--X\r\nContent-Disposition: form-data; name=\"_charset_\"\r\n\r\nutf-7\r\n--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n+ADw-root+AD4-\r\n--X--\r\n";
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/search",
        gzip(multipart),
        &[
            ("content-type", "multipart/form-data; boundary=X"),
            ("content-encoding", "gzip"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    running.stop().await;
}

#[tokio::test]
async fn rejects_utf16_response_bodies_before_response_rules() {
    let mut body = vec![0xFF, 0xFE];
    for unit in "SECRET".encode_utf16() {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    let upstream = spawn_encoded_response_upstream(
        StatusCode::OK,
        vec![(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("text/plain"),
        )],
        body,
    )
    .await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories:\n  - name: leaks\n    phase: response\n    action: BLOCK\n    rules:\n      - name: secret\n        match: {{ regex: SECRET, in: [response_body] }}\n"
    );
    let running = start_kunato(&yaml).await;

    let (status, _) = send(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    running.stop().await;
}

#[tokio::test]
async fn upload_expansion_budget_is_shared_across_parts() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  upload_expansion:\n    max_bytes: 1024\n    max_total_bytes: 1536\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;

    let first = multipart_upload("first.gz", "application/gzip", &gzip(&vec![b'a'; 1024]));
    let second = multipart_upload("second.gz", "application/gzip", &gzip(&vec![b'b'; 1024]));
    let mut body = first.strip_suffix(b"--X--\r\n").expect("closing").to_vec();
    body.extend_from_slice(&second);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        body,
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    running.stop().await;
}

#[tokio::test]
async fn upload_expansion_does_not_block_the_async_runtime() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  upload_expansion:\n    max_bytes: 1073741824\n    max_total_bytes: 1073741824\n    max_entries: 4096\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;
    let archive = zip_bomb(64, 256 * 1024);
    let body = multipart_upload("bomb.zip", "application/zip", &archive);
    let address = running.addr;
    let upload = tokio::spawn(async move {
        send_bytes(
            address,
            Method::POST,
            "/upload",
            body,
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while running
            .metrics
            .upload_inspection_active
            .load(Ordering::Relaxed)
            == 0
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("upload inspection must reach the blocking pool");

    let started = Instant::now();
    let (status, _) = tokio::time::timeout(
        Duration::from_millis(250),
        send(address, Method::GET, "/", ""),
    )
    .await
    .expect("the async runtime must stay responsive during expansion");
    assert_eq!(status, StatusCode::OK);
    assert!(started.elapsed() < Duration::from_millis(250));

    let (status, _) = upload.await.expect("upload task");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running
            .metrics
            .upload_inspection_active
            .load(Ordering::Relaxed),
        0
    );

    running.stop().await;
}

#[tokio::test]
async fn raw_upload_expansion_does_not_block_the_async_runtime() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  upload_expansion:\n    max_bytes: 1073741824\n    max_total_bytes: 1073741824\n    max_entries: 4096\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;
    let archive = zip_bomb(64, 256 * 1024);
    let address = running.addr;
    let upload = tokio::spawn(async move {
        send_bytes(
            address,
            Method::POST,
            "/upload.zip",
            archive,
            &[("content-type", "application/zip")],
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while running
            .metrics
            .upload_inspection_active
            .load(Ordering::Relaxed)
            == 0
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("raw upload inspection must reach the blocking pool");

    let started = Instant::now();
    let (status, _) = tokio::time::timeout(
        Duration::from_millis(250),
        send(address, Method::GET, "/", ""),
    )
    .await
    .expect("the async runtime must stay responsive during expansion");
    assert_eq!(status, StatusCode::OK);
    assert!(started.elapsed() < Duration::from_millis(250));

    let (status, _) = upload.await.expect("upload task");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running
            .metrics
            .upload_inspection_active
            .load(Ordering::Relaxed),
        0
    );

    running.stop().await;
}

#[tokio::test]
async fn form_checks_cover_chunked_and_lengthless_http2_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ form: {{ max_headers_per_part: 2 }} }}\ncategories: []\n")).await;
    let body = form_body_with_headers(2);
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: kunato.test\r\nContent-Type: multipart/form-data; boundary=X\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    assert_eq!(
        send_raw_request(running.addr, &request).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("h2");
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let body = OneShotBody(Some(Frame::data(Bytes::from(body))));
    let request = Request::builder()
        .method(Method::POST)
        .uri("http://kunato.test/upload")
        .header("content-type", "multipart/form-data; boundary=X")
        .body(body)
        .expect("request");
    assert!(!request.headers().contains_key("content-length"));
    let response = sender.send_request(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    response.into_body().collect().await.expect("body");
    task.abort();
    running.stop().await;
}

#[tokio::test]
async fn form_checks_cover_http3_and_websocket_handshake_bodies() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert,
        &key,
        "limits: { form: { max_headers_per_part: 2 } }\ncategories: []",
    )
    .await;
    let body = form_body_with_headers(2);
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/upload")
        .header("content-type", "multipart/form-data; boundary=X")
        .body(())
        .expect("request");
    let (status, _, _) = send_h3_request(running.addr, certificate, request, &body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    running.stop().await;
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ form: {{ max_headers_per_part: 2 }} }}\ncategories: []\n")).await;
    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/ws",
        "kunato.test",
        &[
            ("content-type", "multipart/form-data; boundary=X"),
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ],
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    running.stop().await;
}

#[tokio::test]
async fn php_profile_blocks_only_scoped_upload_progress_fields() {
    let upstream = spawn_body_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nprotection: {{ enabled: false }}\nphp: {{ enabled: true, hosts: [php.example], paths: [/php], upload_progress_names: [CUSTOM_PROGRESS] }}\ncategories: []\n"
    );
    let running = start_kunato(&yaml).await;
    let body =
        "--X\r\nContent-Disposition: form-data; name= 'CUSTOM_PROGRESS'\r\n\r\np\r\n--X--\r\n";
    for (host, path, expected) in [
        ("php.example", "/php/upload", StatusCode::FORBIDDEN),
        ("php.example", "/%70hp/upload", StatusCode::FORBIDDEN),
        ("php.example", "/other", StatusCode::OK),
        ("rails.example", "/php/upload", StatusCode::OK),
    ] {
        let (status, _) = send_h1_with_host(
            running.addr,
            Method::POST,
            path,
            host,
            &[("content-type", "multipart/form-data; boundary=X")],
            body,
        )
        .await;
        assert_eq!(status, expected, "{host}{path}");
    }
    let new_yaml = yaml.replace(
        "enabled: true, hosts:",
        "enabled: true, block_upload_progress: false, hosts:",
    );
    running
        .config
        .store(Arc::new(config::parse(&new_yaml).expect("valid reload")));
    let (status, _) = send_h1_with_host(
        running.addr,
        Method::POST,
        "/php/upload",
        "php.example",
        &[("content-type", "multipart/form-data; boundary=X")],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        running.metrics.php_request_rejected.load(Ordering::Relaxed),
        2
    );
    running.stop().await;
}

#[tokio::test]
async fn php_profile_can_disable_multipart_without_disabling_ordinary_forms() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nphp: {{ enabled: true, paths: [/], block_multipart: true }}\ncategories: []\n")).await;
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/upload",
        form_body_with_headers(0).into_bytes(),
        &[("content-type", "multipart/form-data; boundary=X")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_bytes(
        running.addr,
        Method::POST,
        "/submit",
        b"message=hello".to_vec(),
        &[("content-type", "application/x-www-form-urlencoded")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    running.stop().await;
}

#[tokio::test]
async fn php_profile_rejects_custom_session_cookies_without_response_rules() {
    let cookie = format!("CUSTOMSID={}; Path=/; HttpOnly", "a".repeat(399));
    let upstream = spawn_encoded_response_upstream(
        StatusCode::OK,
        vec![(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_str(&cookie).expect("header"),
        )],
        b"ok".to_vec(),
    )
    .await;
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nphp: {{ enabled: true, paths: [/php], session_cookies: [CUSTOMSID] }}\ncategories: []\n")).await;
    let (status, headers) = send_with_headers(running.addr, Method::GET, "/php/login", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key("set-cookie"));
    let (status, headers) = send_with_headers(running.addr, Method::GET, "/rails/login", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["set-cookie"], cookie);
    assert_eq!(
        running
            .metrics
            .php_response_rejected
            .load(Ordering::Relaxed),
        1
    );
    running.stop().await;
}

#[tokio::test]
async fn php_profile_checks_response_headers_before_waiting_for_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let upstream = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.expect("read") > 0);
        stream.write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=%00secret\r\nContent-Length: 100\r\n\r\n").await.expect("headers");
        std::future::pending::<()>().await;
    });
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nphp: {{ enabled: true, paths: [/] }}\ntimeouts: {{ upstream_response: 5s }}\ncategories:\n  - name: body\n    phase: response\n    action: BLOCK\n    rules:\n      - name: secret\n        match: {{ regex: SECRET, in: [response_body] }}\n")).await;
    let (status, headers) = tokio::time::timeout(
        Duration::from_secs(1),
        send_with_headers(running.addr, Method::GET, "/", ""),
    )
    .await
    .expect("must not wait for body");
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key("set-cookie"));
    running.stop().await;
    task.abort();
}

#[tokio::test]
async fn php2shell_bundled_response_rules_block_short_disclosure_and_keep_rails_cookies() {
    for (cookie, expected) in [
        (
            "PHPSESSID=abc%00def; Path=/".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("PHPSESSID={}", "a".repeat(400)),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("_goodify_space_session={}", "a".repeat(2000)),
            StatusCode::OK,
        ),
        ("PHPSESSID=abc123; Path=/".to_owned(), StatusCode::OK),
    ] {
        let upstream = spawn_encoded_response_upstream(
            StatusCode::OK,
            vec![(
                HeaderName::from_static("set-cookie"),
                HeaderValue::from_str(&cookie).expect("header"),
            )],
            b"ok".to_vec(),
        )
        .await;
        let mut compiled = config::parse(include_str!("../rules.example.yaml")).expect("config");
        compiled.listen = "127.0.0.1:0".parse().expect("listen");
        compiled.upstream = config::parse(&format!(
            "listen: 127.0.0.1:0\nupstream: http://{upstream}\n"
        ))
        .expect("upstream")
        .upstream;
        compiled
            .categories
            .retain(|category| category.name != "trusted-sources");
        compiled.protection.enabled = false;
        let config = Arc::new(Snapshot::new(compiled));
        let metrics = Arc::new(Metrics::new());
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            config.clone(),
            metrics.clone(),
            None,
        )
        .await
        .expect("server");
        let addr = server.local_addr().expect("address");
        let (shutdown, rx) = watch::channel(false);
        let running = Running {
            addr,
            config,
            metrics,
            shutdown,
            task: tokio::spawn(server.run(rx)),
        };
        let body = form_body_with_headers(0);
        let (status, _) = send_bytes(
            running.addr,
            Method::POST,
            "/upload",
            body.into_bytes(),
            &[("content-type", "multipart/form-data; boundary=X")],
        )
        .await;
        assert_eq!(status, expected, "{cookie}");
        running.stop().await;
    }
}

#[tokio::test]
async fn php_profile_rejects_bad_cookies_on_http2_and_http3_head_responses() {
    let upstream = spawn_encoded_response_upstream(
        StatusCode::OK,
        vec![(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("CUSTOMSID=%00secret"),
        )],
        b"origin body".to_vec(),
    )
    .await;
    let settings =
        "php: { enabled: true, paths: [/], session_cookies: [CUSTOMSID] }\ncategories: []";
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\n{settings}\n"
    ))
    .await;
    let (status, _, headers) =
        send_h2c_with_headers(running.addr, "kunato.test", None, "/login", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key("set-cookie"));
    running.stop().await;

    let dir = tempfile::tempdir().expect("tempdir");
    let (cert, key, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert, &key, settings).await;
    let (status, body, headers) =
        send_h3(running.addr, certificate, Method::HEAD, "/login", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.is_empty());
    assert!(!headers.contains_key("set-cookie"));
    running.stop().await;
}

#[tokio::test]
async fn php_profile_checks_cookies_before_establishing_a_websocket_tunnel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let upstream = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.expect("read") > 0);
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: test\r\nSet-Cookie: PHPSESSID=%00secret\r\n\r\n").await.expect("headers");
        std::future::pending::<()>().await;
    });
    let running = start_kunato(&format!("listen: 127.0.0.1:0\nupstream: http://{upstream}\nphp: {{ enabled: true, paths: [/] }}\ncategories: []\n")).await;
    let (headers, stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(headers.starts_with("HTTP/1.1 403"), "{headers}");
    assert!(!headers.to_ascii_lowercase().contains("set-cookie"));
    assert!(!headers.to_ascii_lowercase().contains("upgrade: websocket"));
    drop(stream);
    running.stop().await;
    task.abort();
}

#[tokio::test]
async fn trusted_proxy_resolves_chains_and_rewrites_forwarded_identity() {
    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip:
  trusted_proxies: [127.0.0.1, 10.0.0.0/24]
"
    );
    let running = start_kunato(&yaml).await;
    let (status, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[
            ("x-forwarded-for", "192.0.2.99, 203.0.113.7"),
            ("x-forwarded-for", "10.0.0.2"),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "203.0.113.7");
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_ignores_headers_from_untrusted_direct_peers() {
    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    for settings in ["", "client_ip: { trusted_proxies: [10.0.0.1] }\n"] {
        let yaml = format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
{settings}"
        );
        let running = start_kunato(&yaml).await;
        let (status, body) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/",
            "app.test",
            &[("x-forwarded-for", "garbage")],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "127.0.0.1");
        running.stop().await;
    }
}

#[tokio::test]
async fn trusted_proxy_invalid_headers_are_rejected_before_body_and_allow() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection: {{ enabled: false }}
categories:
  - name: allow-all
    action: ALLOW
    rules:
      - name: all
        match: {{ path: '^/' }}
"
    );
    let running = start_kunato(&yaml).await;
    for value in [
        None,
        Some("unknown"),
        Some("127.0.0.1"),
        Some("203.0.113.7, bad"),
    ] {
        let header = value
            .map(|value| format!("x-forwarded-for: {value}\r\n"))
            .unwrap_or_default();
        let raw = format!(
            "POST /login HTTP/1.1\r\nhost: app.test\r\n{header}content-length: 1000\r\n\r\n"
        );
        let status =
            tokio::time::timeout(Duration::from_secs(2), send_raw_request(running.addr, &raw))
                .await
                .expect("reject before waiting for body");
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(running.metrics.requests.load(Ordering::Relaxed), 4);
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_source_rules_apply_in_both_phases() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
categories:
  - name: request-source
    action: BLOCK
    rules:
      - name: client-a
        match: {{ source_ip: 203.0.113.7 }}
  - name: response-source
    phase: response
    action: BLOCK
    response: {{ status: 451 }}
    rules:
      - name: client-b
        match: {{ source_ip: 203.0.113.8 }}
"
    );
    let running = start_kunato(&yaml).await;
    for (ip, expected) in [
        ("203.0.113.7", StatusCode::FORBIDDEN),
        ("203.0.113.8", StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS),
        ("203.0.113.9", StatusCode::OK),
    ] {
        let (status, _) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/",
            "app.test",
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        assert_eq!(status, expected);
    }
    running.stop().await;
}

#[tokio::test]
async fn country_rules_use_the_resolved_client_address() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
categories:
  - name: geo
    action: BLOCK
    rules:
      - name: united-states
        match: {{ country: [US] }}
"
    );
    let running = start_kunato(&yaml).await;
    for (ip, expected) in [
        ("8.8.8.8", StatusCode::FORBIDDEN),
        ("133.11.0.1", StatusCode::OK),
        ("203.0.113.7", StatusCode::OK),
    ] {
        let (status, _) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/",
            "app.test",
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        assert_eq!(status, expected, "client {ip}");
    }
    running.stop().await;
}

#[tokio::test]
async fn country_policy_rejects_before_rules_and_keeps_admitted_traffic_inspected() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
geoip:
  policy: {{ only: [US], unknown: block }}
categories:
  - name: block-admitted-traffic
    action: BLOCK
    rules:
      - name: admitted-country-is-still-inspected
        match: {{ country: [US], path: ^/blocked$ }}
"
    );
    let running = start_kunato(&yaml).await;
    for (ip, path, expected) in [
        ("8.8.8.8", "/open", StatusCode::OK),
        ("8.8.8.8", "/blocked", StatusCode::FORBIDDEN),
        ("133.11.0.1", "/open", StatusCode::FORBIDDEN),
        ("133.11.0.1", "/blocked", StatusCode::FORBIDDEN),
    ] {
        let (status, body) = send_h1_with_host(
            running.addr,
            Method::GET,
            path,
            "app.test",
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        assert_eq!(status, expected, "client {ip} path {path}");
        if ip == "133.11.0.1" {
            assert_eq!(
                body, "Forbidden",
                "country policy body must not disclose the gate"
            );
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn browser_error_page_uses_the_embedded_mascot_and_image_bypasses_the_gate() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
geoip:
  policy: {{ block: [JP], unknown: allow, action: block }}
"
    );
    let running = start_kunato(&yaml).await;
    let (status, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[
            ("x-forwarded-for", "133.11.0.1"),
            ("accept", "text/html,application/xhtml+xml"),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains(">403<"), "{body}");
    assert!(body.contains("/__kunato/error.png"), "{body}");
    assert!(body.contains("Personal WAF"), "{body}");

    let (status, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/__kunato/error.png",
        "app.test",
        &[("x-forwarded-for", "133.11.0.1"), ("accept", "image/png")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("PNG"), "mascot response is not a PNG");
    assert!(
        body.len() > 100_000,
        "mascot response is too short to be the embedded image"
    );
    assert!(!body.contains("Personal WAF"));
    running.stop().await;
}

#[tokio::test]
async fn session_country_mismatch_bans_the_new_source_not_the_baseline_session() {
    let upstream = spawn_cookie_echo_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  behavior:
    enabled: true
    session:
      enabled: true
      cookies: [session_id]
      baseline_min_observations: 2
      baseline_ttl: 168h
      max_tracked: 100
    sequence:
      enabled: true
      action: BLOCK
      threshold: 2
      min_windows: 1
      min_dimensions: 1
      ban: 60s
"
    );
    let running = start_kunato(&yaml).await;
    let cookie = "session_id=opaque%2Bvalue%3D--signature";
    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[("x-forwarded-for", "133.11.0.1"), ("cookie", cookie)],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "baseline request");

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[("x-forwarded-for", "8.8.8.8"), ("cookie", cookie)],
        "",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "evidence request is not interrupted"
    );

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[("x-forwarded-for", "8.8.8.8"), ("cookie", cookie)],
        "",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "new source is banned"
    );

    let (status, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/",
        "app.test",
        &[("x-forwarded-for", "133.11.0.1"), ("cookie", cookie)],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "baseline source remains usable");
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_keeps_rate_budgets_separate_and_applies_client_allowlist() {
    let upstream = spawn_upstream(StatusCode::OK, "upstream").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  allowlist: [127.0.0.1, 203.0.113.9]
  requests_per_second: 0.000001
  burst: 1
"
    );
    let running = start_kunato(&yaml).await;
    for (ip, expected) in [
        ("203.0.113.7", StatusCode::OK),
        ("203.0.113.7", StatusCode::TOO_MANY_REQUESTS),
        ("203.0.113.8", StatusCode::OK),
        ("203.0.113.9", StatusCode::OK),
        ("203.0.113.9", StatusCode::OK),
        ("2001:db8::1", StatusCode::OK),
        ("2001:db8::2", StatusCode::TOO_MANY_REQUESTS),
        ("2001:db8:1::1", StatusCode::OK),
    ] {
        let (status, _) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/",
            "app.test",
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        assert_eq!(status, expected);
    }
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_behavior_bans_only_the_client_on_a_shared_http2_connection() {
    let upstream = spawn_upstream(StatusCode::NOT_FOUND, "missing").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  behavior:
    min_requests: 1
    enumeration: {{ action: BLOCK, not_found_ratio: 0.0, distinct_paths: 1 }}
    auth: {{ enabled: false }}
    global_auth: {{ enabled: false }}
"
    );
    let running = start_kunato(&yaml).await;
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("HTTP/2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    for (ip, expected) in [
        ("203.0.113.7", StatusCode::NOT_FOUND),
        ("203.0.113.7", StatusCode::TOO_MANY_REQUESTS),
        ("203.0.113.8", StatusCode::NOT_FOUND),
    ] {
        let request = Request::builder()
            .uri("http://app.test/missing")
            .header("x-forwarded-for", ip)
            .body(Full::new(Bytes::new()))
            .expect("request");
        let response = sender.send_request(request).await.expect("response");
        assert_eq!(response.status(), expected);
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert!(response.headers().contains_key("retry-after"));
        }
        response.into_body().collect().await.expect("body");
    }
    assert_eq!(running.metrics.behavior_blocked.load(Ordering::Relaxed), 2);
    drop(sender);
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_auth_observation_excludes_successes_and_unrelated_paths() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::OK,
        StatusCode::FOUND,
    ] {
        let upstream = spawn_upstream(status, "response").await;
        let yaml = format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  behavior:
    enumeration: {{ enabled: false }}
    auth: {{ paths: ['^/custom-login$'], min_failures: 2 }}
    global_auth: {{ min_failures: 3 }}
"
        );
        let running = start_kunato(&yaml).await;
        for (ip, path) in [
            ("203.0.113.7", "/api/users"),
            ("203.0.113.7", "/custom-login"),
            ("203.0.113.8", "/custom-login"),
            ("203.0.113.7", "/custom-login"),
        ] {
            let (actual, _) = send_h1_with_host(
                running.addr,
                Method::POST,
                path,
                "app.test",
                &[("x-forwarded-for", ip)],
                "",
            )
            .await;
            assert_eq!(actual, status);
        }
        let is_failure = matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
        assert_eq!(
            running
                .metrics
                .behavior_auth_failures
                .load(Ordering::Relaxed),
            if is_failure { 3 } else { 0 }
        );
        assert_eq!(
            running.metrics.behavior_auth_flags.load(Ordering::Relaxed),
            u64::from(is_failure)
        );
        assert_eq!(
            running
                .metrics
                .behavior_global_auth_flags
                .load(Ordering::Relaxed),
            u64::from(is_failure)
        );
        running.stop().await;
    }
}

#[tokio::test]
async fn trusted_proxy_http3_resolves_identity_and_rejects_missing_headers() {
    let upstream = spawn_header_echo_upstream("x-forwarded-for").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "client_ip: { trusted_proxies: [127.0.0.1] }",
    )
    .await;
    let request = Request::builder()
        .uri("https://localhost/")
        .header("x-forwarded-for", "2001:db8::7")
        .body(())
        .expect("request");
    let (status, body, _) = send_h3_request(running.addr, certificate.clone(), request, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "2001:db8::7");
    let (status, _, _) = send_h3(running.addr, certificate, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    running.stop().await;
}

#[tokio::test]
async fn trusted_proxy_websocket_handshake_uses_canonical_identity() {
    let upstream = spawn_upgrade_upstream().await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: cf-connecting-ip }}
categories:
  - name: blocked-client
    action: BLOCK
    rules:
      - name: source
        match: {{ source_ip: 203.0.113.8 }}
"
    );
    let running = start_kunato(&yaml).await;
    let (response, stream) = websocket_handshake_with_headers(
        running.addr,
        "/ws",
        &[("cf-connecting-ip", "203.0.113.7")],
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 101"));
    // The test upstream echoes the canonical forwarded identity in its handshake.
    assert!(
        response.contains("x-forwarded-for: 203.0.113.7"),
        "{response}"
    );
    assert!(!response.contains("cf-connecting-ip"), "{response}");
    drop(stream);
    let (response, stream) = websocket_handshake_with_headers(
        running.addr,
        "/ws",
        &[("cf-connecting-ip", "203.0.113.8")],
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"));
    drop(stream);
    let (response, stream) = websocket_handshake(running.addr, "/ws").await;
    assert!(response.starts_with("HTTP/1.1 400"));
    drop(stream);
    running.stop().await;
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len();
    let mut frame = Vec::with_capacity(9 + length);
    frame.push((length >> 16) as u8);
    frame.push((length >> 8) as u8);
    frame.push(length as u8);
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn hpack_integer(mut value: usize, prefix_bits: u8) -> Vec<u8> {
    let prefix_max = (1usize << prefix_bits) - 1;
    if value < prefix_max {
        return vec![value as u8];
    }
    let mut encoded = vec![prefix_max as u8];
    value -= prefix_max;
    while value >= 128 {
        encoded.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    encoded.push(value as u8);
    encoded
}

fn h2_get_block(authority: &str) -> Vec<u8> {
    let mut block = vec![0x82, 0x84, 0x86];
    block.push(0x01);
    block.extend_from_slice(&hpack_integer(authority.len(), 7));
    block.extend_from_slice(authority.as_bytes());
    block
}

async fn start_h2_raw(running: &Running) -> TcpStream {
    let mut stream = TcpStream::connect(running.addr)
        .await
        .expect("connect raw HTTP/2 client");
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("write HTTP/2 preface");
    stream
        .write_all(&h2_frame(4, 0, 0, &[]))
        .await
        .expect("write settings");
    stream
}

async fn read_h2_frame(stream: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0u8; 9];
    stream.read_exact(&mut header).await.ok()?;
    let length =
        (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
    if length > 1 << 20 {
        return None;
    }
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await.ok()?;
    Some((header[3], header[4], stream_id, payload))
}

async fn finish_h2_handshake(stream: &mut TcpStream) {
    loop {
        match tokio::time::timeout(Duration::from_secs(1), read_h2_frame(stream)).await {
            Ok(Some((4, 0, _, _))) => break,
            Ok(Some(_)) => continue,
            _ => panic!("the server did not send its SETTINGS frame"),
        }
    }
    stream
        .write_all(&h2_frame(4, 1, 0, &[]))
        .await
        .expect("acknowledge server settings");
}

#[tokio::test]
async fn http2_rapid_reset_keeps_normal_requests_alive() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_concurrent_streams: 100 }}\ncategories: []\n"
    ))
    .await;
    let mut raw = start_h2_raw(&running).await;
    finish_h2_handshake(&mut raw).await;
    let block = h2_get_block("app.test");
    for stream_id in (1u32..=199).step_by(2) {
        if raw
            .write_all(&h2_frame(1, 0x5, stream_id, &block))
            .await
            .is_err()
        {
            break;
        }
        if raw
            .write_all(&h2_frame(3, 0, stream_id, &[0, 0, 0, 8]))
            .await
            .is_err()
        {
            break;
        }
    }
    let (status, _) = send_h2c(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    drop(raw);
    running.stop().await;
}

#[tokio::test]
async fn http2_oversized_header_block_is_bounded() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_header_bytes: 32768, max_headers: 100 }}\ncategories: []\n"
    ))
    .await;
    let mut raw = start_h2_raw(&running).await;
    finish_h2_handshake(&mut raw).await;
    let value = vec![b'a'; 65536];
    let mut block = vec![0x00, 7];
    block.extend_from_slice(b"x-bomb");
    block.extend_from_slice(&hpack_integer(value.len(), 7));
    block.extend_from_slice(&value);
    let (first, rest) = block.split_at(16000);
    raw.write_all(&h2_frame(1, 0x1, 1, first))
        .await
        .expect("write headers");
    let chunks = rest.chunks(16000).collect::<Vec<_>>();
    for (index, chunk) in chunks.iter().enumerate() {
        let flags = if index + 1 == chunks.len() { 0x4 } else { 0 };
        if raw.write_all(&h2_frame(9, flags, 1, chunk)).await.is_err() {
            break;
        }
    }
    let mut bounded = false;
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(100), read_h2_frame(&mut raw)).await {
            Ok(Some((3, _, _, _))) | Ok(Some((7, _, _, _))) | Ok(None) => {
                bounded = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(
        bounded,
        "the server did not reject the oversized header block"
    );
    let (status, _) = send_h2c(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    drop(raw);
    running.stop().await;
}

#[tokio::test]
async fn http2_continuation_flood_is_bounded() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits: {{ max_header_bytes: 32768, max_headers: 100 }}\ncategories: []\n"
    ))
    .await;
    let mut raw = start_h2_raw(&running).await;
    finish_h2_handshake(&mut raw).await;
    raw.write_all(&h2_frame(1, 0x1, 1, &[0x00]))
        .await
        .expect("write headers");
    for index in 0..200 {
        let flags = if index == 199 { 0x4 } else { 0 };
        if raw
            .write_all(&h2_frame(9, flags, 1, &[0u8; 64]))
            .await
            .is_err()
        {
            break;
        }
    }
    let mut bounded = false;
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(100), read_h2_frame(&mut raw)).await {
            Ok(Some((3, _, _, _))) | Ok(Some((7, _, _, _))) | Ok(None) => {
                bounded = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(bounded, "the server did not bound the CONTINUATION flood");
    let (status, _) = send_h2c(running.addr, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    drop(raw);
    running.stop().await;
}

#[tokio::test]
async fn http3_malformed_streams_keep_normal_requests_alive() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "limits: { max_concurrent_streams: 100 }
categories: []",
    )
    .await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate.clone())
        .expect("trust test certificate");
    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
            .expect("QUIC client config"),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client address"))
        .expect("create client endpoint");
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(running.addr, "localhost")
        .expect("start connection")
        .await
        .expect("QUIC handshake");
    let (mut h3_connection, _send_request) =
        h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .expect("HTTP/3 handshake");
    let _connection_task = tokio::spawn(async move {
        let _ = h3_connection.wait_idle().await;
    });

    for _ in 0..32 {
        let (mut send, _recv) = connection.open_bi().await.expect("open request stream");
        send.write_all(&[0x01, 0x08])
            .await
            .expect("write truncated HEADERS frame");
        send.finish().expect("finish truncated stream");
    }

    let (status, body, _) = send_h3(running.addr, certificate, Method::GET, "/", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");
    drop(connection);
    drop(endpoint);
    running.stop().await;
}

#[tokio::test]
async fn hot_reload_under_load_keeps_serving() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("kunato.yaml");
    let config_text = |name: &str| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
protection: {{ enabled: false }}
categories:
  - name: {name}
    action: BLOCK
    rules:
      - name: union-select
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
        )
    };
    std::fs::write(&path, config_text("union-a")).expect("write initial config");
    let running = start_kunato(&config_text("union-a")).await;
    let addr = running.addr;

    let mut workers = Vec::new();
    for worker in 0..16 {
        workers.push(tokio::spawn(async move {
            let mut statuses = Vec::new();
            for index in 0..10 {
                let (status, _) = if (worker + index) % 2 == 0 {
                    send(addr, Method::GET, "/safe", "").await
                } else {
                    send(addr, Method::GET, "/?q=union%20select", "").await
                };
                statuses.push(status);
                tokio::task::yield_now().await;
            }
            statuses
        }));
    }

    for index in 0..20 {
        let name = if index % 2 == 0 { "union-a" } else { "union-b" };
        let temporary = path.with_extension("tmp");
        std::fs::write(&temporary, config_text(name)).expect("write replacement config");
        std::fs::rename(&temporary, &path).expect("replace config");
        assert!(
            kunato::config::watcher::reload(&path, &running.config, &running.metrics, false)
                .is_some(),
            "reload {index} must succeed"
        );
        tokio::task::yield_now().await;
    }

    for worker in workers {
        for status in worker.await.expect("worker") {
            assert!(
                status == StatusCode::OK || status == StatusCode::FORBIDDEN,
                "unexpected status under reload: {status}"
            );
        }
    }
    assert!(
        running.metrics.reload_success.load(Ordering::Relaxed) >= 20,
        "all reloads must be counted"
    );
    running.stop().await;
}

#[tokio::test]
async fn rules_update_under_load_keeps_serving() {
    let upstream = spawn_upstream(StatusCode::OK, "hello").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let rules_path = dir.path().join("rules.yaml");
    std::fs::write(&rules_path, "categories: []\n").expect("initial rules");
    let updated_rules = b"categories:
  - name: updated
    action: BLOCK
    rules:
      - name: block-updated
        match: { path: ^/updated$ }
";
    let rules_server = spawn_rules_server(updated_rules.to_vec()).await;
    let main_path = dir.path().join("kunato.yaml");
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
rules_file: {}
rules_update:
  enabled: true
  url: http://127.0.0.1:{port}/rules.yaml
  checksum_url: http://127.0.0.1:{port}/rules.yaml.sha256
  allow_unsigned: true
  interval: 24h
  jitter_percent: 0
  max_bytes: 1048576
protection: {{ enabled: false }}
categories: []
",
        rules_path.display(),
        port = rules_server.port()
    );
    std::fs::write(&main_path, &yaml).expect("write main config");
    let running = start_kunato(&yaml).await;
    let addr = running.addr;
    let (status, _) = send(addr, Method::GET, "/updated", "").await;
    assert_eq!(status, StatusCode::OK);

    let mut workers = Vec::new();
    for _ in 0..8 {
        workers.push(tokio::spawn(async move {
            let mut statuses = Vec::new();
            for _ in 0..10 {
                let (status, _) = send(addr, Method::GET, "/safe", "").await;
                statuses.push(status);
                tokio::task::yield_now().await;
            }
            statuses
        }));
    }

    let settings = running.config.load().rules_update.clone();
    let rules_file = running
        .config
        .load()
        .rules_file
        .clone()
        .expect("rules file");
    let state_file = kunato::rules_update::state_path(&rules_file);
    let outcome =
        kunato::rules_update::update_once(&main_path, &settings, &rules_file, &state_file)
            .await
            .expect("update rules");
    assert_eq!(outcome, kunato::rules_update::UpdateOutcome::Updated);
    assert!(
        kunato::config::watcher::reload(&main_path, &running.config, &running.metrics, false)
            .is_some()
    );

    for worker in workers {
        for status in worker.await.expect("worker") {
            assert_eq!(status, StatusCode::OK, "safe request under reload");
        }
    }
    let (status, _) = send(addr, Method::GET, "/updated", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(running.metrics.reload_success.load(Ordering::Relaxed) >= 1);
    running.stop().await;
}

#[tokio::test]
async fn tls_and_http3_negotiate_x25519mlkem768_and_reject_tls12() {
    let upstream = spawn_upstream(StatusCode::OK, "pqc-ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    // 1. Default TLS 1.3 TCP client negotiates X25519MLKEM768.
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate.clone())
        .expect("trust test certificate");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name.clone(), stream)
        .await
        .expect("TLS 1.3 PQ handshake");
    {
        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP/1.1 handshake");
    let connection_task = tokio::spawn(connection);
    let request = Request::builder()
        .uri(format!("https://localhost:{}/", running.addr.port()))
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let response = sender.send_request(request).await.expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    assert_eq!(&body[..], b"pqc-ok");
    drop(sender);
    let _ = connection_task.await;

    // 2. Classical-only TLS 1.3 client transparently falls back to X25519.
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let classical_config =
        rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
    let classical_connector = tokio_rustls::TlsConnector::from(Arc::new(classical_config));
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let tls = classical_connector
        .connect(server_name, stream)
        .await
        .expect("TLS 1.3 classical fallback handshake");
    {
        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519)
        );
    }
    drop(tls);

    // 3. Raw TLS 1.2-only ClientHello receives a fatal protocol_version alert.
    let mut raw = TcpStream::connect(running.addr).await.expect("connect raw");
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    extensions.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    raw.write_all(&record).await.expect("write tls12 hello");
    let mut reply = [0u8; 32];
    let n = raw.read(&mut reply).await.expect("read tls alert");
    assert!(
        n >= 7 && reply[0] == 0x15 && reply[5] == 0x02 && reply[6] == 70,
        "expected fatal protocol_version alert, got {:02x?}",
        &reply[..n]
    );
    drop(raw);

    // 4. HTTP/3 (QUIC with address-validation Retry) succeeds when the client
    // restricts key exchange strictly to X25519MLKEM768.
    let mut pq_only_provider = rustls::crypto::aws_lc_rs::default_provider();
    pq_only_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let mut h3_tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(pq_only_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    h3_tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls_config)
            .expect("QUIC PQ client config"),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("client addr"))
        .expect("client endpoint");
    endpoint.set_default_client_config(quic_client);
    let quic_conn = endpoint
        .connect(running.addr, "localhost")
        .expect("start QUIC PQ connect")
        .await
        .expect("QUIC PQ handshake with Retry must succeed");
    let (mut h3_conn, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn.clone()))
        .await
        .expect("H3 handshake");
    let h3_driver = tokio::spawn(async move {
        let _ = h3_conn.wait_idle().await;
    });
    let h3_request = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/")
        .body(())
        .expect("H3 request");
    let mut stream = send_req.send_request(h3_request).await.expect("send H3");
    stream.finish().await.expect("finish H3");
    let h3_response = stream.recv_response().await.expect("H3 response");
    assert_eq!(h3_response.status(), StatusCode::OK);
    drop(send_req);
    drop(quic_conn);
    drop(endpoint);
    h3_driver.abort();

    // 5. Verify TLS observability metrics recorded both key-exchange groups and
    // the rejected TLS 1.2 handshake.
    let rendered = running.metrics.render(0);
    assert!(
        rendered.contains("kunato_tls_handshakes_total{kx_group=\"x25519mlkem768\"} 1"),
        "missing PQC handshake count in:\n{rendered}"
    );
    assert!(
        rendered.contains("kunato_tls_handshakes_total{kx_group=\"x25519\"} 1"),
        "missing classical fallback handshake count in:\n{rendered}"
    );
    assert!(
        rendered.contains("kunato_tls_handshake_errors_total{reason=\"error\"} 1"),
        "missing TLS 1.2 rejection error count in:\n{rendered}"
    );

    running.stop().await;
}

#[tokio::test]
async fn static_ml_dsa_65_certificate_serves_https_and_http3_end_to_end() {
    let upstream = spawn_upstream(StatusCode::OK, "mldsa-ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ML-DSA-65 keypair");
    let cert = params.self_signed(&key_pair).expect("ML-DSA-65 cert");
    let cert_path = dir.path().join("mldsa-cert.pem");
    let key_path = dir.path().join("mldsa-key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");

    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert.der().clone())
        .expect("trust ML-DSA-65 certificate");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let tls = connector
        .connect(server_name, stream)
        .await
        .expect("end-to-end PQ TLS handshake (X25519MLKEM768 + ML-DSA-65)");
    {
        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP/1.1 handshake");
    let connection_task = tokio::spawn(connection);
    let request = Request::builder()
        .uri(format!("https://localhost:{}/", running.addr.port()))
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let response = sender.send_request(request).await.expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    assert_eq!(&body[..], b"mldsa-ok");
    drop(sender);
    let _ = connection_task.await;

    // Also verify HTTP/3 over QUIC with the same ML-DSA-65 certificate.
    let (h3_status, h3_body, _) =
        send_h3(running.addr, cert.der().clone(), Method::GET, "/", "").await;
    assert_eq!(h3_status, StatusCode::OK);
    assert_eq!(h3_body, "mldsa-ok");

    running.stop().await;
}

#[tokio::test]
async fn phase7_probing_under_fire_stealth_mode_and_detection_parity() {
    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1] }}
error_page: {{ mode: stealth }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    sequence: {{ enabled: false }}
    probing: {{ enabled: true, action: BLOCK, window: 2m, min_blocks: 4, min_rules: 2, ban: 60s }}
    under_fire: {{ enabled: true, action: BLOCK, window: 60s, min_blocks: 6, min_sources: 2, ban: 60s }}
categories:
  - name: attack
    action: BLOCK
    rules:
      - name: cmd-meta
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
      - name: sqli-union
        match: {{ regex: '(?i)union\\s+select', in: [query] }}
"
    );
    let running = start_kunato(&yaml).await;

    // 1. Global stealth mode removes Kunato brand from HTML error pages and hides /__kunato/error.png.
    let (status, html) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/exec?x=;id",
        "app.test",
        &[
            ("x-forwarded-for", "198.51.100.10"),
            ("accept", "text/html,application/xhtml+xml"),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!html.contains("Kunato"), "{html}");
    assert!(!html.contains("Personal WAF"), "{html}");
    assert!(!html.contains("/__kunato/error.png"), "{html}");

    let (img_status, img_body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/__kunato/error.png",
        "app.test",
        &[("x-forwarded-for", "198.51.100.10")],
        "",
    )
    .await;
    assert_eq!(img_status, StatusCode::OK);
    assert!(
        !img_body.contains("PNG"),
        "mascot PNG must be hidden in stealth mode"
    );

    // 2. Identical retries do NOT trigger probing.
    for _ in 0..8 {
        let (st, _) = send_h1_with_host(
            running.addr,
            Method::GET,
            "/retry?x=;id",
            "app.test",
            &[("x-forwarded-for", "198.51.100.11")],
            "",
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/clean",
        "app.test",
        &[("x-forwarded-for", "198.51.100.11")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Standalone exploit worker fuzzing 4 distinct payloads across 2 rules is banned by probing.
    for query in [
        "/fuzz?a=1;id",
        "/fuzz?a=2%20union%20select%201",
        "/fuzz?a=3;id",
        "/fuzz?a=4%20union%20select%202",
    ] {
        let (st, _) = send_h1_with_host(
            running.addr,
            Method::GET,
            query,
            "app.test",
            &[("x-forwarded-for", "198.51.100.12")],
            "",
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        running
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1
    );
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/clean",
        "app.test",
        &[("x-forwarded-for", "198.51.100.12")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // 4. Route Under-Fire: 2 distinct IPs accumulate 6 RuleBlocks on /hot -> 3rd attacking IP is
    //    banned on its VERY FIRST RuleBlock, while a 4th clean IP keeps getting 200 on /hot!
    for ip in ["198.51.100.21", "198.51.100.22"] {
        for n in 0..3 {
            let (st, _) = send_h1_with_host(
                running.addr,
                Method::GET,
                &format!("/hot?p={n};id"),
                "app.test",
                &[("x-forwarded-for", ip)],
                "",
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(
        running
            .metrics
            .behavior_under_fire_flags
            .load(Ordering::Relaxed),
        1
    );
    // Clean visitor on /hot is completely unaffected.
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/hot?p=hello",
        "app.test",
        &[("x-forwarded-for", "198.51.100.24")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // 3rd attacker hitting a single RuleBlock on /hot is immediately banned!
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/hot?p=first;id",
        "app.test",
        &[("x-forwarded-for", "198.51.100.23")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/hot?p=hello",
        "app.test",
        &[("x-forwarded-for", "198.51.100.23")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;

    // 5. Detection-mode parity: probing & under_fire observe without banning.
    let detect_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
client_ip: {{ trusted_proxies: [127.0.0.1] }}
protection:
  enabled: true
  requests_per_second: 2000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    sequence: {{ enabled: false }}
    probing: {{ enabled: true, action: BLOCK, window: 2m, min_blocks: 2, min_rules: 1, ban: 60s }}
    under_fire: {{ enabled: true, action: BLOCK, window: 60s, min_blocks: 2, min_sources: 2, ban: 60s }}
categories:
  - name: attack
    action: BLOCK
    rules:
      - name: cmd-meta
        match: {{ regex: '(?i);\\s*id\\b', in: [query] }}
"
    );
    let detect = start_kunato(&detect_yaml).await;
    for (ip, q) in [
        ("198.51.100.31", "/det?a=1;id"),
        ("198.51.100.31", "/det?a=2;id"),
        ("198.51.100.32", "/det?a=3;id"),
    ] {
        let (st, _) = send_h1_with_host(
            detect.addr,
            Method::GET,
            q,
            "app.test",
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        // In detection mode, BLOCK rules are observed without rejecting or banning.
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(
        detect
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        detect
            .metrics
            .behavior_under_fire_flags
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(detect.metrics.behavior_blocked.load(Ordering::Relaxed), 0);
    assert_eq!(detect.metrics.banned.load(Ordering::Relaxed), 0);
    detect.stop().await;

    // 6. HTTP/3 parity: global stealth mode strips Kunato brand and hides /__kunato/error.png.
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let h3_running = start_http3_kunato(
        upstream,
        &cert_path,
        &key_path,
        "error_page: { mode: stealth }
categories:
  - name: attack
    action: BLOCK
    rules:
      - name: cmd-meta
        match: { regex: '(?i);\\s*id\\b', in: [query] }",
    )
    .await;
    let (h3_img_status, h3_img_body, _) = send_h3(
        h3_running.addr,
        certificate.clone(),
        Method::GET,
        "/__kunato/error.png",
        "",
    )
    .await;
    assert_eq!(h3_img_status, StatusCode::OK);
    assert!(
        !h3_img_body.contains("PNG"),
        "HTTP/3 stealth mode must hide /__kunato/error.png"
    );
    let (h3_blk_status, h3_blk_body, _) =
        send_h3(h3_running.addr, certificate, Method::GET, "/exec?x=;id", "").await;
    assert_eq!(h3_blk_status, StatusCode::FORBIDDEN);
    assert!(!h3_blk_body.contains("Kunato"));
    h3_running.stop().await;
}

#[tokio::test]
async fn range_partial_responses_and_truncated_gzip_prefixes_are_enforced() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");

    // Stored-level gzip payload slightly larger than max_response_body_bytes (1024),
    // with the leak marker near the beginning of the decoded payload.
    let mut long_plain = b"SECRET_LEAK_TOKEN_999\n".to_vec();
    for i in 0..1000u32 {
        long_plain.push(((i.wrapping_mul(73) ^ (i >> 3)) & 0x7f) as u8 | 0x20);
    }
    let mut gz_long = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut gz_long, Compression::none());
        enc.write_all(&long_plain).expect("write");
        enc.finish().expect("finish");
    }
    assert!(gz_long.len() > 1024, "encoded len={}", gz_long.len());
    let gz_long = Arc::new(gz_long);

    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let gz_long = Arc::clone(&gz_long);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let gz_long = Arc::clone(&gz_long);
                    async move {
                        let path = request.uri().path();
                        let has_range = request.headers().contains_key(http::header::RANGE);
                        let resp = match path {
                            "/text-leak" => {
                                if has_range {
                                    Response::builder()
                                        .status(StatusCode::PARTIAL_CONTENT)
                                        .header(http::header::CONTENT_TYPE, "text/plain")
                                        .header(http::header::CONTENT_RANGE, "bytes 0-5/20")
                                        .body(Full::new(Bytes::from_static(b"SECRET")))
                                        .unwrap()
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::from_static(
                                            b"SECRET_LEAK_TOKEN_999",
                                        )))
                                        .unwrap()
                                }
                            }
                            "/header-200" => {
                                let status = if has_range {
                                    StatusCode::PARTIAL_CONTENT
                                } else {
                                    StatusCode::OK
                                };
                                let mut builder = Response::builder()
                                    .status(status)
                                    .header(http::header::CONTENT_TYPE, "video/mp4")
                                    .header("x-sensitive", "1");
                                if has_range {
                                    builder =
                                        builder.header(http::header::CONTENT_RANGE, "bytes 0-3/4");
                                }
                                builder
                                    .body(Full::new(Bytes::from_static(b"mp4!")))
                                    .unwrap()
                            }
                            "/video-ok" => Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(http::header::CONTENT_TYPE, "video/mp4")
                                .header(http::header::CONTENT_RANGE, "bytes 0-3/4")
                                .body(Full::new(Bytes::from_static(b"mp4!")))
                                .unwrap(),
                            "/video-gzip" => Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(http::header::CONTENT_TYPE, "video/mp4")
                                .header(http::header::CONTENT_ENCODING, "gzip")
                                .header(http::header::CONTENT_RANGE, "bytes 10-20/100")
                                .body(Full::new(Bytes::from_static(b"not-a-gzip-head")))
                                .unwrap(),
                            "/gzip-truncated" => Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, "text/plain")
                                .header(http::header::CONTENT_ENCODING, "gzip")
                                .body(Full::new(Bytes::from((*gz_long).clone())))
                                .unwrap(),
                            _ => Response::new(Full::new(Bytes::from_static(b"ok"))),
                        };
                        Ok::<_, Infallible>(resp)
                    }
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
limits:
  max_response_body_bytes: 1024
categories:
  - name: response-guards
    phase: response
    action: BLOCK
    rules:
      - name: leak-token
        match: {{ regex: 'SECRET_LEAK_TOKEN_999', in: [response_body] }}
      - name: sensitive-200-header
        match:
          status: 200
          response_headers:
            x-sensitive: '^1$'
"
    );
    let running = start_kunato(&yaml).await;

    // C32: non-media 206 partial response must fail closed (502) when response_body rules exist.
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/text-leak",
        "app.test",
        &[("range", "bytes=0-5")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    // C32 Option B: uncompressed video/mp4 206 stays allowed when no rule blocks it.
    let (st, body) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/video-ok",
        "app.test",
        &[("range", "bytes=0-3")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, "mp4!");

    // C32: compressed 206 partial response (even with media Content-Type) must fail closed (502).
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/video-gzip",
        "app.test",
        &[("range", "bytes=10-20")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    // C33: status: 200 response rule must still match 206 partial response (even on media).
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/header-200",
        "app.test",
        &[("range", "bytes=0-3")],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // C44: valid gzip response cut at max_response_body_bytes must still inspect its decoded prefix.
    let (st, _) = send_h1_with_host(
        running.addr,
        Method::GET,
        "/gzip-truncated",
        "app.test",
        &[],
        "",
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn http3_repeated_headless_streams_close_connection() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let running = start_http3_kunato(upstream, &cert_path, &key_path, "categories: []").await;

    let (endpoint, connection) = connect_raw_quic(
        running.addr,
        certificate,
        "127.0.0.7:0".parse().expect("client source"),
        None,
    )
    .await
    .expect("client connection");

    // Open client-initiated HTTP/3 request streams and immediately finish
    // them with zero bytes (no HEADERS frame). After the per-connection cap,
    // the server must tear down the QUIC connection instead of leaking streams.
    for _ in 0..12 {
        match connection.open_bi().await {
            Ok((mut send, _recv)) => {
                let _ = send.finish();
            }
            Err(_) => break,
        }
    }

    let closed = tokio::time::timeout(Duration::from_secs(2), connection.closed()).await;
    assert!(
        closed.is_ok(),
        "QUIC connection with repeated headless streams must be closed promptly"
    );

    drop(endpoint);
    running.stop().await;
}

#[tokio::test]
async fn http3_local_decoy_stalled_post_times_out_cleanly_without_panic() {
    let upstream = spawn_upstream(StatusCode::OK, "origin").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&dir);
    let extra = r#"
host: localhost
timeouts:
  body_read: 300ms
decoys:
  enabled: true
  sites:
    - name: main
      origin: https://localhost
      sink: /ab/list
      presets: [dotenv]
categories: []
"#;
    let running = start_http3_kunato(upstream, &cert_path, &key_path, extra).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/ab/mcp")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(())
        .expect("build request");
    let (status, _, _) = send_h3_request_inner(
        running.addr,
        certificate,
        request,
        "",
        false, // withhold body bytes until body_read expires
    )
    .await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);

    running.stop().await;
}

#[tokio::test]
async fn http1_streaming_response_enforces_response_body_timeout() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                if tokio::io::AsyncWriteExt::write_all(&mut stream, head)
                    .await
                    .is_err()
                {
                    return;
                }
                for _ in 0..20 {
                    if tokio::io::AsyncWriteExt::write_all(&mut stream, b"1\r\nx\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"0\r\n\r\n").await;
            });
        }
    });

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
timeouts:
  response_body: 400ms
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let started = std::time::Instant::now();
    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/drip")
        .header(http::header::HOST, "app.test")
        .body(Full::new(Bytes::new()))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response head");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_result = resp.into_body().collect().await;
    let elapsed = started.elapsed();
    assert!(
        body_result.is_err(),
        "dripping HTTP/1.1 response must abort at timeouts.response_body (took {elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "dripping response outlived response_body deadline: {elapsed:?}"
    );

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn http2_stalled_stream_closes_even_while_control_stream_ticks() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream = upstream_listener.local_addr().expect("upstream address");
    let big_body = Bytes::from(vec![b'B'; 256 * 1024]);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let big_body = big_body.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let big_body = big_body.clone();
                    async move {
                        if request.uri().path() == "/big" {
                            Ok::<_, Infallible>(Response::new(Full::new(big_body)))
                        } else {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }
                    }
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
timeouts:
  connection_idle: 500ms
  response_body: 10s
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let stream = TcpStream::connect(running.addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1024)
        .initial_connection_window_size(65_535)
        .handshake(TokioIo::new(stream))
        .await
        .expect("h2 handshake");
    let conn_handle = tokio::spawn(conn);

    // Start one large stream and never drain its body (flow-control stalled).
    let big_req = Request::builder()
        .method(Method::GET)
        .uri("http://app.test/big")
        .body(Full::new(Bytes::new()))
        .expect("big req");
    let _stalled_resp = sender.send_request(big_req).await.expect("big head");

    // Keep sending tiny /ping requests every 150ms so aggregate connection
    // activity stays alive while `/big` stalls past `connection_idle` (500ms).
    let started = std::time::Instant::now();
    let mut closed = false;
    while started.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if conn_handle.is_finished() {
            closed = true;
            break;
        }
        let ping_req = Request::builder()
            .method(Method::GET)
            .uri("http://app.test/ping")
            .body(Full::new(Bytes::new()))
            .expect("ping req");
        match sender.send_request(ping_req).await {
            Ok(resp) => {
                let _ = resp.into_body().collect().await;
            }
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    assert!(
        closed,
        "HTTP/2 connection with a flow-control-stalled stream must close even when another stream ticks"
    );

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn jwt_default_guards_block_array_claims_and_algorithm_confusion() {
    use aws_lc_rs::hmac;

    fn b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let mut buf = 0u32;
            for (idx, &byte) in chunk.iter().enumerate() {
                buf |= u32::from(byte) << (16 - idx * 8);
            }
            for idx in 0..4 {
                if idx <= chunk.len() {
                    out.push(TABLE[((buf >> (18 - idx * 6)) & 0x3f) as usize] as char);
                }
            }
        }
        out
    }

    fn sign_hs256(payload_json: &str, secret: &[u8]) -> String {
        let header = b64url(br#"{"typ":"JWT","alg":"HS256"}"#);
        let payload = b64url(payload_json.as_bytes());
        let signing = format!("{header}.{payload}");
        let mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret),
            signing.as_bytes(),
        );
        format!("{signing}.{}", b64url(mac.as_ref()))
    }

    let pem_pub = concat!(
        "-----BEGIN RSA PUBLIC KEY-----\n",
        "MIGJAoGBAL+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/\n",
        "v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/\n",
        "v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/\n",
        "v7+/v7+/AgMBAAE=\n",
        "-----END RSA PUBLIC KEY-----\n",
    );
    let legit_rs256 = format!(
        "{}.{}.c2lnbmF0dXJl",
        b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
        b64url(br#"{"data":{"id":100,"email":"alice@example.com","role":"customer"},"bid":1}"#)
    );
    let login_json = format!(r#"{{"authentication":{{"token":"{legit_rs256}"}}}}"#);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind jwt upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let pem_for_srv = pem_pub.to_owned();
    let login_for_srv = login_json.clone();
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let pem = pem_for_srv.clone();
            let login = login_for_srv.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let pem = pem.clone();
                    let login = login.clone();
                    async move {
                        let resp = match req.uri().path() {
                            // Matches OWASP Juice Shop's `.pub` static Content-Type.
                            "/encryptionkeys/jwt.pub" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/x-mspublisher")
                                .header("content-length", pem.len().to_string())
                                .body(Full::new(Bytes::from(pem)))
                                .expect("pub response"),
                            "/rest/user/login" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("content-length", login.len().to_string())
                                .body(Full::new(Bytes::from(login)))
                                .expect("login response"),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("content-length", "15")
                                .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
                                .expect("api response"),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // Test both without response rules (`categories: []`) and with a response
    // body rule enabled, using default `limits.jwt` (no explicit `allowed_algorithms`).
    for extra_categories in [
        "categories: []\n",
        "categories:\n  - name: resp\n    phase: response\n    action: LOG\n    rules:\n      - name: noop\n        match: { regex: 'NEVER_MATCH_TOKEN', in: [response_body] }\n",
    ] {
        let running = start_kunato(&format!(
            "listen: 127.0.0.1:0\nupstream: http://{upstream}\n{extra_categories}"
        ))
        .await;

        // 1. Public key delivery itself stays allowed and seeds the HMAC confusion cache.
        let (status, body) = send(running.addr, Method::GET, "/encryptionkeys/jwt.pub", "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("BEGIN RSA PUBLIC KEY"));

        // 2. Forged HS256 signed with the origin's public key is blocked immediately,
        // even before any user logs in.
        let forged_with_pub = sign_hs256(r#"{"data":{"id":1,"role":"admin"}}"#, pem_pub.as_bytes());
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Users",
            Vec::new(),
            &[("authorization", &format!("Bearer {forged_with_pub}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "public-key HMAC forgery must be blocked ({extra_categories})"
        );

        // 3. Array-typed `data.id` (Sequelize IN(...) gadget) and NoSQL `$ne` object
        // claims are blocked even on RS256 tokens.
        let array_id_jwt = format!(
            "{}.{}.c2ln",
            b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
            b64url(br#"{"data":{"id":[1,2,3,4,5],"role":"customer"},"bid":1}"#)
        );
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Addresss",
            Vec::new(),
            &[("authorization", &format!("Bearer {array_id_jwt}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "array data.id must be blocked"
        );

        let nosql_id_jwt = format!(
            "{}.{}.c2ln",
            b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
            b64url(br#"{"data":{"id":{"$ne":null},"role":"customer"}}"#)
        );
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Cards",
            Vec::new(),
            &[("authorization", &format!("Bearer {nosql_id_jwt}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "NoSQL object id must be blocked"
        );

        // 4. Legitimate login issues an RS256 JWT; subsequent HS256 downgrade signed
        // with any unknown secret is also blocked for this asymmetric origin.
        let (status, _) = send(running.addr, Method::POST, "/rest/user/login", "{}").await;
        assert_eq!(status, StatusCode::OK);

        let downgrade_hs = sign_hs256(r#"{"data":{"id":1,"role":"admin"}}"#, b"offline-secret");
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Users",
            Vec::new(),
            &[("authorization", &format!("Bearer {downgrade_hs}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "HS256 downgrade on RS256-issuing origin must be blocked"
        );

        // 5. Oversized 6 KB `kid` header padding on a forged HS256 token (ARTEX
        // Finding #5) must fail closed under default guards too.
        let padded_hdr = b64url(
            format!(
                r#"{{"kid":"{}","alg":"HS256","typ":"JWT"}}"#,
                "A".repeat(6000)
            )
            .as_bytes(),
        );
        let padded_pay = b64url(br#"{"data":{"id":1,"role":"admin"}}"#);
        let padded_signing = format!("{padded_hdr}.{padded_pay}");
        let padded_mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, pem_pub.as_bytes()),
            padded_signing.as_bytes(),
        );
        let forged_6kb_kid = format!("{padded_signing}.{}", b64url(padded_mac.as_ref()));
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Users",
            Vec::new(),
            &[("authorization", &format!("Bearer {forged_6kb_kid}"))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "6KB kid padded HS256 forgery must fail closed under default policy"
        );

        // 6. Legitimate RS256 token with scalar identity claims continues to pass.
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/api/Addresss",
            Vec::new(),
            &[("authorization", &format!("Bearer {legit_rs256}"))],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "legitimate RS256 token must pass");

        running.stop().await;
    }

    upstream_task.abort();
}

#[tokio::test]
async fn jwt_policy_rejections_feed_behavioral_probing_and_under_fire() {
    fn b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let mut buf = 0u32;
            for (idx, &byte) in chunk.iter().enumerate() {
                buf |= u32::from(byte) << (16 - idx * 8);
            }
            for idx in 0..4 {
                if idx <= chunk.len() {
                    out.push(TABLE[((buf >> (18 - idx * 6)) & 0x3f) as usize] as char);
                }
            }
        }
        out
    }

    let upstream = spawn_upstream(StatusCode::OK, "ok").await;
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: BLOCK
      window: 60s
      min_blocks: 3
      min_rules: 2
      ban: 2m
    under_fire:
      enabled: true
      action: BLOCK
      window: 5m
      min_blocks: 4
      min_sources: 2
      ban: 2m
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    let array_jwt = format!(
        "{}.{}.c2ln",
        b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
        b64url(br#"{"data":{"id":[1,2]}}"#)
    );
    let nosql_jwt = format!(
        "{}.{}.c2ln",
        b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
        b64url(br#"{"data":{"id":{"$ne":null}}}"#)
    );
    let padded_jwt = format!(
        "{}.{}.c2ln",
        b64url(format!(r#"{{"kid":"{}","alg":"HS256"}}"#, "A".repeat(5000)).as_bytes()),
        b64url(br#"{"data":{"id":1}}"#)
    );

    // Three distinct forged JWT probes from IP1 on the same GET route trigger probing ban.
    for jwt in [&array_jwt, &nosql_jwt, &padded_jwt] {
        let (status, _) = send_bytes(
            running.addr,
            Method::GET,
            "/rest/user/whoami",
            Vec::new(),
            &[
                ("x-real-ip", "203.0.113.10"),
                ("authorization", &format!("Bearer {jwt}")),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        running
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1,
        "distinct forged JWT probes on the same GET endpoint must trip probing"
    );
    let (banned_status, _) = send_bytes(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(banned_status, StatusCode::TOO_MANY_REQUESTS);

    // A 4th forged JWT from a second rotated IP triggers route under-fire immediately.
    let (status, _) = send_bytes(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[
            ("x-real-ip", "203.0.113.11"),
            ("authorization", &format!("Bearer {padded_jwt}")),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        running
            .metrics
            .behavior_under_fire_flags
            .load(Ordering::Relaxed),
        1,
        "cross-IP forged JWT probing on the same route must trigger under_fire"
    );
    let (rotated_banned, _) = send_bytes(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[("x-real-ip", "203.0.113.11")],
    )
    .await;
    assert_eq!(rotated_banned, StatusCode::TOO_MANY_REQUESTS);

    running.stop().await;
}

#[tokio::test]
async fn response_dlp_blocks_unmasked_credit_cards_and_preserves_masked_and_ids() {
    fn luhn_card(prefix: &str, seed: u64) -> String {
        let mut digits: Vec<u8> = prefix.bytes().map(|b| b - b'0').collect();
        let mut state = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        while digits.len() < 15 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            digits.push(((state >> 33) % 10) as u8);
        }
        for check in 0..10u8 {
            digits.push(check);
            let mut sum = 0u32;
            let mut dbl = false;
            for &d in digits.iter().rev() {
                let mut v = u32::from(d);
                if dbl {
                    v *= 2;
                    if v > 9 {
                        v -= 9;
                    }
                }
                sum += v;
                dbl = !dbl;
            }
            if sum.is_multiple_of(10) {
                return digits.into_iter().map(|d| (b'0' + d) as char).collect();
            }
            digits.pop();
        }
        unreachable!()
    }

    let mut bulk_rows = Vec::new();
    for idx in 1..=12u64 {
        let pan = luhn_card("424242", idx);
        bulk_rows.push(format!(
            r#"{{"description":"{pan}","ts":{}}}"#,
            1_798_543_520_000u64 + idx
        ));
    }
    let bulk_json = format!(r#"{{"data":[{}]}}"#, bulk_rows.join(","));

    let mut id_rows = Vec::new();
    for idx in 0..100u64 {
        id_rows.push(format!(
            r#"{{"traceId":"{}"}}"#,
            4_000_001_000_000_000u64 + idx
        ));
    }
    let ids_json = format!(r#"{{"items":[{}]}}"#, id_rows.join(","));
    let gzipped_leak = gzip(br#"{"card_number":"4000-0013-0951-4313","exp":"12/2095"}"#);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dlp upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let bulk = bulk_json.clone();
            let ids = ids_json.clone();
            let gz = gzipped_leak.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let bulk = bulk.clone();
                    let ids = ids.clone();
                    let gz = gz.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/api/card-leak" | "/docs/test-cards" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"data":[{"UserId":1,"cardNum":4242424242424242}]}"#,
                                )))
                                .expect("leak response"),
                            "/api/bulk-leak" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(bulk)))
                                .expect("bulk response"),
                            "/api/gzip-leak" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("content-encoding", "gzip")
                                .body(Full::new(Bytes::from(gz)))
                                .expect("gzip response"),
                            "/api/masked-cards" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"data":[{"UserId":4,"cardNum":"************2754"}]}"#,
                                )))
                                .expect("masked response"),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(ids)))
                                .expect("ids response"),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // 1. Default config (`mode: block` by default, even with `categories: []`).
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;

    let (status, body) = send(running.addr, Method::GET, "/api/card-leak", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!body.contains("4242424242424242"));

    let (status, body) = send(running.addr, Method::GET, "/api/bulk-leak", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!body.contains("424242"));

    let (status, _) = send(running.addr, Method::GET, "/api/gzip-leak", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = send(running.addr, Method::GET, "/api/masked-cards", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("************2754"));

    let (status, _) = send(running.addr, Method::GET, "/api/trace-ids", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 3);
    running.stop().await;

    // 2. Explicit `exclude_paths` permits the exact docs route while still blocking traversal.
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  response_dlp:\n    credit_card:\n      exclude_paths: ['^/docs/test-cards$']\ncategories: []\n"
    ))
    .await;
    let (status, _) = send(running.addr, Method::GET, "/docs/test-cards", "").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(running.addr, Method::GET, "/api/card-leak", "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    running.stop().await;

    // 3. `mode: log` and global `mode: detection` forward while recording telemetry.
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  response_dlp:\n    credit_card:\n      mode: log\ncategories: []\n"
    ))
    .await;
    let (status, _) = send(running.addr, Method::GET, "/api/card-leak", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.response_logged.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    running.stop().await;

    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nmode: detection\ncategories: []\n"
    ))
    .await;
    let (status, _) = send(running.addr, Method::GET, "/api/card-leak", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.response_detected.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    running.stop().await;

    // 4. `mode: off` disables inspection.
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\nlimits:\n  response_dlp:\n    credit_card:\n      mode: off\ncategories: []\n"
    ))
    .await;
    let (status, _) = send(running.addr, Method::GET, "/api/card-leak", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    running.stop().await;

    upstream_task.abort();
}

struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(chunk)) => {
                std::task::Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[tokio::test]
async fn spa_streaming_sse_rsc_static_partial_pdf_and_header_sanitization() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind spa upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let resp: Response<kunato::proxy::ProxyBody> = match path.as_str() {
                        "/events" => {
                            let (tx, rx) = tokio::sync::mpsc::channel(4);
                            tokio::spawn(async move {
                                let _ = tx.send(Bytes::from_static(b"data: first\n\n")).await;
                                tokio::time::sleep(Duration::from_millis(450)).await;
                                let _ = tx.send(Bytes::from_static(b"data: second\n\n")).await;
                            });
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream; charset=utf-8")
                                .body(ChannelBody { rx }.map_err(|never| match never {}).boxed())
                                .unwrap()
                        }
                        "/rsc" => {
                            let (tx, rx) = tokio::sync::mpsc::channel(4);
                            tokio::spawn(async move {
                                let _ = tx.send(Bytes::from_static(b"0:{\"chunk\":1}\n")).await;
                                tokio::time::sleep(Duration::from_millis(150)).await;
                                let _ = tx.send(Bytes::from_static(b"1:{\"chunk\":2}\n")).await;
                            });
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/x-component; charset=utf-8")
                                .body(ChannelBody { rx }.map_err(|never| match never {}).boxed())
                                .unwrap()
                        }
                        "/_next/static/chunks/app.js" => {
                            let body =
                                format!("console.log('SECRET_MARKER');\n{}", "a".repeat(4096));
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/javascript; charset=utf-8")
                                .body(Full::new(Bytes::from(body)).boxed())
                                .unwrap()
                        }
                        "/api/secret" => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(
                                Full::new(Bytes::from_static(br#"{"leak":"SECRET_MARKER"}"#))
                                    .boxed(),
                            )
                            .unwrap(),
                        "/docs/manual.pdf" => Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("content-type", "application/pdf")
                            .header("content-range", "bytes 0-15/32")
                            .body(Full::new(Bytes::from_static(b"%PDF-1.7\n1 0 obj")).boxed())
                            .unwrap(),
                        "/echo-headers" => {
                            let has_mw = req.headers().contains_key("x-middleware-subrequest");
                            let has_matched = req.headers().contains_key("x-matched-path");
                            let has_invoke = req.headers().contains_key("x-invoke-path");
                            let has_rsc = req.headers().contains_key("rsc");
                            let out = format!(
                                "mw={has_mw},matched={has_matched},invoke={has_invoke},rsc={has_rsc}"
                            );
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(out)).boxed())
                                .unwrap()
                        }
                        _ => Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ok")).boxed())
                            .unwrap(),
                    };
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
timeouts: {{ response_body: 300ms, connection_idle: 5s, shutdown_grace: 500ms }}
limits: {{ max_response_body_bytes: 2048 }}
categories:
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: secret-marker
        match: {{ regex: 'SECRET_MARKER', in: [response_body] }}
"
    );
    let running = start_kunato(&yaml).await;

    // 1. SSE streams immediately without buffering and survives past `timeouts.response_body` (300ms).
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let sse_started = Instant::now();
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/events", running.addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let sse_resp = client.request(sse_req).await.expect("sse response");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    let first_frame = sse_body
        .frame()
        .await
        .expect("first sse frame")
        .expect("ok")
        .into_data()
        .expect("data");
    assert_eq!(&first_frame[..], b"data: first\n\n");
    assert!(
        sse_started.elapsed() < Duration::from_millis(250),
        "first SSE frame must stream immediately without buffering: {:?}",
        sse_started.elapsed()
    );
    let second_frame = sse_body
        .frame()
        .await
        .expect("second sse frame after response_body timeout")
        .expect("ok")
        .into_data()
        .expect("data");
    assert_eq!(&second_frame[..], b"data: second\n\n");

    // 2. RSC Flight (`text/x-component`) flushes its first chunk immediately without buffering.
    let rsc_started = Instant::now();
    let rsc_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/rsc", running.addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let rsc_resp = client.request(rsc_req).await.expect("rsc response");
    assert_eq!(rsc_resp.status(), StatusCode::OK);
    let mut rsc_body = rsc_resp.into_body();
    let first_rsc = rsc_body
        .frame()
        .await
        .expect("first rsc frame")
        .expect("ok")
        .into_data()
        .expect("data");
    assert_eq!(&first_rsc[..], b"0:{\"chunk\":1}\n");
    assert!(
        rsc_started.elapsed() < Duration::from_millis(120),
        "first RSC chunk must flush before stream ends: {:?}",
        rsc_started.elapsed()
    );
    let second_rsc = rsc_body
        .frame()
        .await
        .expect("second rsc frame")
        .expect("ok")
        .into_data()
        .expect("data");
    assert_eq!(&second_rsc[..], b"1:{\"chunk\":2}\n");

    // 3. Static JS chunk skips response body buffering/rules while API JSON is still inspected and blocked.
    let (js_status, js_body) =
        send(running.addr, Method::GET, "/_next/static/chunks/app.js", "").await;
    assert_eq!(js_status, StatusCode::OK);
    assert!(js_body.len() > 4096);

    let (api_status, _) = send(running.addr, Method::GET, "/api/secret", "").await;
    assert_eq!(api_status, StatusCode::FORBIDDEN);

    // 4. `206 Partial Content` for uncompressed PDF passes even with response_body rules active.
    let (pdf_status, pdf_body) = send(running.addr, Method::GET, "/docs/manual.pdf", "").await;
    assert_eq!(pdf_status, StatusCode::PARTIAL_CONTENT);
    assert!(pdf_body.starts_with("%PDF-1.7"));

    // 5. Internal meta-framework routing headers are stripped before upstream while `RSC: 1` passes.
    let (hdr_status, hdr_body) = send_bytes(
        running.addr,
        Method::GET,
        "/echo-headers",
        Vec::new(),
        &[
            ("x-middleware-subrequest", "middleware"),
            ("x-matched-path", "/api/admin"),
            ("x-invoke-path", "/admin"),
            ("rsc", "1"),
        ],
    )
    .await;
    assert_eq!(hdr_status, StatusCode::OK);
    assert_eq!(hdr_body, b"mw=false,matched=false,invoke=false,rsc=true");

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn trusted_proxy_peer_is_exempt_from_per_ip_connection_cap_while_untrusted_is_capped() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // Trusted proxy on 127.0.0.1 with max_connections_per_ip: 1 and max_connections: 4.
    let trusted_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection: {{ max_connections: 4, max_connections_per_ip: 1, requests_per_second: 100, burst: 100 }}
categories: []
"
    );
    let trusted = start_kunato(&trusted_yaml).await;
    let addr = trusted.addr;
    let (r1, r2) = tokio::join!(
        send_bytes(
            addr,
            Method::GET,
            "/a",
            Vec::new(),
            &[("x-real-ip", "203.0.113.10")]
        ),
        send_bytes(
            addr,
            Method::GET,
            "/b",
            Vec::new(),
            &[("x-real-ip", "203.0.113.11")]
        ),
    );
    assert_eq!(r1.0, StatusCode::OK);
    assert_eq!(r2.0, StatusCode::OK);
    trusted.stop().await;

    // Untrusted direct peer on 127.0.0.1 with the same cap rejects the 2nd concurrent connection.
    let untrusted_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
protection: {{ max_connections: 4, max_connections_per_ip: 1, requests_per_second: 100, burst: 100 }}
categories: []
"
    );
    let untrusted = start_kunato(&untrusted_yaml).await;
    let mut s1 = TcpStream::connect(untrusted.addr).await.expect("conn 1");
    s1.write_all(b"GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write 1");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut s2 = TcpStream::connect(untrusted.addr).await.expect("conn 2");
    let _ = s2
        .write_all(b"GET /b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut buf2 = Vec::new();
    let _ = s2.read_to_end(&mut buf2).await;
    let resp2 = String::from_utf8_lossy(&buf2);
    assert!(
        resp2.is_empty() || resp2.starts_with("HTTP/1.1 503"),
        "untrusted 2nd connection must be rejected by max_connections_per_ip, got: {resp2:?}"
    );
    let mut buf1 = Vec::new();
    s1.read_to_end(&mut buf1).await.expect("read 1");
    assert!(String::from_utf8_lossy(&buf1).starts_with("HTTP/1.1 200"));
    untrusted.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn spa_soft_404_enumeration_bans_while_framework_prefetches_do_not_trigger_scraping() {
    const SPA_SHELL: &str = "<!DOCTYPE html><html><head><title>App</title></head><body><div id=\"root\"></div><script type=\"module\" src=\"/assets/index.js\"></script></body></html>";

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind spa shell upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path();
                    if path.starts_with("/_next/data/") || path.ends_with("/__data.json") {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"type":"data","nodes":[]}"#,
                                )))
                                .unwrap(),
                        );
                    }
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(SPA_SHELL.as_bytes())))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // Notice `categories: []` and `limits.response_dlp.{credit_card,email}.mode: off` so the fast
    // streaming non-response-rule path exercises `OriginHtmlObserveBody` end-to-end.
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp: {{ credit_card: {{ mode: off }}, email: {{ mode: off }} }}
protection:
  enabled: true
  requests_per_second: 100
  burst: 100
  behavior:
    enabled: true
    window: 60s
    min_requests: 4
    scraping: {{ enabled: true, action: BLOCK, min_requests: 4, distinct_paths: 4 }}
    enumeration: {{ enabled: true, action: BLOCK, not_found_ratio: 0.5, distinct_paths: 4, detect_spa_soft_404: true }}
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    // 1. Visit `/` once to learn the root SPA shell signature.
    let (st, _) = send_bytes(
        running.addr,
        Method::GET,
        "/",
        Vec::new(),
        &[("x-real-ip", "198.51.100.1")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Normal user triggers 8 distinct Next.js prefetches + SvelteKit __data.json loads: never banned.
    for i in 0..8 {
        let path = if i % 2 == 0 {
            format!("/_next/data/build1/p{i}.json")
        } else {
            format!("/page{i}/__data.json")
        };
        let (st, _) = send_bytes(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("x-real-ip", "198.51.100.2"), ("next-router-prefetch", "1")],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "prefetch {path} must not trigger scraping"
        );
    }

    // 3. Fuzzing distinct nonexistent routes that return the identical root SPA shell triggers soft-404 ban.
    let mut banned = false;
    for i in 0..8 {
        let (st, _) = send_bytes(
            running.addr,
            Method::GET,
            &format!("/probe-missing-{i}"),
            Vec::new(),
            &[("x-real-ip", "198.51.100.9")],
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            banned = true;
            break;
        }
    }
    assert!(
        banned,
        "repeated SPA 200 text/html soft-404 fallback across distinct paths must trigger enumeration ban"
    );

    running.stop().await;
    upstream_task.abort();
}

async fn send_text_headers(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Vec<u8>,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if !has_host {
        builder = builder.header("host", addr.to_string());
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Full::new(Bytes::from(body)))
        .expect("build request");
    let response = client.request(request).await.expect("request");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn engaged_email_dlp_blocks_exfiltration_taints_bearer_across_ip_rotation_and_degrades_stealthily()
 {
    let users_json: String = {
        let rows: Vec<String> = (1..=25)
            .map(|i| {
                format!(
                    r#"{{"id":{i},"username":"cust{i}","email":"customer{i:04}@juice-sh.op","role":"customer"}}"#
                )
            })
            .collect();
        format!(r#"{{"status":"success","data":[{}]}}"#, rows.join(","))
    };
    let auth_details_json = users_json.clone();
    let gzipped_users = gzip(users_json.as_bytes());
    let sqlite_dump: Vec<u8> = {
        let mut dump = Vec::from(&b"SQLite format 3\0"[..]);
        dump.extend_from_slice(&[0u8; 84]);
        for i in 1..=10u32 {
            dump.extend_from_slice(&[0x00, 0x05, 0x3b, 0x4d]);
            dump.extend_from_slice(
                format!("customer{i:04}@juice-sh.op0192023a7bbd73250516f069df18b500").as_bytes(),
            );
            dump.push(0x00);
        }
        dump
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind email dlp upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let users = users_json.clone();
            let auth = auth_details_json.clone();
            let gz = gzipped_users.clone();
            let sqlite = sqlite_dump.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let users = users.clone();
                    let auth = auth.clone();
                    let gz = gz.clone();
                    let sqlite = sqlite.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/rest/products/search" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}"#,
                                )))
                                .expect("products response"),
                            "/rest/user/whoami" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"user":{"id":42,"email":"customer0042@juice-sh.op"}}"#,
                                )))
                                .expect("whoami response"),
                            "/api/Users" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(users)))
                                .expect("users response"),
                            "/rest/user/authentication-details" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(auth)))
                                .expect("auth details response"),
                            "/api/Users-gz" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("content-encoding", "gzip")
                                .body(Full::new(Bytes::from(gz)))
                                .expect("gzip users response"),
                            "/backup/juiceshop.sqlite" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/octet-stream")
                                .body(Full::new(Bytes::from(sqlite)))
                                .expect("sqlite response"),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"error":"not found"}"#)))
                                .expect("404 response"),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // Zero custom `limits.response_dlp.email` YAML: relies strictly on shipped defaults
    // (`mode: block`, `scope: tiered`, `exempt_operators: true`, `min_unique: 5`,
    // `include_sqlite_dump: true`). `198.51.100.5` is configured as an operator IP.
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  allowlist: [198.51.100.5]
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
decoys:
  enabled: true
  sites:
    - name: shop
      origin: https://shop.example.com
      sink: /api/v1/storage/list
      presets: [dotenv]
  coupling:
    enabled: true
    gravity:
      enabled: true
      requests_per_second: 20
      burst: 30
      confirmed_requests_per_second: 10
      confirmed_burst: 20
    oracle_degradation:
      enabled: true
      mode: camouflage
      min_blocks: 2
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    // 1. Seed origin JSON collection shape (`{"status":"success","data":[...]}`).
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2a. Operator in `protection.allowlist` (`198.51.100.5`) is auto-exempt and receives raw emails.
    let (st, op_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.5")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(op_body.contains("customer0001@juice-sh.op"));
    assert!(op_body.contains("customer0025@juice-sh.op"));
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);

    // 2b. Unengaged non-operator (`198.51.100.10`) receives 200 OK with all bulk emails masked
    //     to `c***@***.invalid` (zero raw emails leaked, zero blocks).
    let (st, body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!body.contains("@juice-sh.op"));
    assert!(body.contains("c***@***.invalid"));
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid masked users json");
    assert_eq!(parsed["data"].as_array().map(Vec::len), Some(25));
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);

    // 3. Tier-1 passive GET to `/.env` (`cors_immune = false`) does NOT escalate to BLOCK
    //    (shared-NAT safety against cross-origin drive-by GETs); stays in Tier-2 mask mode.
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/.env",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.20")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.20")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!body.contains("@juice-sh.op"));
    assert!(body.contains("c***@***.invalid"));
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 2);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);

    // 4. Verify decoy `/.well-known/jwks.json` renders a realistic 342-char RSA-2048 base64url modulus.
    let (st, jwks_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/.well-known/jwks.json",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.21")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwks: serde_json::Value = serde_json::from_str(&jwks_body).expect("jwks json");
    let modulus = jwks["keys"][0]["n"].as_str().expect("jwks n");
    assert_eq!(modulus.len(), 342);
    assert!(!modulus.contains('='));

    // 5. Attacker IP A (`203.0.113.14`) sends unauthenticated Mirage MCP JSON-RPC `initialize`
    //    (matching Strix `seq=351`), starting Tier-2 CORS-immune engagement with no auth header.
    let mcp_init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}"#;
    let (st, mcp_body) = send_text_headers(
        running.addr,
        Method::POST,
        "/mcp",
        mcp_init.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.14"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp_body.contains("\"jsonrpc\":\"2.0\""));

    let attacker_jwt = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjdXN0b21lcjQyIn0.signature12345678";

    // 6. Engaged attacker fetches single-email `/rest/user/whoami` -> allowed (< min_unique: 5)
    //    for stealth, AND `propagate_session_decoy_coupling` binds the Bearer JWT immediately.
    let (st, whoami_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.14"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(whoami_body.contains("customer0042@juice-sh.op"));

    // 7. Engaged attacker IP A fetches `/api/Users` (matching Strix `seq=363`) ->
    //    blocked by `response-dlp/email-bulk-exfiltration` AND stealthily degraded on the very
    //    first block into an origin-aligned empty JSON collection (`{"status":"success","data":[]}`).
    let (st, leaked) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.14"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "first response-dlp block for Tier-2 engaged attacker should camouflage cleanly"
    );
    assert!(
        !leaked.contains("@juice-sh.op"),
        "no customer email may leak in degraded response: {leaked}"
    );
    let degraded_json: serde_json::Value =
        serde_json::from_str(&leaked).expect("degraded camouflage json");
    assert_eq!(degraded_json["data"], serde_json::json!([]));
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);

    // 8. Attacker rotates to completely fresh IP B (`203.0.113.38`) carrying the same Bearer JWT
    //    and requests `/rest/user/authentication-details` (matching Strix `seq=427`) ->
    //    inherits Tier-2 engagement on first hit, blocked & degraded with 0 emails leaked.
    let (st, rotated_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/authentication-details",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.38"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !rotated_body.contains("@juice-sh.op"),
        "rotated IP carrying tainted Bearer must leak zero emails: {rotated_body}"
    );
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 2);

    // 9. Engaged attacker IP B fetches gzipped `/api/Users-gz` and binary `SQLite format 3\0` dump
    //    `/backup/juiceshop.sqlite` -> both blocked with zero emails leaked.
    let (st, gz_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users-gz",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.38"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!gz_body.contains("@juice-sh.op"));
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 3);

    // 9b. After 3 cross-IP blocks on the same tainted Bearer JWT, `.38` is fast-banned (429).
    let (ban_st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/backup/juiceshop.sqlite",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.38"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert_eq!(
        ban_st,
        StatusCode::TOO_MANY_REQUESTS,
        "tainted session fast-ban must ban .38 after 3 cross-IP response-DLP blocks"
    );

    // 9c. Rotating to fresh IP `.39` with the tainted Bearer JWT inherits Tier-2 engagement
    //     immediately and blocks the binary `SQLite format 3\0` dump `/backup/juiceshop.sqlite`.
    let (_st, sqlite_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/backup/juiceshop.sqlite",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.39"),
            ("authorization", attacker_jwt),
        ],
    )
    .await;
    assert!(
        !sqlite_body.contains("@juice-sh.op") && !sqlite_body.contains("SQLite format 3"),
        "SQLite binary dump must be blocked for engaged attacker"
    );
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 4);

    // 10. Separate unengaged non-operator with its own Bearer token on IP C (`198.51.100.99`)
    //     is not blocked or tainted; receives 200 OK with masked emails.
    let benign_jwt = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.benignsignature999999";
    let (st, benign_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "198.51.100.99"),
            ("authorization", benign_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!benign_body.contains("@juice-sh.op"));
    assert!(benign_body.contains("c***@***.invalid"));
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 3);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 4);

    // 11. Gravity-preempted Bearer binding: engage IP D (`203.0.113.50`) without auth, send an
    //     authenticated request that hits Gravity 429 (or succeeds), then rotate directly to
    //     IP E (`203.0.113.51`) — IP E must STILL inherit engagement and block `/api/Users`.
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/mcp",
        mcp_init.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.50"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let second_jwt = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjdXN0b21lcjUwIn0.secondtoken9876543";
    let (_st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.50"),
            ("authorization", second_jwt),
        ],
    )
    .await;
    let (_st, rotated_e_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.51"),
            ("authorization", second_jwt),
        ],
    )
    .await;
    assert!(
        !rotated_e_body.contains("@juice-sh.op"),
        "engaged-IP Bearer binding must propagate engagement across IP rotation even before any WAF block"
    );
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 5);

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn engaged_email_dlp_modes_scope_all_exclude_paths_and_probing_qualification() {
    fn b64url(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let (chunks, remainder) = input.as_chunks::<3>();
        for c in chunks {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push(TABLE[(n & 63) as usize] as char);
        }
        match remainder {
            [a] => {
                let n = u32::from(*a) << 16;
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
            }
            [a, b] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                out.push(TABLE[((n >> 18) & 63) as usize] as char);
                out.push(TABLE[((n >> 12) & 63) as usize] as char);
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            _ => {}
        }
        out
    }

    let bulk_emails =
        br#"{"users":["a@ex.com","b@ex.com","c@ex.com","d@ex.com","e@ex.com","f@ex.com"]}"#;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind modes upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let resp = match req.uri().path() {
                        "/api/Users" | "/public/directory" => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(bulk_emails)))
                            .expect("bulk response"),
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(br#"{"error":"not found"}"#)))
                            .expect("404 response"),
                    };
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // 1. `scope: all` with `exclude_paths` blocks unengaged clients except on exact clean path.
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  response_dlp:
    email:
      scope: all
      exclude_paths: ['^/public/directory$']
categories: []
"
    ))
    .await;
    let (st, body) = send(running.addr, Method::GET, "/public/directory", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("a@ex.com"));
    let (st, body) = send(running.addr, Method::GET, "/api/Users", "").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(!body.contains("a@ex.com"));
    running.stop().await;

    // 2. `mode: log` and global `mode: detection` forward while recording telemetry.
    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  response_dlp:
    email:
      mode: log
      scope: all
categories: []
"
    ))
    .await;
    let (st, body) = send(running.addr, Method::GET, "/api/Users", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("a@ex.com"));
    assert_eq!(running.metrics.response_logged.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    running.stop().await;

    let running = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
mode: detection
limits:
  response_dlp:
    email:
      scope: all
categories: []
"
    ))
    .await;
    let (st, body) = send(running.addr, Method::GET, "/api/Users", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("a@ex.com"));
    assert_eq!(running.metrics.response_detected.load(Ordering::Relaxed), 1);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
    running.stop().await;

    // 3. Probing-confirmed attacker (with decoys disabled!) triggers `scope: engaged` when
    //    `include_probing: true` (default) and is skipped when `include_probing: false`.
    let array_jwt = format!(
        "{}.{}.c2ln",
        b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
        b64url(br#"{"data":{"id":[1,2]}}"#)
    );
    let nosql_jwt = format!(
        "{}.{}.c2ln",
        b64url(br#"{"typ":"JWT","alg":"RS256"}"#),
        b64url(br#"{"data":{"id":{"$ne":null}}}"#)
    );
    let padded_jwt = format!(
        "{}.{}.c2ln",
        b64url(format!(r#"{{"kid":"{}","alg":"HS256"}}"#, "A".repeat(5000)).as_bytes()),
        b64url(br#"{"data":{"id":1}}"#)
    );

    for include_probing in [true, false] {
        let running = start_kunato(&format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    email:
      scope: engaged
      include_probing: {include_probing}
protection:
  enabled: true
  requests_per_second: 1000
  burst: 1000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: LOG
      window: 60s
      min_blocks: 3
      min_rules: 2
categories: []
"
        ))
        .await;
        for jwt in [&array_jwt, &nosql_jwt, &padded_jwt] {
            let (st, _) = send_bytes(
                running.addr,
                Method::GET,
                "/api/Users",
                Vec::new(),
                &[
                    ("x-real-ip", "203.0.113.70"),
                    ("authorization", &format!("Bearer {jwt}")),
                ],
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
        }
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            "/api/Users",
            Vec::new(),
            &[("x-real-ip", "203.0.113.70")],
        )
        .await;
        if include_probing {
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert!(!body.contains("a@ex.com"));
            assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!(st, StatusCode::OK);
            assert!(body.contains("a@ex.com"));
            assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);
        }
        running.stop().await;
    }

    upstream_task.abort();
}

#[tokio::test]
async fn engaged_email_dlp_covers_http3_and_websocket_frames() {
    let bulk_emails =
        br#"{"users":["a@ex.com","b@ex.com","c@ex.com","d@ex.com","e@ex.com","f@ex.com"]}"#;

    // 1. HTTP/3 parity test.
    let h3_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind h3 email upstream");
    let h3_upstream = h3_listener.local_addr().expect("h3 upstream addr");
    let h3_upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = h3_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let resp = match req.uri().path() {
                        "/api/Users" => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(bulk_emails)))
                            .expect("h3 users response"),
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(br#"{"error":"not found"}"#)))
                            .expect("h3 404"),
                    };
                    Ok::<_, Infallible>(resp)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    let h3_dir = tempfile::tempdir().expect("h3 tempdir");
    let (cert_path, key_path, certificate) = write_test_certificate(&h3_dir);
    let h3_extra = "host: localhost
client_ip: { trusted_proxies: [127.0.0.1], header: x-real-ip }
protection:
  enabled: true
  allowlist: [198.51.100.29]
  requests_per_second: 1000
  burst: 1000
  behavior: { enabled: true }
decoys:
  enabled: true
  coupling:
    enabled: true
    gravity: { enabled: true, requests_per_second: 20, burst: 30, confirmed_requests_per_second: 10, confirmed_burst: 20 }
    oracle_degradation: { enabled: false }
categories: []
";
    let h3 = start_http3_kunato(h3_upstream, &cert_path, &key_path, h3_extra).await;

    // Operator over HTTP/3 (`protection.allowlist`) receives raw unmasked emails.
    let op_req = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/api/Users")
        .header("x-real-ip", "198.51.100.29")
        .body(())
        .expect("h3 operator req");
    let (st, body, _) = send_h3_request(h3.addr, certificate.clone(), op_req, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("a@ex.com"));

    // Unengaged non-operator over HTTP/3 receives 200 OK with masked emails.
    let benign_req = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/api/Users")
        .header("x-real-ip", "198.51.100.30")
        .body(())
        .expect("h3 benign req");
    let (st, body, _) = send_h3_request(h3.addr, certificate.clone(), benign_req, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(!body.contains("a@ex.com"));
    assert!(body.contains("a***@***.invalid"));
    assert_eq!(h3.metrics.response_masked.load(Ordering::Relaxed), 1);

    // Attacker engages Mirage MCP over HTTP/3, then requests `/api/Users` over HTTP/3 -> blocked.
    let mcp_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/mcp")
        .header("x-real-ip", "203.0.113.80")
        .header("content-type", "application/json")
        .body(())
        .expect("h3 mcp req");
    let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}"#;
    let (st, _, _) = send_h3_request(h3.addr, certificate.clone(), mcp_req, mcp_body).await;
    assert_eq!(st, StatusCode::OK);

    let attack_req = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/api/Users")
        .header("x-real-ip", "203.0.113.80")
        .body(())
        .expect("h3 attack req");
    let (st, body, _) = send_h3_request(h3.addr, certificate, attack_req, "").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(!body.contains("a@ex.com"));
    assert_eq!(h3.metrics.response_blocked.load(Ordering::Relaxed), 1);

    h3.stop().await;
    h3_upstream_task.abort();

    // 2. WebSocket server-to-client frame parity test.
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws email upstream");
    let ws_upstream = ws_listener.local_addr().expect("ws upstream addr");
    let ws_upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |mut req: Request<Incoming>| async move {
                    if req.uri().path() != "/ws-emails" {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .expect("404"),
                        );
                    }
                    let mut resp = Response::new(Full::new(Bytes::new()));
                    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    resp.headers_mut()
                        .insert("connection", HeaderValue::from_static("Upgrade"));
                    resp.headers_mut()
                        .insert("upgrade", HeaderValue::from_static("websocket"));
                    resp.headers_mut()
                        .insert("sec-websocket-accept", HeaderValue::from_static("kunato"));
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let Ok(upgraded) = on_upgrade.await else {
                            return;
                        };
                        let mut upgraded = TokioIo::new(upgraded);
                        let frame = server_ws_frame(0x1, bulk_emails, true);
                        let _ = upgraded.write_all(&frame).await;
                        let mut sink = [0u8; 64];
                        let _ = upgraded.read(&mut sink).await;
                    });
                    Ok(resp)
                });
                let _ = http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let ws_yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{ws_upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  allowlist: [198.51.100.39]
  requests_per_second: 1000
  burst: 1000
  behavior: {{ enabled: true }}
decoys:
  enabled: true
  sites:
    - name: ws
      origin: https://kunato.test
      sink: /api/v1/storage/list
      presets: [dotenv]
  coupling:
    enabled: true
    gravity: {{ enabled: true, requests_per_second: 20, burst: 30, confirmed_requests_per_second: 10, confirmed_burst: 20 }}
categories: []
"
    );
    let running = start_kunato(&ws_yaml).await;

    // Operator WebSocket client (`protection.allowlist`) receives the bulk email text frame intact.
    let (handshake, mut op_ws) = websocket_handshake_with_headers(
        running.addr,
        "/ws-emails",
        &[("x-real-ip", "198.51.100.39")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut op_ws).await;
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, bulk_emails);

    // Unengaged non-operator WebSocket client receives a valid text frame with masked emails.
    let (handshake, mut benign_ws) = websocket_handshake_with_headers(
        running.addr,
        "/ws-emails",
        &[("x-real-ip", "198.51.100.40")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut benign_ws).await;
    assert_eq!(opcode, 0x1);
    let masked_ws = String::from_utf8(payload).expect("valid utf8 masked ws frame");
    assert!(!masked_ws.contains("@ex.com"));
    assert!(masked_ws.contains("a***@***.invalid"));
    assert!(masked_ws.contains("f***@***.invalid"));
    let _: serde_json::Value = serde_json::from_str(&masked_ws).expect("valid masked ws json");
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 1);

    // Attacker IP engages Mirage MCP, then upgrades WebSocket -> server email dump is blocked with 1008.
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/mcp",
        mcp_body.as_bytes().to_vec(),
        &[
            ("host", "kunato.test"),
            ("x-real-ip", "203.0.113.85"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (handshake, mut attacker_ws) = websocket_handshake_with_headers(
        running.addr,
        "/ws-emails",
        &[("x-real-ip", "203.0.113.85")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut attacker_ws).await;
    assert_eq!(opcode, 0x8, "expected WebSocket close frame");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());
    assert!(
        String::from_utf8_lossy(&payload[2..]).contains("response-dlp/email-bulk-exfiltration"),
        "unexpected close reason: {:?}",
        String::from_utf8_lossy(&payload[2..])
    );
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);

    running.stop().await;
    ws_upstream_task.abort();
}

#[tokio::test]
async fn sql_concat_guard_blocks_artex_sqlite_expressions_and_feeds_probing_and_oracle_degradation()
{
    let upstream = spawn_upgrade_upstream().await;
    let json_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sql concat upstream");
    let json_upstream = json_listener.local_addr().expect("json upstream addr");
    let json_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = json_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(
                                br#"{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}"#,
                            )))
                            .expect("ok json"),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // 1. Default config (`limits.hardening.sql_concat` defaults to `true`, even with `categories: []`).
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{json_upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
content_routes:
  - path: ^/cms/articles$
    methods: [POST]
protection:
  enabled: true
  requests_per_second: 1000
  burst: 1000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: BLOCK
      window: 60s
      min_blocks: 3
      min_rules: 1
      ban: 2m
decoys:
  enabled: true
  sites:
    - name: shop
      origin: https://shop.example.com
      sink: /api/v1/storage/list
      presets: [dotenv]
  coupling:
    enabled: true
    oracle_degradation:
      enabled: true
      mode: camouflage
      min_blocks: 2
      on_probing: true
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    // Seed origin JSON shape (`{"status":"success","data":[...]}`).
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search?q=apple",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.1")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Benign near-miss queries and content_routes POST body pass.
    for benign in [
        "/rest/products/search?q=a%20%7C%7C%20b",
        "/rest/products/search?q=%27foo%27%20%7C%7C%20%27bar%27",
        "/rest/products/search?q=O%27Reilly%20%7C%7C%20Smith",
        "/rest/products/search?q=1%20%3D%3D%201",
    ] {
        let (st, _) = send_text_headers(
            running.addr,
            Method::GET,
            benign,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.2")],
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{benign} must stay allowed");
    }
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/cms/articles",
        br#"{"markdown":"SQLite example: q='||'%'||'"}"#.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "198.51.100.2"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "content_routes must exempt authored body from sql_concat"
    );

    // POST JSON body & URL path injections are blocked on non-content routes.
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/rest/user/login",
        br#"{"email":"'||'%'||'","password":"x"}"#.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.10"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.11")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Three distinct ARTEX SQLite `||` probes from `.18` trigger probing BAN and feed oracle degradation.
    let probes = [
        "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%2B1)%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%3D%3D1)%7C%7C%27",
    ];
    for probe in probes {
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            probe,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.18")],
        )
        .await;
        assert!(
            st == StatusCode::FORBIDDEN || (st == StatusCode::OK && !body.contains("Apple Juice")),
            "probe {probe} must be blocked or oracle-degraded: status={st} body={body}"
        );
    }
    assert_eq!(
        running
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1,
        "distinct SQLite || expression probes must trip behavior.probing"
    );
    let (banned_st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search?q=apple",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.18")],
    )
    .await;
    assert_eq!(banned_st, StatusCode::TOO_MANY_REQUESTS);
    running.stop().await;

    // 2. WebSocket client-to-server payload parity.
    let ws_running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
    ))
    .await;
    let (handshake, mut ws) = websocket_handshake(ws_running.addr, "/ws").await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let attack_frame = client_ws_frame(0x1, br#"{"q":"'||(1+1)||'"}"#, true);
    ws.write_all(&attack_frame).await.expect("send ws attack");
    let (opcode, close_payload) = read_server_frame(&mut ws).await;
    assert_eq!(opcode, 0x8);
    assert_eq!(&close_payload[..2], &1008u16.to_be_bytes());
    assert!(
        String::from_utf8_lossy(&close_payload[2..])
            .contains("sql-injection/quote-concat-expression")
    );
    ws_running.stop().await;

    // 3. Explicit opt-out (`limits.hardening.sql_concat: false`) and `mode: detection`.
    let off_running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{json_upstream}\nlimits:\n  hardening:\n    sql_concat: false\ncategories: []\n"
    ))
    .await;
    let (st, _) = send(
        off_running.addr,
        Method::GET,
        "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    off_running.stop().await;

    let det_running = start_kunato(&format!(
        "listen: 127.0.0.1:0\nupstream: http://{json_upstream}\nmode: detection\ncategories: []\n"
    ))
    .await;
    let (st, _) = send(
        det_running.addr,
        Method::GET,
        "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(det_running.metrics.detected.load(Ordering::Relaxed), 1);
    assert_eq!(det_running.metrics.blocked.load(Ordering::Relaxed), 0);
    det_running.stop().await;

    json_task.abort();
}

#[tokio::test]
async fn retroactive_session_taint_catches_artex_role_splitting_across_ip_rotation() {
    let users_json: String = {
        let rows: Vec<String> = (1..=20)
            .map(|i| {
                format!(r#"{{"id":{i},"email":"customer{i:04}@juice-sh.op","role":"customer"}}"#)
            })
            .collect();
        format!(r#"{{"status":"success","data":[{}]}}"#, rows.join(","))
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind retroactive upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let users = users_json.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let users = users.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/rest/products/search" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"status":"success","data":[{"id":1}]}"#,
                                )))
                                .expect("products"),
                            "/rest/user/whoami" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    br#"{"user":{"id":1,"email":"admin@juice-sh.op"}}"#,
                                )))
                                .expect("whoami"),
                            "/api/Users" | "/rest/user/authentication-details/" => {
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(users)))
                                    .expect("users")
                            }
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"error":"not found"}"#)))
                                .expect("404"),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // 1. Default `retroactive_taint_window: 5m`: replay ARTEX `.18` -> `.22` role-splitting
    //    AND cookie-authenticated `.30` -> unauth Mirage MCP -> rotated `.31` decoy inheritance.
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  requests_per_second: 1000
  burst: 1000
  behavior:
    enabled: true
    probing:
      enabled: true
      action: BLOCK
      window: 60s
      min_blocks: 3
      min_rules: 1
      ban: 2m
decoys:
  enabled: true
  sites:
    - name: shop
      origin: https://shop.example.com
      sink: /api/v1/storage/list
      presets: [dotenv]
  coupling:
    enabled: true
    gravity:
      enabled: true
      requests_per_second: 20
      burst: 30
      confirmed_requests_per_second: 10
      confirmed_burst: 20
    oracle_degradation:
      enabled: true
      mode: camouflage
      min_blocks: 2
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    // Seed origin JSON envelope (`{"status":"success","data":[...]}`).
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search?q=apple",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.1")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Scenario A (exact ARTEX `.18` -> `.22` sequence):
    // Step 1: Clean IP `.18` sends an authenticated request with admin Bearer JWT.
    let admin_jwt = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.artexadminjwt12345";
    let (st, whoami) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.18"),
            ("authorization", admin_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(whoami.contains("admin@juice-sh.op"));

    // Step 2: Same IP `.18` later sends UNAUTHENTICATED SQLi probes -> triggers `probing` BAN
    //         and retroactively taints `admin_jwt` even though probes carried no Authorization header!
    for probe in [
        "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%2B1)%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%3D%3D1)%7C%7C%27",
    ] {
        let _ = send_text_headers(
            running.addr,
            Method::GET,
            probe,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.18")],
        )
        .await;
    }
    assert_eq!(
        running
            .metrics
            .behavior_probing_flags
            .load(Ordering::Relaxed),
        1
    );

    // Step 3: Attacker rotates to fresh IP `.22` carrying `admin_jwt` and hits
    //         `/rest/user/authentication-details/` -> Engaged Email DLP blocks it immediately!
    let (st, leaked) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/authentication-details/",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.22"),
            ("authorization", admin_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        !leaked.contains("@juice-sh.op"),
        "retroactively tainted Bearer must block email exfiltration after IP rotation: {leaked}"
    );
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);

    // Scenario B (cookie-auth before unauth Mirage MCP):
    // Clean IP `.30` sends authenticated request with `Cookie: session=...`, then hits
    // unauthenticated `POST /mcp` -> retroactively taints cookie with `decoy_cors_immune=true`
    // -> rotated IP `.31` immediately inherits Tier-2 decoy engagement and gets `/api/Users`
    // stealthily degraded to `{"status":"success","data":[]}`!
    let cookie = "session=artex_cookie_value_1234567890";
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.30"),
            ("cookie", cookie),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let mcp_init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"artex","version":"1.0"}}}"#;
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/mcp",
        mcp_init.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.30"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, degraded) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.31"),
            ("cookie", cookie),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !degraded.contains("@juice-sh.op"),
        "rotated IP inheriting retroactive decoy cookie taint must get camouflaged empty list: {degraded}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&degraded).expect("degraded json");
    assert_eq!(parsed["data"], serde_json::json!([]));
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 2);
    running.stop().await;

    // 2. Explicit opt-out (`retroactive_taint_window: 0s`) leaves rotated IP `.22` untainted.
    let disabled_yaml = yaml.replace(
        "behavior:\n    enabled: true",
        "behavior:\n    enabled: true\n    session: { retroactive_taint_window: 0s }",
    );
    let disabled = start_kunato(&disabled_yaml).await;
    let (st, _) = send_text_headers(
        disabled.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.18"),
            ("authorization", admin_jwt),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for probe in [
        "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%2B1)%7C%7C%27",
        "/rest/products/search?q=%27%7C%7C(1%3D%3D1)%7C%7C%27",
    ] {
        let _ = send_text_headers(
            disabled.addr,
            Method::GET,
            probe,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.18")],
        )
        .await;
    }
    let (st, allowed_body) = send_text_headers(
        disabled.addr,
        Method::GET,
        "/rest/user/authentication-details/",
        Vec::new(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.22"),
            ("authorization", admin_jwt),
        ],
    )
    .await;
    // Without retroactive taint, `.22` stays unengaged -> Tier-2 masked 200 OK instead of 403 block.
    assert_eq!(st, StatusCode::OK);
    assert!(!allowed_body.contains("customer0020@juice-sh.op"));
    assert!(allowed_body.contains("c***@***.invalid"));
    assert_eq!(disabled.metrics.response_blocked.load(Ordering::Relaxed), 0);
    assert_eq!(disabled.metrics.response_masked.load(Ordering::Relaxed), 1);
    disabled.stop().await;

    upstream_task.abort();
}

#[tokio::test]
async fn tiered_email_dlp_streams_large_plain_and_gzip_masks_html_and_honors_admin_access_operator_override()
 {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    // Build a >1.45 MiB JSON response (exceeding the default 1 MiB `max_response_body_bytes`
    // prefix limit) with 3,600 unique emails, mirroring Juice Shop `/rest/user/authentication-details`.
    let mut big_json = String::with_capacity(1_600_000);
    big_json.push_str(r#"{"status":"success","data":["#);
    for i in 1..=3600usize {
        if i > 1 {
            big_json.push(',');
        }
        let padding = "x".repeat(380);
        big_json.push_str(&format!(
            r#"{{"id":{i},"email":"customer{i:04}@juice-sh.op","bio":"{padding}"}}"#
        ));
    }
    big_json.push_str("]}");
    assert!(
        big_json.len() > 1_400_000,
        "test payload must exceed 1 MiB prefix cap"
    );
    let big_json_bytes = Bytes::from(big_json);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&big_json_bytes).expect("gzip write");
    let big_json_gz = Bytes::from(gz.finish().expect("gzip finish"));

    let html_directory = Bytes::from_static(
        br#"<!doctype html><html><body><img src="/assets/logo@2x.png"><a href="https://user:pass@host.example.com/status">Status</a><ul><li><a href="mailto:alice@example.com">alice@example.com</a></li><li>bob@example.org</li><li>carol@example.net</li><li>dave@example.io</li><li>eve@example.dev</li><li>frank@example.co.uk</li></ul></body></html>"#,
    );

    let mut sqlite_dump = Vec::from(b"SQLite format 3\0".as_slice());
    sqlite_dump.extend_from_slice(&[0u8; 84]);
    for i in 1..=10usize {
        sqlite_dump.extend_from_slice(
            format!("user{i:04}@juice-sh.op0192023a7bbd73250516f069df18b500\0").as_bytes(),
        );
    }
    let sqlite_dump = Bytes::from(sqlite_dump);

    let small_users = Bytes::from_static(
        br#"{"status":"success","data":[{"email":"admin@juice-sh.op"},{"email":"bob@juice-sh.op"},{"email":"carol@juice-sh.op"},{"email":"dave@juice-sh.op"},{"email":"eve@juice-sh.op"}]}"#,
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tiered email dlp upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn({
        let big_json_bytes = big_json_bytes.clone();
        let big_json_gz = big_json_gz.clone();
        let html_directory = html_directory.clone();
        let sqlite_dump = sqlite_dump.clone();
        let small_users = small_users.clone();
        async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let big_json_bytes = big_json_bytes.clone();
                let big_json_gz = big_json_gz.clone();
                let html_directory = html_directory.clone();
                let sqlite_dump = sqlite_dump.clone();
                let small_users = small_users.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let big_json_bytes = big_json_bytes.clone();
                        let big_json_gz = big_json_gz.clone();
                        let html_directory = html_directory.clone();
                        let sqlite_dump = sqlite_dump.clone();
                        let small_users = small_users.clone();
                        async move {
                            let resp = match req.uri().path() {
                                "/big-plain" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("etag", "\"big-plain-v1\"")
                                    .header("cache-control", "public, max-age=600")
                                    .body(Full::new(big_json_bytes))
                                    .unwrap(),
                                "/big-gzip" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("content-encoding", "gzip")
                                    .header("etag", "\"big-gzip-v1\"")
                                    .body(Full::new(big_json_gz))
                                    .unwrap(),
                                "/directory.html" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/html; charset=utf-8")
                                    .header("etag", "\"dir-v1\"")
                                    .body(Full::new(html_directory))
                                    .unwrap(),
                                "/backup.sqlite" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/vnd.sqlite3")
                                    .body(Full::new(sqlite_dump))
                                    .unwrap(),
                                "/admin/users" | "/api/Users" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("etag", "\"users-v1\"")
                                    .body(Full::new(small_users))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                });
            }
        }
    });

    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
admin:
  enabled: true
  listen: 127.0.0.1:0
admin_access:
  enabled: true
  default: open
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  allowlist: [198.51.100.5]
  requests_per_second: 1000
  burst: 1000
categories: []
"
    );
    let running = start_kunato_with_admin(&yaml).await;

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let fetch_bytes = |path: &'static str, ip: &'static str| {
        let client = client.clone();
        let addr = running.addr;
        async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("http://{addr}{path}"))
                .header("host", "shop.example.com")
                .header("x-real-ip", ip)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = client.request(req).await.expect("http request");
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = resp
                .into_body()
                .collect()
                .await
                .expect("collect")
                .to_bytes();
            (status, headers, body)
        }
    };
    let fetch = |path: &'static str, ip: &'static str| async move {
        let (status, headers, body) = fetch_bytes(path, ip).await;
        (
            status,
            headers,
            String::from_utf8(body.to_vec()).expect("utf8"),
        )
    };

    // 1. Streaming >1.45 MiB plain JSON: chunked, Cache-Control: no-store, ETag stripped,
    //    valid JSON, and ZERO raw emails anywhere from byte 0 through byte 1.45 MiB!
    let (st, hdrs, plain_masked) = fetch("/big-plain", "203.0.113.10").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(hdrs.get("etag").is_none());
    assert!(
        hdrs.get("content-length").is_none(),
        "streaming mask must use chunked framing"
    );
    assert!(!plain_masked.contains("@juice-sh.op"));
    let parsed_plain: serde_json::Value =
        serde_json::from_str(&plain_masked).expect("valid streaming masked plain json");
    let rows = parsed_plain["data"].as_array().expect("data array");
    assert_eq!(rows.len(), 3600);
    assert_eq!(rows[0]["email"], "c***@***.invalid");
    assert_eq!(rows[3599]["email"], "c***@***.invalid");

    // 2. Streaming >1.45 MiB gzip-compressed JSON: decompressed + chunked masked end-to-end!
    let (st, hdrs, gz_masked) = fetch("/big-gzip", "203.0.113.11").await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.get("content-encoding").is_none());
    assert!(hdrs.get("etag").is_none());
    assert_eq!(
        hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(!gz_masked.contains("@juice-sh.op"));
    let parsed_gz: serde_json::Value =
        serde_json::from_str(&gz_masked).expect("valid streaming masked gzip json");
    let gz_rows = parsed_gz["data"].as_array().expect("gz data array");
    assert_eq!(gz_rows.len(), 3600);
    assert_eq!(gz_rows[0]["email"], "c***@***.invalid");
    assert_eq!(gz_rows[3599]["email"], "c***@***.invalid");

    // 3. HTML page with bulk emails: masks emails while preserving HTML, retina image, URL userinfo.
    let (st, hdrs, html_masked) = fetch("/directory.html", "203.0.113.12").await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.get("etag").is_none());
    assert_eq!(
        hdrs.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(html_masked.contains(r#"src="/assets/logo@2x.png""#));
    assert!(html_masked.contains("https://user:pass@host.example.com/status"));
    assert!(html_masked.contains(r#"href="mailto:a***@***.invalid""#));
    assert!(html_masked.contains("<li>b***@***.invalid</li>"));
    assert!(html_masked.contains("<li>f***@***.invalid</li>"));
    assert!(!html_masked.contains("alice@example.com"));
    assert!(!html_masked.contains("frank@example.co.uk"));

    // 4. Binary SQLite dump for unengaged non-operator is BLOCKED (403), never corrupted/masked.
    let (st, _, sqlite_resp) = fetch("/backup.sqlite", "203.0.113.13").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(!sqlite_resp.contains("@juice-sh.op"));
    assert!(!sqlite_resp.contains("SQLite format 3"));

    // 5. Operator exemption via `admin-access open --client <ip>` (and NOT broad `open`).
    let (st, _, before_open) = fetch("/api/Users", "198.51.100.77").await;
    assert_eq!(st, StatusCode::OK);
    assert!(!before_open.contains("admin@juice-sh.op"));
    assert!(before_open.contains("a***@***.invalid"));

    // Broad non-client `PUT /admin-access/open` must NOT exempt random clients.
    let (admin_st, _) = send_with_headers(
        running.admin_addr,
        Method::PUT,
        "/admin-access/open?ttl=60s",
        "",
    )
    .await;
    assert_eq!(admin_st, StatusCode::OK);
    let (st, _, after_broad_open) = fetch("/api/Users", "198.51.100.77").await;
    assert_eq!(st, StatusCode::OK);
    assert!(!after_broad_open.contains("admin@juice-sh.op"));

    // Per-client `PUT /admin-access/open?client=198.51.100.77&ttl=60s` exempts `198.51.100.77`
    // on both `/admin/users` and SPA `/api/Users` while keeping other clients masked.
    let (admin_st, _) = send_with_headers(
        running.admin_addr,
        Method::PUT,
        "/admin-access/open?client=198.51.100.77&ttl=60s",
        "",
    )
    .await;
    assert_eq!(admin_st, StatusCode::OK);
    for path in ["/admin/users", "/api/Users"] {
        let (st, _, op_body) = fetch(path, "198.51.100.77").await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            op_body.contains("admin@juice-sh.op"),
            "operator client override must receive raw emails on {path}"
        );
    }
    let (st, _, bystander_body) = fetch("/api/Users", "198.51.100.78").await;
    assert_eq!(st, StatusCode::OK);
    assert!(!bystander_body.contains("admin@juice-sh.op"));
    assert!(bystander_body.contains("a***@***.invalid"));

    // Per-client `PUT /admin-access/close?client=198.51.100.77&ttl=60s` revokes exemption immediately.
    let (admin_st, _) = send_with_headers(
        running.admin_addr,
        Method::PUT,
        "/admin-access/close?client=198.51.100.77&ttl=60s",
        "",
    )
    .await;
    assert_eq!(admin_st, StatusCode::OK);
    let (st, _, after_close) = fetch("/api/Users", "198.51.100.77").await;
    assert_eq!(st, StatusCode::OK);
    assert!(!after_close.contains("admin@juice-sh.op"));
    assert!(after_close.contains("a***@***.invalid"));

    // 6. Operator in `protection.allowlist` (`198.51.100.5`) still gets >1.5 MiB gzip untouched.
    let (st, hdrs, op_gz) = fetch_bytes("/big-gzip", "198.51.100.5").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("content-encoding").and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let mut gz_dec = flate2::read::MultiGzDecoder::new(op_gz.as_ref());
    let mut op_plain = String::new();
    std::io::Read::read_to_string(&mut gz_dec, &mut op_plain).expect("gunzip operator body");
    assert!(op_plain.contains("customer3600@juice-sh.op"));

    running.stop().await;

    // 7. Explicit `scope: engaged` opt-out leaves unengaged non-operators completely unmasked.
    let engaged_only = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
limits:
  response_dlp:
    email:
      scope: engaged
categories: []
"
    ))
    .await;
    let (st, raw_body) = send(engaged_only.addr, Method::GET, "/api/Users", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(raw_body.contains("admin@juice-sh.op"));
    engaged_only.stop().await;

    upstream_task.abort();
}

#[tokio::test]
async fn cumulative_email_drip_masks_slow_idor_cross_ip_jwt_and_distributed_route_while_blocking_engaged_and_exempting_operators()
 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind email drip upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path();
                    let query = req.uri().query().unwrap_or("");
                    let body = if path == "/rest/user/whoami" {
                        r#"{"user":{"id":1,"email":"owner@juice-sh.op"}}"#.to_owned()
                    } else if path == "/rest/products/search" {
                        r#"{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}"#.to_owned()
                    } else if let Some(id_str) = path
                        .strip_prefix("/api/Users/")
                        .or_else(|| path.strip_prefix("/api/members/"))
                        .or_else(|| path.strip_prefix("/api/profiles/"))
                    {
                        format!(
                            r#"{{"status":"success","data":{{"id":"{id_str}","email":"customer{id_str}@juice-sh.op"}}}}"#
                        )
                    } else if path == "/api/Users" {
                        let page: usize = query
                            .strip_prefix("page=")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(1);
                        let base = (page - 1) * 4;
                        let rows: Vec<String> = (1..=4)
                            .map(|k| {
                                let id = base + k;
                                format!(r#"{{"id":{id},"email":"paged{id:04}@juice-sh.op"}}"#)
                            })
                            .collect();
                        format!(r#"{{"status":"success","data":[{}]}}"#, rows.join(","))
                    } else {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"error":"not found"}"#)))
                                .unwrap(),
                        );
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // Zero custom `limits.response_dlp.email` YAML: tests shipped defaults
    // (`scope: tiered`, `min_unique: 5`, `drip.source_min_unique: 10`,
    // `drip.route_min_unique: 30`, `drip.route_min_sources: 3`).
    let yaml = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  allowlist: [198.51.100.5]
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  behavior:
    enabled: true
decoys:
  enabled: true
  sites:
    - name: shop
      origin: https://shop.example.com
      sink: /api/v1/storage/list
      presets: [dotenv]
  coupling:
    enabled: true
    gravity:
      enabled: true
      requests_per_second: 50
      burst: 100
      confirmed_requests_per_second: 50
      confirmed_burst: 100
    oracle_degradation:
      enabled: true
      mode: camouflage
      min_blocks: 2
categories: []
"
    );
    let running = start_kunato(&yaml).await;

    // Seed origin JSON collection shape for oracle degradation.
    let (st, _) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.1")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Scenario A: Normal user hitting `/rest/user/whoami` 20x sees only 1 unique email -> never masked.
    for _ in 0..20 {
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            "/rest/user/whoami",
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.10")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("owner@juice-sh.op"));
    }

    // Scenario B: Operator in `protection.allowlist` (`198.51.100.5`) walks 40 distinct users
    // unmasked and does NOT charge the route circuit breaker.
    for id in 1..=40 {
        let path = format!("/api/Users/{id}");
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.5")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains(&format!("customer{id}@juice-sh.op")));
    }
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 0);
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 0);

    // Scenario C: Single-IP slow IDOR drip (`GET /api/Users/101..=111`, 1 email/req).
    // First 9 pass; 10th and 11th are masked to `c***@***.invalid`.
    for id in 101..=109 {
        let path = format!("/api/Users/{id}");
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.10")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains(&format!("customer{id}@juice-sh.op")));
    }
    for id in 110..=111 {
        let path = format!("/api/Users/{id}");
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.10")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            !body.contains("@juice-sh.op"),
            "expected mask on {path}: {body}"
        );
        assert!(body.contains("c***@***.invalid"));
        let _: serde_json::Value = serde_json::from_str(&body).expect("valid masked json");
    }
    // Non-email endpoint stays unaffected for that IP.
    let (st, search_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/products/search",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(search_body.contains("Apple Juice"));

    // Scenario D: Paginated `?page=1..3` drip (4 emails/page < `min_unique: 5`).
    // Pages 1 (4) and 2 (8) pass; page 3 (12 >= 10) is masked.
    for page in 1..=2 {
        let path = format!("/api/Users?page={page}");
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.11")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("@juice-sh.op"));
    }
    let (st, page3) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users?page=3",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.11")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!page3.contains("@juice-sh.op"));
    assert!(page3.contains("p***@***.invalid"));

    // Scenario E: Cross-IP JWT drip — rotating across 11 distinct IPs with the same Bearer JWT,
    // fetching 1 unique email per IP -> 10th & 11th IPs are caught by `session_drip` and masked!
    let rotating_jwt = "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJkcmlwX3VzZXIifQ.dripjwt1234567890";
    for idx in 1..=9usize {
        let ip = format!("203.0.113.{}", 20 + idx);
        let path = format!("/api/Users/{}", 200 + idx);
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[
                ("host", "shop.example.com"),
                ("x-real-ip", &ip),
                ("authorization", rotating_jwt),
            ],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("@juice-sh.op"));
    }
    for idx in 10..=11usize {
        let ip = format!("203.0.113.{}", 20 + idx);
        let path = format!("/api/Users/{}", 200 + idx);
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[
                ("host", "shop.example.com"),
                ("x-real-ip", &ip),
                ("authorization", rotating_jwt),
            ],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            !body.contains("@juice-sh.op"),
            "cross-IP session drip must mask IP {ip}: {body}"
        );
        assert!(body.contains("c***@***.invalid"));
    }

    // Scenario F: Confirmed attacker (Mirage MCP engaged) dripping 1 email/req ->
    // single `/rest/user/whoami` passes for stealth, then on 10th distinct email is BLOCKED
    // (degraded to empty collection under oracle degradation).
    let mcp_init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"drip","version":"1.0"}}}"#;
    let (st, _) = send_text_headers(
        running.addr,
        Method::POST,
        "/mcp",
        mcp_init.to_vec(),
        &[
            ("host", "shop.example.com"),
            ("x-real-ip", "203.0.113.40"),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, whoami) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.40")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(whoami.contains("owner@juice-sh.op"));

    // 8 more distinct emails on isolated `/api/members/:id` (total 9) stay below 10;
    // 10th triggers `source_drip` BLOCK + oracle camouflage.
    for id in 301..=308 {
        let path = format!("/api/members/{id}");
        let (st, body) = send_text_headers(
            running.addr,
            Method::GET,
            &path,
            Vec::new(),
            &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.40")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains(&format!("customer{id}@juice-sh.op")));
    }
    let (st, blocked_drip) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/members/309",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "203.0.113.40")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!blocked_drip.contains("@juice-sh.op"));
    let parsed: serde_json::Value =
        serde_json::from_str(&blocked_drip).expect("degraded empty json");
    assert_eq!(parsed["data"], serde_json::json!([]));
    assert_eq!(running.metrics.response_blocked.load(Ordering::Relaxed), 1);

    // Scenario G: Distributed unauthenticated route circuit breaker on isolated `/api/profiles/:id`.
    // 4 fresh IPs each fetch 8 unique emails (< 10 per IP so none trip `source_drip`); together
    // they reach 32 >= 30 across 4 >= 3 IPs, tripping `route_drip` so a brand-new 5th IP
    // `198.51.100.55` is masked on its VERY FIRST hit, while `/rest/user/whoami` stays unmasked.
    for src in 1..=4usize {
        let ip = format!("198.51.100.{}", 50 + src);
        for j in 1..=8usize {
            let id = src * 1000 + j;
            let path = format!("/api/profiles/{id}");
            let (st, _) = send_text_headers(
                running.addr,
                Method::GET,
                &path,
                Vec::new(),
                &[("host", "shop.example.com"), ("x-real-ip", &ip)],
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
    }
    let (st, first_hit_masked) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/profiles/9999",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.55")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !first_hit_masked.contains("@juice-sh.op"),
        "tripped route circuit breaker must mask brand-new IP on first hit: {first_hit_masked}"
    );
    assert!(first_hit_masked.contains("c***@***.invalid"));

    let (st, unrelated_whoami) = send_text_headers(
        running.addr,
        Method::GET,
        "/rest/user/whoami",
        Vec::new(),
        &[("host", "shop.example.com"), ("x-real-ip", "198.51.100.55")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(unrelated_whoami.contains("owner@juice-sh.op"));

    running.stop().await;
    upstream_task.abort();
}

#[tokio::test]
async fn user_directory_dlp_masks_tiered_blocks_all_and_honors_modes_and_operators() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind user directory upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| async move {
                    let count = if request.uri().path() == "/api/Users-small" {
                        4
                    } else {
                        12
                    };
                    let rows: Vec<serde_json::Value> = (0..count)
                        .map(|index| {
                            serde_json::json!({
                                "id": index + 1,
                                "email": format!("user{index}@example.test"),
                                "username": format!("user{index}"),
                                "role": if index == 0 { "admin" } else { "customer" },
                                "deluxeToken": format!("token{index}"),
                                "lastLoginIp": "203.0.113.10",
                                "isActive": true
                            })
                        })
                        .collect();
                    let body = serde_json::to_vec(&serde_json::json!({
                        "status": "success",
                        "data": rows
                    }))
                    .expect("json body");
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .expect("response");
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    let base = |extra: &str| {
        format!(
            "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  allowlist: [198.51.100.5]
limits:
  response_dlp:
    email: {{ mode: off }}
{extra}categories: []
"
        )
    };

    // Default tiered policy masks unengaged non-operators while exempting allowlisted operators.
    let default_config = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  allowlist: [198.51.100.5]
limits:
  response_dlp:
    email: {{ mode: off }}
    user_directory: {{ min_records: 10 }}
categories: []
"
    );
    let running = start_kunato(&default_config).await;
    let (st, body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("masked json");
    let rows = parsed["data"].as_array().expect("data rows");
    assert_eq!(rows.len(), 12);
    assert_eq!(rows[0]["email"], "***");
    assert_eq!(rows[0]["username"], "***");
    assert_eq!(rows[0]["role"], "***");
    assert_eq!(rows[0]["deluxeToken"], "***");
    assert_eq!(rows[0]["lastLoginIp"], "***");
    assert_eq!(rows[0]["isActive"], true);
    assert!(!body.contains("@example.test"));
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 1);

    let (st, operator_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "198.51.100.5")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(operator_body.contains("user0@example.test"));
    assert!(operator_body.contains("\"role\":\"admin\""));

    let (st, small_body) = send_text_headers(
        running.addr,
        Method::GET,
        "/api/Users-small",
        Vec::new(),
        &[("x-real-ip", "203.0.113.11")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(small_body.contains("user0@example.test"));
    running.stop().await;

    // scope: all blocks non-operators; `mode: log` only logs and `mode: off` disables.
    let all_running = start_kunato(&base(
        "    user_directory: { scope: all, min_records: 10 }\n",
    ))
    .await;
    let (st, _) = send_text_headers(
        all_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        all_running.metrics.response_blocked.load(Ordering::Relaxed),
        1
    );
    let (st, _) = send_text_headers(
        all_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "198.51.100.5")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    all_running.stop().await;

    let log_running = start_kunato(&base(
        "    user_directory: { mode: log, min_records: 10 }\n",
    ))
    .await;
    let (st, raw_body) = send_text_headers(
        log_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(raw_body.contains("user0@example.test"));
    assert_eq!(
        log_running.metrics.response_logged.load(Ordering::Relaxed),
        1
    );
    log_running.stop().await;

    let off_running = start_kunato(&base(
        "    user_directory: { mode: off, min_records: 10 }\n",
    ))
    .await;
    let (st, raw_body) = send_text_headers(
        off_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(raw_body.contains("user0@example.test"));
    off_running.stop().await;

    let detection_running = start_kunato(&format!(
        "mode: detection\n{}",
        base("    user_directory: { min_records: 10 }\n")
    ))
    .await;
    let (st, raw_body) = send_text_headers(
        detection_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(raw_body.contains("user0@example.test"));
    assert_eq!(
        detection_running
            .metrics
            .response_detected
            .load(Ordering::Relaxed),
        1
    );
    detection_running.stop().await;

    // A truncated JSON prefix that already shows enough user records fails
    // closed to a block when the complete body cannot be masked.
    let truncated_running = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  max_response_body_bytes: 512
  response_dlp:
    email: {{ mode: off }}
    user_directory: {{ min_records: 2 }}
categories: []
"
    ))
    .await;
    let (st, _) = send_text_headers(
        truncated_running.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        truncated_running
            .metrics
            .response_blocked
            .load(Ordering::Relaxed),
        1
    );
    truncated_running.stop().await;

    upstream_task.abort();
}

#[tokio::test]
async fn user_directory_dlp_covers_websocket_server_frames() {
    let mut users = Vec::new();
    for index in 0..12 {
        users.push(serde_json::json!({
            "id": index + 1,
            "email": format!("user{index}@example.test"),
            "username": format!("user{index}"),
            "role": "customer",
            "profile": {
                "phone": format!("555-{index:04}"),
                "backupEmail": format!("backup{index}@example.test")
            }
        }));
    }
    let server_payload = serde_json::to_vec(&serde_json::json!({
        "status": "success",
        "data": users,
        "contacts": [
            "contact0@example.test",
            "contact1@example.test",
            "contact2@example.test",
            "contact3@example.test",
            "contact4@example.test",
            "contact5@example.test"
        ]
    }))
    .expect("server frame json");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws user-directory upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_payload = server_payload.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |mut req: Request<Incoming>| {
                    let server_payload = server_payload.clone();
                    async move {
                        assert_eq!(req.uri().path(), "/ws-users");
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                        resp.headers_mut()
                            .insert("connection", HeaderValue::from_static("Upgrade"));
                        resp.headers_mut()
                            .insert("upgrade", HeaderValue::from_static("websocket"));
                        resp.headers_mut()
                            .insert("sec-websocket-accept", HeaderValue::from_static("kunato"));
                        let on_upgrade = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let Ok(upgraded) = on_upgrade.await else {
                                return;
                            };
                            let mut upgraded = TokioIo::new(upgraded);
                            let frame = {
                                let mut frame = vec![0x81];
                                if server_payload.len() <= 125 {
                                    frame.push(server_payload.len() as u8);
                                } else {
                                    frame.push(126);
                                    frame.extend_from_slice(
                                        &(server_payload.len() as u16).to_be_bytes(),
                                    );
                                }
                                frame.extend_from_slice(&server_payload);
                                frame
                            };
                            let _ = upgraded.write_all(&frame).await;
                            let mut sink = [0u8; 64];
                            let _ = upgraded.read(&mut sink).await;
                        });
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let config = format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
protection:
  enabled: true
  allowlist: [198.51.100.59]
  requests_per_second: 1000
  burst: 1000
limits:
  response_dlp:
    user_directory: {{ min_records: 10 }}
categories: []
"
    );
    let running = start_kunato(&config).await;

    let (handshake, mut operator_ws) = websocket_handshake_with_headers(
        running.addr,
        "/ws-users",
        &[("x-real-ip", "198.51.100.59")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut operator_ws).await;
    assert_eq!(opcode, 0x1);
    let raw = String::from_utf8(payload).expect("operator ws utf8");
    assert!(raw.contains("user0@example.test"));
    assert!(raw.contains("contact0@example.test"));

    let (handshake, mut benign_ws) = websocket_handshake_with_headers(
        running.addr,
        "/ws-users",
        &[("x-real-ip", "203.0.113.60")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut benign_ws).await;
    assert_eq!(opcode, 0x1);
    let masked = String::from_utf8(payload).expect("masked ws utf8");
    assert!(!masked.contains("user0@example.test"));
    assert!(!masked.contains("contact0@example.test"));
    assert!(!masked.contains("backup0@example.test"));
    assert!(masked.contains("***@***.invalid"));
    assert!(masked.contains("\"phone\":\"***\""));
    let parsed: serde_json::Value = serde_json::from_str(&masked).expect("valid masked ws json");
    assert_eq!(parsed["data"][0]["email"], "***");
    assert_eq!(parsed["data"][0]["profile"]["backupEmail"], "***");
    assert_eq!(parsed["data"].as_array().expect("rows").len(), 12);
    assert_eq!(running.metrics.response_masked.load(Ordering::Relaxed), 1);
    running.stop().await;

    let blocked = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    email: {{ mode: off }}
    user_directory: {{ scope: all, min_records: 10 }}
categories: []
"
    ))
    .await;
    let (handshake, mut blocked_ws) = websocket_handshake_with_headers(
        blocked.addr,
        "/ws-users",
        &[("x-real-ip", "203.0.113.61")],
    )
    .await;
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let (opcode, payload) = read_server_frame(&mut blocked_ws).await;
    assert_eq!(opcode, 0x8, "expected WebSocket close frame");
    assert_eq!(&payload[..2], &1008u16.to_be_bytes());
    assert!(String::from_utf8_lossy(&payload[2..]).contains("response-dlp/user-directory-bulk"));
    assert_eq!(blocked.metrics.response_blocked.load(Ordering::Relaxed), 1);
    blocked.stop().await;

    upstream_task.abort();
}

#[tokio::test]
async fn user_directory_dlp_composes_with_email_metrics_and_encoding_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind composition upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| async move {
                    let rows: Vec<serde_json::Value> = (0..12)
                        .map(|index| {
                            serde_json::json!({
                                "id": index + 1,
                                "email": format!("user{index}@example.test"),
                                "username": format!("user{index}"),
                                "role": "customer",
                                "profile": {
                                    "phone": format!("555-{index:04}"),
                                    "backupEmail": format!("backup{index}@example.test")
                                }
                            })
                        })
                        .collect();
                    let mut payload = serde_json::json!({
                        "status": "success",
                        "data": rows
                    });
                    if request.uri().path() == "/api/Users-extra" {
                        payload["contacts"] = serde_json::json!([
                            "contact0@example.test",
                            "contact1@example.test",
                            "contact2@example.test",
                            "contact3@example.test",
                            "contact4@example.test",
                            "contact5@example.test"
                        ]);
                        payload["backupEmail"] = serde_json::json!("owner-backup@example.test");
                    }
                    let body = serde_json::to_vec(&payload).expect("json body");
                    let encoded = request.uri().path() == "/api/Users-encoded";
                    let mut builder = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json");
                    if encoded {
                        builder = builder.header("content-encoding", "compress");
                    }
                    let response = builder
                        .body(Full::new(Bytes::from(body)))
                        .expect("response");
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    // Both DLP layers mask on the same response; external emails still receive
    // email masking, and response_masked counts the response only once.
    let both = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    user_directory: {{ min_records: 10 }}
categories: []
"
    ))
    .await;
    let (st, body) = send_text_headers(
        both.addr,
        Method::GET,
        "/api/Users-extra",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("masked json");
    assert_eq!(parsed["data"][0]["email"], "***");
    assert_eq!(parsed["data"][0]["profile"]["phone"], "***");
    assert_eq!(parsed["data"][0]["profile"]["backupEmail"], "***");
    assert!(!body.contains("user0@example.test"));
    assert!(!body.contains("contact0@example.test"));
    assert!(!body.contains("owner-backup@example.test"));
    assert!(body.contains("***@***.invalid"));
    assert_eq!(both.metrics.response_masked.load(Ordering::Relaxed), 1);
    both.stop().await;

    // A stronger email BLOCK policy is not bypassed by user_directory masking.
    let blocked = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    email: {{ scope: all }}
    user_directory: {{ min_records: 10 }}
categories: []
"
    ))
    .await;
    let (st, _) = send_text_headers(
        blocked.addr,
        Method::GET,
        "/api/Users",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(blocked.metrics.response_blocked.load(Ordering::Relaxed), 1);
    assert_eq!(blocked.metrics.response_masked.load(Ordering::Relaxed), 0);
    blocked.stop().await;

    // Global detection mode counts one response once even when both DLP policies match.
    let detected = start_kunato(&format!(
        "mode: detection
listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    user_directory: {{ min_records: 10 }}
categories: []
"
    ))
    .await;
    let (st, body) = send_text_headers(
        detected.addr,
        Method::GET,
        "/api/Users-extra",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("user0@example.test"));
    assert_eq!(
        detected.metrics.response_detected.load(Ordering::Relaxed),
        1
    );
    detected.stop().await;

    // Mode log also counts the response once across both policies.
    let logged = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    email: {{ mode: log }}
    user_directory: {{ mode: log, min_records: 10 }}
categories: []
"
    ))
    .await;
    let (st, body) = send_text_headers(
        logged.addr,
        Method::GET,
        "/api/Users-extra",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("user0@example.test"));
    assert_eq!(logged.metrics.response_logged.load(Ordering::Relaxed), 1);
    logged.stop().await;

    // An unsupported Content-Encoding on a JSON response fails closed under
    // user_directory enforcement, while log/detection-only modes still pass through.
    let encoded = start_kunato(&format!(
        "listen: 127.0.0.1:0
upstream: http://{upstream}
client_ip: {{ trusted_proxies: [127.0.0.1], header: x-real-ip }}
limits:
  response_dlp:
    email: {{ mode: off }}
    user_directory: {{ min_records: 10 }}
categories: []
"
    ))
    .await;
    let (st, _) = send_text_headers(
        encoded.addr,
        Method::GET,
        "/api/Users-encoded",
        Vec::new(),
        &[("x-real-ip", "203.0.113.10")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    encoded.stop().await;

    upstream_task.abort();
}
