//! Read-only console HTTP and SSE delivery.

mod assets;
mod auth;
mod dto;

pub use auth::{SESSION_COOKIE_PLAIN, SESSION_COOKIE_TLS};
pub use dto::ASN_STALE_MS;

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{Console, ConsoleTls};
use crate::console::HistoryQuery;
use crate::console::asn::AsnDb;
use crate::console::collector::HistoryReader;
use crate::console::edr::EdrView;
use crate::console::rdap::RdapService;
use crate::decoy::telemetry::AdaptivityTier;
use crate::error::Error;
use crate::geoip::GeoIp;
use crate::proxy::server::drain_connections;
use crate::proxy::{BodyExt, BoxError, ProxyBody, full_body};

use super::history_store::system_time_ms;
use super::runtime::LiveState;
use auth::{Auth, BearerAuth, Login, session_cookie_name};

const MAX_CONNECTIONS: usize = 128;
const MAX_CONNECTIONS_PER_IP: usize = 16;
const MAX_DENIED_CONNECTIONS: usize = 16;
const MAX_LIVE_STREAMS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_GRACE: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT: Duration = Duration::from_secs(15);
const MAX_LOGIN_BODY: usize = 4 * 1024;
const MAX_QUERY_BYTES: usize = 1024;
const MAX_HISTORY_LIMIT: usize = 128;
const MAX_CORRELATION_LIMIT: usize = 128;
const MAX_DECEPTION_LIMIT: usize = 128;
const DEFAULT_DECEPTION_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
const STREAM_CHANNEL: usize = 8;
/// A subscriber whose bounded channel stays full this long is disconnected.
const SLOW_STREAM_TIMEOUT: Duration = Duration::from_secs(120);
const CSP: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// A bound console listener.
pub struct ConsoleServer {
    listener: TcpListener,
    context: Arc<Context>,
}

struct Context {
    console: Console,
    live: watch::Receiver<Option<Arc<LiveState>>>,
    edr: watch::Receiver<Option<Arc<EdrView>>>,
    reader: HistoryReader,
    geoip: Arc<GeoIp>,
    asn: Arc<AsnDb>,
    rdap: Arc<RdapService>,
    auth: Option<Arc<Auth>>,
    tls: Option<TlsState>,
    live_slots: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
}

#[derive(Clone)]
struct Connection {
    context: Arc<Context>,
    peer: SocketAddr,
    tls: bool,
}

/// The server-side session bound to one live stream. Bearer-token clients and
/// an authentication-disabled console have no session, so all fields are
/// `None` and the stream is bounded only by shutdown.
struct SessionGuard {
    auth: Option<Arc<Auth>>,
    session: Option<String>,
    expiry: Option<Instant>,
}

/// Pre-bound listener and one-shot startup material loaded synchronously in
/// Stage 1 before Stage 2 removes the configuration file, `console-token`
/// parent, GeoIP/ASN databases, and CA directories from the Landlock domain.
pub struct PreparedConsoleServer {
    listener: std::net::TcpListener,
    auth: Option<Arc<Auth>>,
    tls: Option<TlsState>,
    asn: Arc<AsnDb>,
    rdap_roots: Option<Arc<rustls::RootCertStore>>,
}

impl ConsoleServer {
    pub fn prepare_sync(console: &Console) -> Result<PreparedConsoleServer, Error> {
        let listener = crate::proxy::server::bind_tcp_std(console.listen, false)?;
        let auth = match &console.auth {
            Some(auth) => Some(Arc::new(Auth::load(&auth.token_file)?)),
            None => None,
        };
        let tls = match &console.tls {
            Some(tls) => Some(TlsState::load_sync(tls)?),
            None => None,
        };
        let asn = Arc::new(AsnDb::load(console.ip_info.asn_database.as_deref()));
        let rdap_roots = console
            .ip_info
            .rdap
            .enabled
            .then(|| crate::tls_roots::load_native_roots("rdap"));
        Ok(PreparedConsoleServer {
            listener,
            auth,
            tls,
            asn,
            rdap_roots,
        })
    }

    pub fn from_prepared(
        console: &Console,
        prepared: PreparedConsoleServer,
        live: watch::Receiver<Option<Arc<LiveState>>>,
        edr: watch::Receiver<Option<Arc<EdrView>>>,
        reader: HistoryReader,
        geoip: Arc<GeoIp>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Self, Error> {
        let listener = TcpListener::from_std(prepared.listener).map_err(|source| Error::Bind {
            addr: console.listen.to_string(),
            source,
        })?;
        let rdap = match prepared.rdap_roots {
            Some(roots) => Arc::new(RdapService::with_roots(console.ip_info.rdap, roots)),
            None => Arc::new(RdapService::new(console.ip_info.rdap)),
        };
        Ok(Self {
            listener,
            context: Arc::new(Context {
                console: console.clone(),
                live,
                edr,
                reader,
                geoip,
                asn: prepared.asn,
                rdap,
                auth: prepared.auth,
                tls: prepared.tls,
                live_slots: Arc::new(Semaphore::new(MAX_LIVE_STREAMS)),
                shutdown,
            }),
        })
    }

    pub async fn bind(
        console: &Console,
        live: watch::Receiver<Option<Arc<LiveState>>>,
        edr: watch::Receiver<Option<Arc<EdrView>>>,
        reader: HistoryReader,
        geoip: Arc<GeoIp>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Self, Error> {
        let listener = TcpListener::bind(console.listen)
            .await
            .map_err(|source| Error::Bind {
                addr: console.listen.to_string(),
                source,
            })?;
        let auth = match &console.auth {
            Some(auth) => Some(Arc::new(Auth::load(&auth.token_file)?)),
            None => None,
        };
        let tls = match &console.tls {
            Some(tls) => Some(TlsState::load(tls).await?),
            None => None,
        };
        let asn = Arc::new(AsnDb::load(console.ip_info.asn_database.as_deref()));
        let rdap = Arc::new(RdapService::new(console.ip_info.rdap));
        Ok(Self {
            listener,
            context: Arc::new(Context {
                console: console.clone(),
                live,
                edr,
                reader,
                geoip,
                asn,
                rdap,
                auth,
                tls,
                live_slots: Arc::new(Semaphore::new(MAX_LIVE_STREAMS)),
                shutdown,
            }),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let peer_limit = Arc::new(PeerConnectionLimiter::new(MAX_CONNECTIONS_PER_IP));
        let denied = Arc::new(Semaphore::new(MAX_DENIED_CONNECTIONS));
        let mut connections = JoinSet::new();
        let mut accept_backoff = crate::proxy::AcceptBackoff::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            accept_backoff.on_success();
                            if !peer_allowed(&self.context.console, peer.ip()) {
                                let Ok(permit) = Arc::clone(&denied).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                warn!(client = %peer, "console client denied by the source allowlist");
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let mut stream = stream;
                                    // Drain part of the request first: closing
                                    // with unread input would reset the
                                    // connection before the client sees 403.
                                    let mut buffer = [0u8; 1024];
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(250),
                                        stream.read(&mut buffer),
                                    )
                                    .await;
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                                    )
                                    .await;
                                    let _ = stream.shutdown().await;
                                });
                                continue;
                            }
                            let Some(peer_permit) = peer_limit.try_acquire(peer.ip()) else {
                                warn!(client = %peer, "console per-client connection limit exceeded");
                                drop(stream);
                                continue;
                            };
                            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                                warn!(client = %peer, "console connection limit exceeded");
                                drop(peer_permit);
                                drop(stream);
                                continue;
                            };
                            let connection = Connection {
                                context: self.context.clone(),
                                peer,
                                tls: self.context.tls.is_some(),
                            };
                            connections.spawn(serve_connection(stream, permit, peer_permit, connection));
                        }
                        Err(error) => {
                            let (sleep, should_log, suppressed) = accept_backoff.on_error(&error);
                            if should_log {
                                warn!(
                                    error = %error,
                                    suppressed,
                                    "failed to accept console connection"
                                );
                            }
                            if let Some(delay) = sleep {
                                tokio::select! {
                                    _ = tokio::time::sleep(delay) => {}
                                    changed = shutdown.changed() => {
                                        if changed.is_err() || *shutdown.borrow_and_update() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        debug!(error = %error, "console connection task failed");
                    }
                }
            }
        }
        drop(self.listener);
        drain_connections(&mut connections, CONNECTION_GRACE).await;
        info!("console listener stopped");
    }
}

struct PeerConnectionLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct PeerPermit {
    limiter: Arc<PeerConnectionLimiter>,
    ip: IpAddr,
}

impl PeerConnectionLimiter {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PeerPermit> {
        let ip = crate::protection::normalize_ip(ip);
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PeerPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.ip) {
            if *count <= 1 {
                counts.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Transport wrapper that aborts a console socket when a write, flush, or
/// shutdown stalls without making progress for `write_timeout`. Prevents
/// write-stalled public-asset or SSE clients from pinning connection permits.
struct WriteTimeoutIo<S> {
    inner: S,
    write_timeout: Duration,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> WriteTimeoutIo<S> {
    fn new(inner: S, write_timeout: Duration) -> Self {
        Self {
            inner,
            write_timeout,
            write_deadline: None,
        }
    }

    fn poll_write_deadline(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let timeout = self.write_timeout;
        let sleep = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.write_deadline = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "console response write timed out",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteTimeoutIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteTimeoutIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match self.poll_write_deadline(cx) {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) | Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.poll_write_deadline(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.poll_write_deadline(cx),
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
    _peer_permit: PeerPermit,
    connection: Connection,
) {
    if let Some(tls) = &connection.context.tls {
        let config = tls.config().await;
        let acceptor = TlsAcceptor::from(config);
        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
            Ok(Ok(stream)) => {
                let kx_group = stream
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|group| format!("{:?}", group.name()));
                debug!(
                    client = %connection.peer,
                    kx_group = kx_group.as_deref().unwrap_or("none"),
                    "console TLS handshake completed"
                );
                serve_http1(
                    TokioIo::new(WriteTimeoutIo::new(stream, WRITE_IDLE_TIMEOUT)),
                    connection,
                )
                .await
            }
            Ok(Err(error)) => {
                debug!(client = %connection.peer, error = %error, "console TLS handshake failed");
            }
            Err(_) => debug!(client = %connection.peer, "console TLS handshake timed out"),
        }
    } else {
        serve_http1(
            TokioIo::new(WriteTimeoutIo::new(stream, WRITE_IDLE_TIMEOUT)),
            connection,
        )
        .await;
    }
}

async fn serve_http1<I>(io: I, connection: Connection)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let connection = connection.clone();
        async move { handle(request, connection).await }
    });
    let result = http1::Builder::new()
        .keep_alive(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(io, service)
        .await;
    if let Err(error) = result {
        debug!(error = %error, "console connection closed with error");
    }
}

async fn handle(
    request: Request<Incoming>,
    connection: Connection,
) -> Result<Response<ProxyBody>, Infallible> {
    let tls = connection.tls;
    Ok(secure(route(request, connection).await, tls))
}

async fn route(request: Request<Incoming>, connection: Connection) -> Response<ProxyBody> {
    if has_forwarding_markers(request.headers()) {
        return text(
            StatusCode::BAD_REQUEST,
            "proxy forwarding headers are not accepted\n",
        );
    }
    if let Err(status) = host_allowed(&connection.context.console, request.headers()) {
        return text(status, status.canonical_reason().unwrap_or("rejected"));
    }

    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if let Some(allow) = allowed_methods(&path)
        && !allow
            .split(", ")
            .any(|candidate| candidate == method.as_str())
    {
        let mut response = text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(allow));
        return response;
    }

    let accepts_body = method == Method::POST && path == "/api/v1/session";
    if !accepts_body && has_request_body(request.headers()) {
        return text(
            StatusCode::BAD_REQUEST,
            "request bodies are not accepted on this route\n",
        );
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/login") => html(assets::LOGIN),
        ("GET", "/login.js") => script(assets::LOGIN_JS),
        ("GET", "/styles.css") => css(assets::STYLES),
        ("GET", "/favicon.svg") => svg(assets::FAVICON),
        ("GET" | "POST" | "DELETE", "/api/v1/session") => {
            session_route(method, request, &connection).await
        }
        _ => {
            match authorization(&connection, request.headers()) {
                Authorization::Allowed => {}
                Authorization::Denied => {
                    if path == "/" {
                        return redirect("/login");
                    }
                    return error_json(StatusCode::UNAUTHORIZED, "authentication required");
                }
                Authorization::Limited { retry_after_secs } => {
                    return too_many(retry_after_secs);
                }
            }
            match (method.as_str(), path.as_str()) {
                ("GET", "/") => html(assets::INDEX),
                ("GET", "/core.js") => script(assets::CORE_JS),
                ("GET", "/topology.js") => script(assets::TOPOLOGY_JS),
                ("GET", "/charts.js") => script(assets::CHARTS_JS),
                ("GET", "/edr.js") => script(assets::EDR_JS),
                ("GET", "/app.js") => script(assets::APP_JS),
                ("GET", "/world-map.js") => script(assets::WORLD_MAP_JS),
                ("GET", "/api/v1/health") => health(&connection),
                ("GET", "/api/v1/history") => history(request, &connection).await,
                ("GET", "/api/v1/correlations") => correlations(request, &connection).await,
                ("GET", "/api/v1/deception") => deception(request, &connection).await,
                ("GET", "/api/v1/edr") => edr(&connection),
                ("GET", "/api/v1/ip-info") => ip_info(request, &connection),
                ("GET", "/api/v1/rdap") => rdap(request, &connection).await,
                ("GET", "/api/v1/live") => live(request, &connection),
                _ => text(StatusCode::NOT_FOUND, "not found\n"),
            }
        }
    }
}

fn allowed_methods(path: &str) -> Option<&'static str> {
    match path {
        "/" | "/core.js" | "/topology.js" | "/charts.js" | "/edr.js" | "/app.js"
        | "/world-map.js" | "/login" | "/login.js" | "/styles.css" | "/favicon.svg" => Some("GET"),
        "/api/v1/health"
        | "/api/v1/history"
        | "/api/v1/correlations"
        | "/api/v1/deception"
        | "/api/v1/edr"
        | "/api/v1/ip-info"
        | "/api/v1/rdap"
        | "/api/v1/live" => Some("GET"),
        "/api/v1/session" => Some("GET, POST, DELETE"),
        _ => None,
    }
}

fn health(connection: &Connection) -> Response<ProxyBody> {
    let state = connection.context.live.borrow().clone();
    match dto::health(
        &connection.context.console,
        state.as_deref(),
        system_time_ms(),
    ) {
        Ok(json) => json_response(json),
        Err(_) => error_json(StatusCode::INTERNAL_SERVER_ERROR, "failed to encode health"),
    }
}

fn edr(connection: &Connection) -> Response<ProxyBody> {
    let view = connection.context.edr.borrow().clone();
    match dto::edr(
        &connection.context.console,
        view.as_deref(),
        system_time_ms(),
    ) {
        Ok(json) if json.len() <= dto::MAX_EDR_BYTES => json_response(json),
        Ok(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "EDR state exceeds the response budget",
        ),
        Err(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode EDR state",
        ),
    }
}

fn request_ip(request: &Request<Incoming>) -> Result<IpAddr, String> {
    let params = query_params(request.uri().query(), &["ip"])?;
    let Some(raw) = params.get("ip") else {
        return Err("missing query parameter `ip`".to_owned());
    };
    raw.parse()
        .map_err(|_| "`ip` must be an IPv4 or IPv6 address".to_owned())
}

fn ip_info(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    let address = match request_ip(&request) {
        Ok(address) => address,
        Err(message) => return bad_request(message),
    };
    let lookup = connection.context.asn.lookup(address);
    match dto::ip_info(address, &lookup, system_time_ms()) {
        Ok(json) if json.len() <= dto::MAX_IP_INFO_BYTES => json_response(json),
        Ok(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IP information exceeds the response budget",
        ),
        Err(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode IP information",
        ),
    }
}

async fn rdap(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    let address = match request_ip(&request) {
        Ok(address) => address,
        Err(message) => return bad_request(message),
    };
    let lookup = connection.context.rdap.lookup(address).await;
    match dto::rdap(address, &lookup, system_time_ms()) {
        Ok(json) if json.len() <= dto::MAX_RDAP_BYTES => json_response(json),
        Ok(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "RDAP information exceeds the response budget",
        ),
        Err(_) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode RDAP information",
        ),
    }
}

async fn history(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    let params = match query_params(
        request.uri().query(),
        &[
            "from_ms", "until_ms", "range_ms", "limit", "site", "revision",
        ],
    ) {
        Ok(params) => params,
        Err(message) => return bad_request(message),
    };
    let range_ms = match optional_u64(&params, "range_ms") {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    let (from_ms, until_ms) = match range_ms {
        Some(_) => {
            if params.contains_key("from_ms") || params.contains_key("until_ms") {
                return bad_request("`range_ms` cannot be combined with `from_ms` or `until_ms`");
            }
            (0, 0)
        }
        None => {
            let from_ms = match required_u64(&params, "from_ms") {
                Ok(value) => value,
                Err(message) => return bad_request(message),
            };
            let until_ms = match required_u64(&params, "until_ms") {
                Ok(value) => value,
                Err(message) => return bad_request(message),
            };
            (from_ms, until_ms)
        }
    };
    let limit = match optional_usize(&params, "limit", 24) {
        Ok(value) if (1..=MAX_HISTORY_LIMIT).contains(&value) => value,
        Ok(_) => return bad_request("`limit` must be between 1 and 128"),
        Err(message) => return bad_request(message),
    };
    let revision = match optional_u64(&params, "revision") {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    if params.contains_key("site") {
        return error_json(
            StatusCode::NOT_IMPLEMENTED,
            "per-site primary history is not implemented",
        );
    }
    let query = HistoryQuery {
        instance: connection.context.console.instance.clone(),
        site: None,
        from_ms,
        until_ms,
        range_ms,
        limit,
        revision,
    };
    match connection.context.reader.history(query).await {
        Ok(page) => match dto::history(&page, &connection.context.console.instance) {
            Ok((json, _, _)) => json_response(json),
            Err(_) => error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to encode history",
            ),
        },
        Err(crate::console::Error::HistoryChanged) => {
            error_json(StatusCode::CONFLICT, "history changed; restart the read")
        }
        Err(crate::console::Error::Busy | crate::console::Error::OperationTimeout) => {
            let mut response = error_json(StatusCode::SERVICE_UNAVAILABLE, "history is busy");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Err(crate::console::Error::Invalid(message)) => bad_request(message),
        Err(error) => {
            warn!(error = %error, "console history read failed");
            error_json(StatusCode::INTERNAL_SERVER_ERROR, "history is unavailable")
        }
    }
}

async fn correlations(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    let params = match query_params(
        request.uri().query(),
        &["from_ms", "until_ms", "limit", "credential_id"],
    ) {
        Ok(params) => params,
        Err(message) => return bad_request(message),
    };
    let from_ms = match required_u64(&params, "from_ms") {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    let until_ms = match required_u64(&params, "until_ms") {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    let limit = match optional_usize(&params, "limit", 24) {
        Ok(value) if (1..=MAX_CORRELATION_LIMIT).contains(&value) => value,
        Ok(_) => return bad_request("`limit` must be between 1 and 128"),
        Err(message) => return bad_request(message),
    };
    let credential_id = params.get("credential_id").map(|value| (*value).to_owned());
    if credential_id
        .as_ref()
        .is_some_and(|id| id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return bad_request("`credential_id` must be 32 hexadecimal digits");
    }
    let query = crate::console::correlations::CorrelationQuery {
        source: connection.context.console.instance.clone(),
        credential_id,
        from_ms,
        until_ms,
        limit,
    };
    match connection.context.reader.correlations(query).await {
        Ok(page) => match dto::correlations(&page) {
            Ok(json) if json.len() <= dto::MAX_CORRELATION_BYTES => json_response(json),
            Ok(_) => error_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "correlation page exceeds the response bound",
            ),
            Err(_) => error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to encode correlation evidence",
            ),
        },
        Err(crate::console::Error::Busy | crate::console::Error::OperationTimeout) => {
            let mut response = error_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "correlation reads are busy",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Err(crate::console::Error::Invalid(message)) => bad_request(message),
        Err(error) => {
            warn!(error = %error, "console correlation read failed");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "correlation evidence is unavailable",
            )
        }
    }
}

async fn deception(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    let params = match query_params(
        request.uri().query(),
        &["from_ms", "until_ms", "tier", "limit"],
    ) {
        Ok(params) => params,
        Err(message) => return bad_request(message),
    };
    let now_ms = system_time_ms();
    let until_ms = match optional_u64(&params, "until_ms") {
        Ok(Some(value)) => value,
        Ok(None) => now_ms.saturating_add(1),
        Err(message) => return bad_request(message),
    };
    let from_ms = match optional_u64(&params, "from_ms") {
        Ok(Some(value)) => value,
        Ok(None) => until_ms.saturating_sub(DEFAULT_DECEPTION_WINDOW_MS),
        Err(message) => return bad_request(message),
    };
    if from_ms >= until_ms {
        return bad_request("`from_ms` must be less than `until_ms`");
    }
    let tier = match params.get("tier").copied() {
        None => None,
        Some("blind") => Some(AdaptivityTier::Blind),
        Some("scripted") => Some(AdaptivityTier::Scripted),
        Some("adaptive") => Some(AdaptivityTier::Adaptive),
        Some(_) => return bad_request("`tier` must be one of: blind, scripted, adaptive"),
    };
    let limit = match optional_usize(&params, "limit", 32) {
        Ok(value) if (1..=MAX_DECEPTION_LIMIT).contains(&value) => value,
        Ok(_) => return bad_request("`limit` must be between 1 and 128"),
        Err(message) => return bad_request(message),
    };
    let query = crate::console::sessions::SessionQuery {
        source: connection.context.console.instance.clone(),
        from_ms,
        until_ms,
        tier,
        limit,
    };
    match connection.context.reader.sessions(query).await {
        Ok(page) => {
            match dto::deception(&page, &connection.context.geoip, now_ms, from_ms, until_ms) {
                Ok(json) if json.len() <= dto::MAX_DECEPTION_BYTES => json_response(json),
                Ok(_) => error_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "deception page exceeds the response bound",
                ),
                Err(_) => error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to encode deception sessions",
                ),
            }
        }
        Err(crate::console::Error::Busy | crate::console::Error::OperationTimeout) => {
            let mut response =
                error_json(StatusCode::SERVICE_UNAVAILABLE, "deception reads are busy");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Err(crate::console::Error::Invalid(message)) => bad_request(message),
        Err(error) => {
            warn!(error = %error, "console deception session read failed");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "deception sessions are unavailable",
            )
        }
    }
}

async fn session_route(
    method: Method,
    request: Request<Incoming>,
    connection: &Connection,
) -> Response<ProxyBody> {
    let Some(auth) = &connection.context.auth else {
        if method == Method::GET {
            return json_response(
                serde_json::to_vec(&serde_json::json!({
                    "enabled": false,
                    "authenticated": true,
                    "tls": connection.tls,
                }))
                .unwrap_or_default(),
            );
        }
        return error_json(StatusCode::CONFLICT, "authentication is not enabled");
    };
    if method == Method::GET {
        let authenticated = match authorization(connection, request.headers()) {
            Authorization::Allowed => true,
            Authorization::Denied => false,
            Authorization::Limited { retry_after_secs } => {
                return too_many(retry_after_secs);
            }
        };
        return json_response(
            serde_json::to_vec(&serde_json::json!({
                "enabled": true,
                "authenticated": authenticated,
                "tls": connection.tls,
            }))
            .unwrap_or_default(),
        );
    }
    if method == Method::DELETE {
        let name = session_cookie_name(connection.tls);
        if let Some(session) = session_cookie(request.headers(), name) {
            auth.revoke_session(session);
        }
        let mut response = json_response(br#"{"authenticated":false}"#.to_vec());
        response.headers_mut().insert(
            header::SET_COOKIE,
            cookie_header(name, "", connection.tls, Some(0)),
        );
        return response;
    }
    if method == Method::POST {
        return login(request, connection, auth).await;
    }
    text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n")
}

async fn login(
    request: Request<Incoming>,
    connection: &Connection,
    auth: &Auth,
) -> Response<ProxyBody> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !content_type.starts_with("application/json") {
        return error_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        );
    }
    let body = match tokio::time::timeout(
        HEADER_TIMEOUT,
        read_body(request.into_body(), MAX_LOGIN_BODY),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(status)) => {
            return error_json(status, "login body is not acceptable");
        }
        Err(_) => {
            return error_json(StatusCode::REQUEST_TIMEOUT, "login body timed out");
        }
    };
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LoginBody {
        token: String,
    }
    let Ok(LoginBody { token }) = serde_json::from_slice::<LoginBody>(&body) else {
        return bad_request("invalid login body");
    };
    match auth.login(connection.peer.ip(), &token, Instant::now()) {
        Login::Accepted(session) => {
            info!(client = %connection.peer, "console login succeeded");
            let name = session_cookie_name(connection.tls);
            let mut response = json_response(br#"{"authenticated":true}"#.to_vec());
            response.headers_mut().insert(
                header::SET_COOKIE,
                cookie_header(name, &session, connection.tls, None),
            );
            response
        }
        Login::Rejected => {
            warn!(client = %connection.peer, "console login failed");
            error_json(StatusCode::UNAUTHORIZED, "authentication failed")
        }
        Login::TooMany { retry_after_secs } => too_many(retry_after_secs),
    }
}

fn live(request: Request<Incoming>, connection: &Connection) -> Response<ProxyBody> {
    if request.uri().query().is_some() {
        return bad_request("query parameters are not accepted");
    }
    let last_event_id = request
        .headers()
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 256)
        .map(str::to_owned);
    let (session_guard, revocations) = match &connection.context.auth {
        Some(auth) => {
            let name = session_cookie_name(connection.tls);
            if let Some(session) = session_cookie(request.headers(), name)
                && let Some(expiry) = auth.session_expiry(session, Instant::now())
            {
                (
                    SessionGuard {
                        auth: Some(Arc::clone(auth)),
                        session: Some(session.to_owned()),
                        expiry: Some(expiry),
                    },
                    Some(auth.subscribe_revocations()),
                )
            } else if bearer(request.headers())
                .is_some_and(|token| auth.token_matches(token.as_bytes()))
            {
                // The operator token authenticates without a session. It has
                // no server-side expiry to enforce.
                (
                    SessionGuard {
                        auth: None,
                        session: None,
                        expiry: None,
                    },
                    None,
                )
            } else {
                return error_json(StatusCode::UNAUTHORIZED, "authentication required");
            }
        }
        None => (
            SessionGuard {
                auth: None,
                session: None,
                expiry: None,
            },
            None,
        ),
    };
    let Ok(permit) = Arc::clone(&connection.context.live_slots).try_acquire_owned() else {
        return error_json(StatusCode::SERVICE_UNAVAILABLE, "too many live streams");
    };
    let (tx, rx) = mpsc::channel::<Frame<Bytes>>(STREAM_CHANNEL);
    let live = connection.context.live.clone();
    let shutdown = connection.context.shutdown.clone();
    let console = connection.context.console.clone();
    tokio::spawn(async move {
        let _permit = permit;
        stream_state(
            console,
            live,
            shutdown,
            tx,
            last_event_id,
            session_guard,
            revocations,
        )
        .await;
    });
    let mut response = Response::new(ChannelBody { receiver: rx }.boxed());
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

async fn stream_state(
    console: Console,
    mut live: watch::Receiver<Option<Arc<LiveState>>>,
    mut shutdown: watch::Receiver<bool>,
    tx: mpsc::Sender<Frame<Bytes>>,
    resume_id: Option<String>,
    session_guard: SessionGuard,
    mut revocations: Option<watch::Receiver<u64>>,
) {
    if !session_allowed(&session_guard) {
        return;
    }
    if tx
        .try_send(Frame::data(Bytes::from_static(b"retry: 3000\n\n")))
        .is_err()
    {
        return;
    }
    let mut last_generation: Option<String> = None;
    let mut blocked_since: Option<tokio::time::Instant> = None;
    let mut first = true;
    if !send_state(
        &tx,
        &console,
        &mut live,
        &resume_id,
        first,
        &mut last_generation,
        &mut blocked_since,
    ) {
        return;
    }
    first = false;
    let mut heartbeat =
        tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    loop {
        if *shutdown.borrow() || !session_allowed(&session_guard) {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
            _ = session_revoked(&mut revocations) => {
                if !session_allowed(&session_guard) {
                    debug!("console live stream closed: session revoked or expired");
                    break;
                }
            }
            _ = heartbeat.tick() => {
                if !session_allowed(&session_guard) {
                    debug!("console live stream closed: session expired");
                    break;
                }
                if blocked_since.is_some_and(|since| since.elapsed() >= SLOW_STREAM_TIMEOUT) {
                    debug!("console live stream closed: subscriber is not reading");
                    break;
                }
                if matches!(
                    admit(
                        &tx,
                        Frame::data(Bytes::from_static(b": keepalive\n\n")),
                        &mut blocked_since
                    ),
                    Delivery::Closed
                ) {
                    break;
                }
            }
            changed = live.changed() => {
                if changed.is_err() {
                    break;
                }
                if !session_allowed(&session_guard) {
                    debug!("console live stream closed: session revoked or expired");
                    break;
                }
                if !send_state(
                    &tx,
                    &console,
                    &mut live,
                    &resume_id,
                    first,
                    &mut last_generation,
                    &mut blocked_since,
                ) {
                    break;
                }
            }
        }
    }
}

fn session_allowed(session_guard: &SessionGuard) -> bool {
    let (Some(auth), Some(session)) = (&session_guard.auth, &session_guard.session) else {
        // Authentication is disabled, or the request presented the operator
        // token instead of a session.
        return true;
    };
    let now = Instant::now();
    if session_guard.expiry.is_none_or(|expiry| expiry <= now) {
        return false;
    }
    auth.validate_session(session, now)
}

/// Wait until any session is revoked. The stream revalidates its own session
/// after every wake-up, so a logout closes exactly the affected streams.
async fn session_revoked(revocations: &mut Option<watch::Receiver<u64>>) {
    match revocations {
        Some(receiver) => {
            let _ = receiver.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Send the current state. Returns false when the subscriber is gone.
fn send_state(
    tx: &mpsc::Sender<Frame<Bytes>>,
    console: &Console,
    live: &mut watch::Receiver<Option<Arc<LiveState>>>,
    resume_id: &Option<String>,
    first: bool,
    last_generation: &mut Option<String>,
    blocked_since: &mut Option<tokio::time::Instant>,
) -> bool {
    let Some(state) = live.borrow_and_update().clone() else {
        if first {
            let payload = dto::health(console, None, system_time_ms()).unwrap_or_default();
            let mut frame = Vec::with_capacity(payload.len() + 32);
            frame.extend_from_slice(b"event: pending\ndata: ");
            frame.extend_from_slice(&payload);
            frame.extend_from_slice(b"\n\n");
            return !matches!(
                admit(tx, Frame::data(Bytes::from(frame)), blocked_since),
                Delivery::Closed
            );
        }
        return true;
    };
    let Some(snapshot) = &state.snapshot else {
        return true;
    };
    let id = format!("{}:{}", snapshot.source.generation, snapshot.sequence);
    let generation = snapshot.source.generation.clone();
    let generation_changed = last_generation
        .as_deref()
        .is_some_and(|previous| previous != generation);
    let replayed = if first {
        resume_id.as_deref().is_none_or(|value| value == id)
    } else {
        !generation_changed
    };
    let Ok(payload) = dto::state(console, &state, replayed, generation_changed) else {
        return true;
    };
    let mut frame = Vec::with_capacity(payload.len() + 64);
    frame.extend_from_slice(b"event: state\nid: ");
    frame.extend_from_slice(id.as_bytes());
    frame.extend_from_slice(b"\ndata: ");
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(b"\n\n");
    // Mark the generation as delivered only when the frame actually left the
    // queue; a dropped frame must keep reporting `generation_changed` on the
    // next successful send.
    match admit(tx, Frame::data(Bytes::from(frame)), blocked_since) {
        Delivery::Sent => {
            *last_generation = Some(generation);
            true
        }
        Delivery::Dropped => true,
        Delivery::Closed => false,
    }
}

/// Try to queue one frame. A full channel drops this frame instead of growing
/// memory or blocking collection; the next state carries absolute values.
enum Delivery {
    Sent,
    Dropped,
    Closed,
}

fn admit(
    tx: &mpsc::Sender<Frame<Bytes>>,
    frame: Frame<Bytes>,
    blocked_since: &mut Option<tokio::time::Instant>,
) -> Delivery {
    match tx.try_send(frame) {
        Ok(()) => {
            *blocked_since = None;
            Delivery::Sent
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            blocked_since.get_or_insert_with(tokio::time::Instant::now);
            Delivery::Dropped
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Delivery::Closed,
    }
}

struct ChannelBody {
    receiver: mpsc::Receiver<Frame<Bytes>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.receiver.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

/// The result of the route-level credential check. A bearer presentation is
/// rate-limited before token verification against the same per-address limiter
/// as failed logins so a limited source cannot use bearer routes as a token
/// oracle. An already-established valid session cookie continues to work.
enum Authorization {
    Allowed,
    Denied,
    Limited { retry_after_secs: u64 },
}

fn authorization(connection: &Connection, headers: &HeaderMap) -> Authorization {
    let Some(auth) = &connection.context.auth else {
        return Authorization::Allowed;
    };
    let now = Instant::now();
    if session_cookie(headers, session_cookie_name(connection.tls))
        .is_some_and(|session| auth.validate_session(session, now))
    {
        return Authorization::Allowed;
    }
    if let Some(token) = bearer(headers) {
        return match auth.authenticate_bearer(connection.peer.ip(), token, now) {
            BearerAuth::Accepted => Authorization::Allowed,
            BearerAuth::Rejected => Authorization::Denied,
            BearerAuth::TooMany { retry_after_secs } => Authorization::Limited { retry_after_secs },
        };
    }
    Authorization::Denied
}

fn too_many(retry_after_secs: u64) -> Response<ProxyBody> {
    let mut response = error_json(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts");
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

fn session_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == name && !value.is_empty()).then_some(value)
        })
}

fn cookie_header(name: &str, value: &str, tls: bool, max_age: Option<u64>) -> HeaderValue {
    let mut cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict");
    if tls {
        cookie.push_str("; Secure");
    }
    if let Some(age) = max_age {
        cookie.push_str(&format!("; Max-Age={age}"));
    }
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static("invalid"))
}

fn peer_allowed(console: &Console, peer: IpAddr) -> bool {
    let peer = crate::protection::normalize_ip(peer);
    if console.allowed_clients.is_empty() {
        return peer.is_loopback();
    }
    console.allowed_clients.iter().any(|network| {
        network.contains(peer)
            || network
                .to_ipv4_mapped()
                .is_some_and(|network| network.contains(peer))
    })
}

fn host_allowed(console: &Console, headers: &HeaderMap) -> Result<(), StatusCode> {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(value) = values.next() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Ok(value) = value.to_str() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let value = value.trim();
    if crate::allowed_hosts::normalized_authority(value).is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    match &console.allowed_hosts {
        Some(hosts) if !hosts.matches(value) => Err(StatusCode::MISDIRECTED_REQUEST),
        Some(_) => Ok(()),
        None if crate::allowed_hosts::is_loopback_authority(value) => Ok(()),
        None => Err(StatusCode::MISDIRECTED_REQUEST),
    }
}

fn has_request_body(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > 0)
}

fn has_forwarding_markers(headers: &HeaderMap) -> bool {
    ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"]
        .iter()
        .any(|name| headers.contains_key(*name))
}

fn query_params<'a>(
    query: Option<&'a str>,
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, String> {
    crate::query::strict_params(query, allowed, MAX_QUERY_BYTES)
}

fn required_u64(params: &BTreeMap<&str, &str>, name: &str) -> Result<u64, String> {
    match params.get(name) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("`{name}` must be a non-negative integer")),
        None => Err(format!("missing query parameter `{name}`")),
    }
}

fn optional_u64(params: &BTreeMap<&str, &str>, name: &str) -> Result<Option<u64>, String> {
    match params.get(name) {
        Some(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("`{name}` must be a non-negative integer")),
        None => Ok(None),
    }
}

fn optional_usize(
    params: &BTreeMap<&str, &str>,
    name: &str,
    default: usize,
) -> Result<usize, String> {
    match params.get(name) {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| format!("`{name}` must be a non-negative integer")),
        None => Ok(default),
    }
}

async fn read_body(mut body: Incoming, limit: usize) -> Result<Vec<u8>, StatusCode> {
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

fn secure(mut response: Response<ProxyBody>, tls: bool) -> Response<ProxyBody> {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    if tls {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

fn json_response(json: Vec<u8>) -> Response<ProxyBody> {
    let mut response = Response::new(full_body(json));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error_json(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let body = serde_json::to_vec(&serde_json::json!({"error": message})).unwrap_or_default();
    let mut response = json_response(body);
    *response.status_mut() = status;
    response
}

fn bad_request(message: impl Into<String>) -> Response<ProxyBody> {
    error_json(StatusCode::BAD_REQUEST, &message.into())
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<ProxyBody> {
    let mut response = Response::new(full_body(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn redirect(location: &'static str) -> Response<ProxyBody> {
    let mut response = text(StatusCode::FOUND, "");
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(location));
    response
}

fn html(body: &'static str) -> Response<ProxyBody> {
    asset(body, "text/html; charset=utf-8")
}

fn css(body: &'static str) -> Response<ProxyBody> {
    asset(body, "text/css; charset=utf-8")
}

fn script(body: &'static str) -> Response<ProxyBody> {
    asset(body, "text/javascript; charset=utf-8")
}

fn svg(body: &'static str) -> Response<ProxyBody> {
    asset(body, "image/svg+xml")
}

fn asset(body: &'static str, content_type: &'static str) -> Response<ProxyBody> {
    let mut response = Response::new(full_body(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

struct TlsState {
    cert_file: PathBuf,
    key_file: Option<PathBuf>,
    inner: tokio::sync::Mutex<TlsInner>,
}

struct TlsInner {
    config: Arc<rustls::ServerConfig>,
    stamp: Stamp,
    attempted: Instant,
}

#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    cert: FileStamp,
    key: Option<FileStamp>,
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl TlsState {
    fn load_sync(tls: &ConsoleTls) -> Result<Self, Error> {
        let config =
            crate::proxy::tls::load_console_server_config(&tls.cert_file, tls.key_file.as_deref())?;
        let stamp = Stamp {
            cert: file_stamp_sync(&tls.cert_file),
            key: tls.key_file.as_deref().map(file_stamp_sync),
        };
        Ok(Self {
            cert_file: tls.cert_file.clone(),
            key_file: tls.key_file.clone(),
            inner: tokio::sync::Mutex::new(TlsInner {
                config,
                stamp,
                attempted: Instant::now(),
            }),
        })
    }

    async fn load(tls: &ConsoleTls) -> Result<Self, Error> {
        let config =
            crate::proxy::tls::load_console_server_config(&tls.cert_file, tls.key_file.as_deref())?;
        let stamp = stamp(&tls.cert_file, tls.key_file.as_deref()).await;
        Ok(Self {
            cert_file: tls.cert_file.clone(),
            key_file: tls.key_file.clone(),
            inner: tokio::sync::Mutex::new(TlsInner {
                config,
                stamp,
                attempted: Instant::now(),
            }),
        })
    }

    async fn config(&self) -> Arc<rustls::ServerConfig> {
        let stamp = stamp(&self.cert_file, self.key_file.as_deref()).await;
        let mut inner = self.inner.lock().await;
        if stamp != inner.stamp && inner.attempted.elapsed() >= TLS_RELOAD_INTERVAL {
            inner.attempted = Instant::now();
            match crate::proxy::tls::load_console_server_config(
                &self.cert_file,
                self.key_file.as_deref(),
            ) {
                Ok(config) => {
                    info!(path = %self.cert_file.display(), "console certificate reloaded");
                    inner.config = config;
                    inner.stamp = stamp;
                }
                Err(error) => {
                    warn!(error = %error, "console certificate reload failed; keeping previous material");
                }
            }
        }
        inner.config.clone()
    }
}

async fn stamp(cert_file: &Path, key_file: Option<&Path>) -> Stamp {
    Stamp {
        cert: file_stamp(cert_file).await,
        key: match key_file {
            Some(key_file) => Some(file_stamp(key_file).await),
            None => None,
        },
    }
}

fn file_stamp_sync(path: &Path) -> FileStamp {
    match std::fs::metadata(path) {
        Ok(metadata) => FileStamp {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        },
        Err(_) => FileStamp {
            len: 0,
            modified: None,
        },
    }
}

async fn file_stamp(path: &Path) -> FileStamp {
    match tokio::fs::metadata(path).await {
        Ok(metadata) => FileStamp {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        },
        Err(_) => FileStamp {
            len: 0,
            modified: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn parse_console(yaml: &str) -> Console {
        config::parse(&format!(
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
{yaml}"
        ))
        .expect("valid config")
        .console
    }

    fn headers(host: Option<&'static str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(host) = host {
            headers.insert(header::HOST, HeaderValue::from_static(host));
        }
        headers
    }

    #[test]
    fn peer_allowlist_normalizes_ipv4_mapped_peers() {
        let console =
            parse_console("console: { enabled: true, allowed_clients: ['127.0.0.1/32'] }\n");
        assert!(peer_allowed(&console, "127.0.0.1".parse().unwrap()));
        assert!(peer_allowed(&console, "::ffff:127.0.0.1".parse().unwrap()));
        assert!(!peer_allowed(&console, "::1".parse().unwrap()));

        let console = parse_console("console: { enabled: true, allowed_clients: ['::1/128'] }\n");
        assert!(peer_allowed(&console, "::1".parse().unwrap()));
        assert!(!peer_allowed(&console, "127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn an_empty_allowlist_means_loopback_only() {
        let console = parse_console("console: { enabled: true }\n");
        assert!(peer_allowed(&console, "127.0.0.1".parse().unwrap()));
        assert!(peer_allowed(&console, "::1".parse().unwrap()));
        assert!(!peer_allowed(&console, "192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn host_validation_uses_loopback_names_or_the_configured_list() {
        let console = parse_console("console: { enabled: true }\n");
        assert_eq!(
            host_allowed(&console, &headers(Some("127.0.0.1:9091"))),
            Ok(())
        );
        assert_eq!(host_allowed(&console, &headers(Some("localhost"))), Ok(()));
        assert_eq!(host_allowed(&console, &headers(Some("[::1]:9091"))), Ok(()));
        assert_eq!(
            host_allowed(&console, &headers(Some("console.example.com"))),
            Err(StatusCode::MISDIRECTED_REQUEST)
        );
        assert_eq!(
            host_allowed(&console, &headers(None)),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            host_allowed(&console, &headers(Some("bad host"))),
            Err(StatusCode::BAD_REQUEST)
        );

        let console =
            parse_console("console: { enabled: true, allowed_hosts: ['console.example.com'] }\n");
        assert_eq!(
            host_allowed(&console, &headers(Some("console.example.com:9091"))),
            Ok(())
        );
        assert_eq!(
            host_allowed(&console, &headers(Some("evil.example"))),
            Err(StatusCode::MISDIRECTED_REQUEST)
        );
    }

    #[test]
    fn query_parsing_is_strict_and_bounded() {
        let parsed = query_params(
            Some("from_ms=1&until_ms=2&limit=3"),
            &["from_ms", "until_ms", "limit"],
        )
        .expect("valid query");
        assert_eq!(parsed.get("from_ms").copied(), Some("1"));

        for (query, expected) in [
            ("from_ms=1&from_ms=2", "duplicate"),
            ("from_ms=1&unknown=2", "unknown"),
            ("from_ms=%31", "percent-encoding"),
            ("from_ms", "malformed"),
            ("from_ms=", "name and a value"),
        ] {
            let error = query_params(Some(query), &["from_ms", "until_ms", "limit"])
                .expect_err("invalid query");
            assert!(error.contains(expected), "{query}: {error}");
        }
    }

    #[test]
    fn unexpected_request_bodies_are_detected() {
        let mut headers = HeaderMap::new();
        assert!(!has_request_body(&headers));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert!(!has_request_body(&headers));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert!(has_request_body(&headers));
        headers.remove(header::CONTENT_LENGTH);
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert!(has_request_body(&headers));
    }

    #[tokio::test]
    async fn write_timeout_io_aborts_stalled_response_writes() {
        let (writer, _stalled_reader) = tokio::io::duplex(32);
        let mut io = WriteTimeoutIo::new(writer, Duration::from_millis(50));
        let payload = vec![b'x'; 256];
        let err = io
            .write_all(&payload)
            .await
            .expect_err("stalled writer must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
