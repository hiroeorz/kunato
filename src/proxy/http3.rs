use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use h3::server::{RequestResolver, RequestStream};
use http::header::HeaderValue;
use http::{Method, Response, StatusCode};
use hyper::body::{Body, Frame};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::acme::AcmeService;
use crate::client_ip::ClientSource;
use crate::config::CompiledConfig;
use crate::error::Error;
use crate::protection::ConnectionGuard;
use crate::proxy::BodyExt;
use crate::proxy::forward::HttpError;
use crate::proxy::h3_limits::{BoundedConnection, BoundedRecv, BoundedSend};
use crate::proxy::server::{self, Context, InspectionGuard, RequestPayload};
use crate::proxy::tls;
use crate::proxy::{ProxyBody, settle_body_end};

pub struct Listener {
    pub endpoint: quinn::Endpoint,
    pub alt_svc: Option<HeaderValue>,
    pub local_addr: SocketAddr,
}

pub fn bind(
    config: &CompiledConfig,
    fallback: SocketAddr,
    acme: Option<&AcmeService>,
) -> Result<Option<Listener>, Error> {
    if !config.http3.enabled {
        return Ok(None);
    }

    let listen = config.http3.listen.unwrap_or(fallback);
    let server_config = match acme {
        Some(service) => service.quic_config(),
        None => {
            let Some(tls) = &config.tls else {
                return Err(Error::Tls("http3 requires a tls block".to_owned()));
            };
            let (Some(cert_file), Some(key_file)) = (&tls.cert_file, &tls.key_file) else {
                return Err(Error::Tls(
                    "tls.cert_file and tls.key_file are required unless tls.acme is enabled"
                        .to_owned(),
                ));
            };
            tls::load_quic_server_config(cert_file, key_file)?
        }
    };
    let socket = server::bind_udp_std(listen, true)?;
    from_socket(config, socket, server_config).map(Some)
}

/// Wrap a pre-bound `std::net::UdpSocket` and pre-loaded `rustls::ServerConfig`
/// into a Quinn HTTP/3 endpoint inside the Tokio runtime.
pub fn from_socket(
    config: &CompiledConfig,
    socket: std::net::UdpSocket,
    server_config: Arc<rustls::ServerConfig>,
) -> Result<Listener, Error> {
    let fallback_addr = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_config)
        .map_err(|err| Error::Tls(format!("failed to initialize QUIC: {err}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from(config.limits.max_concurrent_streams));
    if let Ok(idle) = quinn::IdleTimeout::try_from(config.timeouts.connection_idle) {
        transport.max_idle_timeout(Some(idle));
    }
    server_config.transport_config(Arc::new(transport));
    // Client identity, limits, and allowlists are keyed by the address the
    // connection was admitted from. Active migration would let a connection
    // keep that identity after moving to a new path address, so a client must
    // open a fresh connection instead.
    server_config.migration(false);
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|source| Error::Bind {
        addr: fallback_addr.to_string(),
        source,
    })?;
    let local_addr = endpoint.local_addr().unwrap_or(fallback_addr);
    let alt_svc = HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", local_addr.port())).ok();

    Ok(Listener {
        endpoint,
        alt_svc,
        local_addr,
    })
}

pub async fn serve(
    endpoint: quinn::Endpoint,
    context: Context,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
            incoming = endpoint.accept() => {
                match incoming {
                    Some(incoming) => {
                        // A spoofed Initial must not take a shared TCP/UDP
                        // connection slot: require address validation first and
                        // make the client prove reachability with a Retry.
                        if !incoming.remote_address_validated() {
                            if let Err(err) = incoming.retry() {
                                debug!(error = %err, "HTTP/3 address validation failed");
                            }
                            continue;
                        }
                        let peer = server::normalize_peer(incoming.remote_address());
                        match context.try_acquire_connection(peer.ip()) {
                            Some(guard) => {
                                let context = context.clone();
                                let connection_shutdown = shutdown.clone();
                                connections.spawn(serve_connection(
                                    incoming,
                                    peer,
                                    context,
                                    connection_shutdown,
                                    guard,
                                ));
                            }
                            None => {
                                warn!(client = %peer.ip(), "HTTP/3 connection limit exceeded");
                                incoming.refuse();
                            }
                        }
                    }
                    None => break,
                }
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(err) = result {
                    debug!(error = %err, "HTTP/3 connection task failed");
                }
            }
        }
    }

    let grace = context.config().timeouts.shutdown_grace;
    info!(?grace, "HTTP/3 listener stopped, draining connections");
    server::drain_connections(&mut connections, grace).await;
    endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
    endpoint.wait_idle().await;
}

async fn serve_connection(
    incoming: quinn::Incoming,
    peer: SocketAddr,
    context: Context,
    shutdown: watch::Receiver<bool>,
    _guard: ConnectionGuard,
) {
    let handshake_timeout = context.config().timeouts.header_read;
    let connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(err) => {
            context.record_tls_handshake_error();
            debug!(client = %peer, error = %err, "HTTP/3 handshake rejected");
            return;
        }
    };
    let connection = match tokio::time::timeout(handshake_timeout, connecting).await {
        Err(_) => {
            context.record_tls_handshake_timeout();
            debug!(client = %peer, "HTTP/3 handshake timed out");
            return;
        }
        Ok(Err(err)) => {
            context.record_tls_handshake_error();
            debug!(client = %peer, error = %err, "HTTP/3 handshake failed");
            return;
        }
        Ok(Ok(connection)) => connection,
    };
    serve_h3(connection, peer, context, shutdown).await;
}

async fn serve_h3(
    connection: quinn::Connection,
    peer: SocketAddr,
    context: Context,
    mut shutdown: watch::Receiver<bool>,
) {
    let handshake_timeout = context.config().timeouts.header_read;
    let max_field_section_size =
        u64::try_from(context.config().limits.max_header_bytes).unwrap_or(u64::MAX);
    let mut builder = h3::server::builder();
    builder.max_field_section_size(max_field_section_size);
    let mut connection = match tokio::time::timeout(
        handshake_timeout,
        builder.build(BoundedConnection::new(
            h3_quinn::Connection::new(connection),
            max_field_section_size,
        )),
    )
    .await
    {
        Err(_) => {
            debug!(client = %peer, "HTTP/3 setup timed out");
            return;
        }
        Ok(Err(err)) => {
            debug!(client = %peer, error = %err, "HTTP/3 setup failed");
            return;
        }
        Ok(Ok(connection)) => connection,
    };

    let activity = Arc::new(server::ConnectionActivity::new());
    let limits = context.config();
    let header_read = limits.timeouts.header_read;
    let idle = limits.timeouts.connection_idle;
    // Closing an h3 connection writes GOAWAY on the server control stream,
    // which needs peer flow-control credit. A peer that never reads the control
    // stream would otherwise keep this task (and the connection guard) alive
    // past `connection_idle`, so every close attempt is bounded.
    let close_timeout = idle.min(Duration::from_secs(1));
    let mut requests = JoinSet::new();
    let mut closing = false;
    let mut shutting_down = false;
    // Bound pre-header stream failures (empty FIN, reset, or head timeout) per
    // QUIC connection: `h3 0.0.8` tracks accepted streams before `resolve_request`
    // constructs its drop guard, so repeated headless streams otherwise leak
    // `ongoing_streams` and bypass admission rate limits.
    const MAX_PRE_HEAD_FAILURES: u32 = 8;
    let pre_head_failures = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let abort_conn = Arc::new(tokio::sync::Notify::new());
    loop {
        tokio::select! {
            changed = shutdown.changed(), if !closing => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    let _ = tokio::time::timeout(close_timeout, connection.shutdown(0)).await;
                    closing = true;
                    shutting_down = true;
                }
            }
            _ = abort_conn.notified() => {
                debug!(client = %peer, "closing HTTP/3 connection after repeated pre-head stream failures");
                let _ = tokio::time::timeout(close_timeout, connection.shutdown(0)).await;
                break;
            }
            _ = server::connection_is_idle(
                Arc::clone(&activity),
                header_read,
                idle,
            ) => {
                debug!(client = %peer, "closing idle HTTP/3 connection");
                let _ = tokio::time::timeout(close_timeout, connection.shutdown(0)).await;
                break;
            }
            accepted = connection.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let context = context.clone();
                        let active = activity.start();
                        let failures = Arc::clone(&pre_head_failures);
                        let notify = Arc::clone(&abort_conn);
                        requests.spawn(handle_request(
                            resolver,
                            peer,
                            context,
                            active,
                            failures,
                            notify,
                            MAX_PRE_HEAD_FAILURES,
                        ));
                    }
                    Ok(None) => break,
                    Err(err) => {
                        debug!(client = %peer, error = %err, "HTTP/3 connection failed");
                        break;
                    }
                }
            }
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
        }
    }

    if shutting_down {
        // The listener is draining for `shutdown_grace`; let in-flight
        // requests finish inside that bound, then cancel the remainder.
        let grace = context.config().timeouts.shutdown_grace;
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            match tokio::time::timeout_at(deadline, requests.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    requests.abort_all();
                    while requests.join_next().await.is_some() {}
                    break;
                }
            }
        }
    } else {
        // The QUIC connection is gone (peer close, error, or idle watchdog).
        // A request task must not outlive it: a stalled upstream body would
        // otherwise retain the connection guard and the shared connection
        // budget after the client is gone.
        requests.abort_all();
        while requests.join_next().await.is_some() {}
    }
}

async fn handle_request(
    resolver: RequestResolver<BoundedConnection, Bytes>,
    peer: SocketAddr,
    context: Context,
    active: server::ActiveRequest,
    pre_head_failures: Arc<std::sync::atomic::AtomicU32>,
    abort_conn: Arc<tokio::sync::Notify>,
    max_pre_head_failures: u32,
) {
    let header_read = context.config().timeouts.header_read;
    let (request, stream) = match tokio::time::timeout(header_read, resolver.resolve_request())
        .await
    {
        Err(_) => {
            debug!(client = %peer, "HTTP/3 request head timed out");
            let count = pre_head_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if count >= max_pre_head_failures {
                abort_conn.notify_one();
            }
            return;
        }
        Ok(Err(err)) => {
            debug!(client = %peer, error = %err, "malformed HTTP/3 request");
            let count = pre_head_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if count >= max_pre_head_failures {
                abort_conn.notify_one();
            }
            return;
        }
        Ok(Ok(value)) => value,
    };

    let config = context.config();
    let head_request = request.method() == Method::HEAD;
    let (mut parts, _) = request.into_parts();
    parts.extensions.insert(crate::decoy::RequestScheme::Https);
    let image_request = crate::error_page::is_image_request(&parts.method, parts.uri.path());
    let accepts_html = crate::error_page::accepts_html(&parts.headers);
    let (mut send, mut recv) = stream.split();
    let history = context.observations();
    let mut response = crate::observations::observe(history, async {
        let resolved = server::resolve_source(&context, peer, &config, &parts);
        let source = resolved
            .as_ref()
            .copied()
            .unwrap_or_else(|_| ClientSource::direct(peer));
        if image_request && !server::stealth_error_page(&context, &config, source) {
            return crate::error_page::image_response();
        }
        if let Err(err) = resolved {
            server::rejected_for(&context, &config, source, &err, accepts_html)
        } else if let Some(err) = server::admission_error(&context, source, &parts, &config) {
            server::rejected_for(&context, &config, source, &err, accepts_html)
        } else if let Some(err) = server::host_policy_error(&context, &config, &mut parts, source) {
            server::rejected_for(&context, &config, source, &err, accepts_html)
        } else if let Some(err) = server::request_head_error(&config, &parts) {
            server::rejected_for(&context, &config, source, &err, accepts_html)
        } else if let Some(response) = server::maintenance_response(&context, &parts) {
            response
        } else {
            server::propagate_session_decoy_coupling(&context, &config, source, &parts);
            if let Some(target) = crate::decoy::match_shadow_route(
                &parts,
                &config,
                source,
                &context.protection_state(),
                &context.admin_access_state(),
            ) {
                handle_local_decoy_h3(
                    &context,
                    &config,
                    source,
                    &mut parts,
                    &mut recv,
                    target,
                    accepts_html,
                )
                .await
            } else if let Some(response) =
                server::admin_access_response(&context, &config, source, &parts)
            {
                response
            } else if let Some(target) = crate::decoy::match_mcp_owned(&parts, &config) {
                handle_local_decoy_h3(
                    &context,
                    &config,
                    source,
                    &mut parts,
                    &mut recv,
                    target,
                    accepts_html,
                )
                .await
            } else if let Some(response) = server::decoy_head(&context, &config, source, &mut parts)
            {
                recv.stop_sending(Code::H3_NO_ERROR);
                response
            } else if let Some(err) =
                server::decoy_gravity_error(&context, &config, source, &parts).await
            {
                recv.stop_sending(Code::H3_NO_ERROR);
                server::rejected_for(&context, &config, source, &err, accepts_html)
            } else if let Some(inspection) = server::request_inspection(&context, source, &parts) {
                let expected_length = server::parsed_content_length(&parts.headers);
                match read_prefix(recv, &config, source, inspection, &context, expected_length)
                    .await
                {
                    Ok((payload, inspection)) => {
                        server::process_payload(
                            parts, payload, source, &config, &context, inspection,
                        )
                        .await
                    }
                    Err(err) => server::rejected_for(&context, &config, source, &err, accepts_html),
                }
            } else {
                context.record_overloaded();
                server::rejected_for(
                    &context,
                    &config,
                    source,
                    &server::inspection_capacity_error(),
                    accepts_html,
                )
            }
        }
    })
    .await;
    config.response_headers.apply(response.headers_mut());
    crate::decoy::finalize(&mut response);
    let stream_timeout = (!crate::proxy::response::is_event_stream(response.headers()))
        .then_some(config.timeouts.response_body);
    let active = active.into_streaming(stream_timeout);
    if let Err(err) = send_response(
        &mut send,
        response,
        head_request,
        config.timeouts.connection_idle,
        stream_timeout,
        &active,
    )
    .await
    {
        debug!(client = %peer, error = %err, "failed to send HTTP/3 response");
    }
}

async fn handle_local_decoy_h3(
    context: &Context,
    config: &CompiledConfig,
    source: crate::client_ip::ClientSource,
    parts: &mut http::request::Parts,
    recv: &mut RequestStream<BoundedRecv, Bytes>,
    target: crate::decoy::LocalBodyTarget,
    accepts_html: bool,
) -> Response<ProxyBody> {
    let limit = target.max_body_bytes();
    let expected_length = server::parsed_content_length(&parts.headers);
    let bytes = if target.reads_body(&parts.method) {
        let Some(mut guard) = context.inspection_budget().reserve_for_key(
            crate::protection::tracking_key(source.client_ip, &config.protection),
            0,
        ) else {
            context.record_overloaded();
            recv.stop_sending(Code::H3_NO_ERROR);
            return server::rejected_for(
                context,
                config,
                source,
                &server::inspection_capacity_error(),
                accepts_html,
            );
        };
        let deadline = tokio::time::Instant::now() + config.timeouts.body_read;
        let mut buf = Vec::new();
        let mut received_total: u64 = 0;
        let mut exceeded_limit = false;
        loop {
            match tokio::time::timeout_at(deadline, recv.recv_data()).await {
                Err(_) => {
                    // Do not call `recv.stop_sending` after cancelling an
                    // in-flight `recv_data()` future: `h3_quinn::RecvStream`
                    // moves its inner stream into the poll future and panics on
                    // `stop_sending`. Dropping `recv` cleanly stops the stream.
                    return server::rejected_for(
                        context,
                        config,
                        source,
                        &HttpError::new(StatusCode::REQUEST_TIMEOUT, "request body read timed out"),
                        accepts_html,
                    );
                }
                Ok(Err(_)) => {
                    return server::rejected_for(
                        context,
                        config,
                        source,
                        &HttpError::new(StatusCode::BAD_REQUEST, "malformed request body"),
                        accepts_html,
                    );
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(mut chunk))) => {
                    let data = chunk.copy_to_bytes(chunk.remaining());
                    received_total = received_total.saturating_add(data.len() as u64);
                    if expected_length.is_some_and(|cl| received_total > cl) {
                        recv.stop_sending(Code::H3_NO_ERROR);
                        return server::rejected_for(
                            context,
                            config,
                            source,
                            &HttpError::new(
                                StatusCode::BAD_REQUEST,
                                "request body length does not match Content-Length",
                            ),
                            accepts_html,
                        );
                    }
                    if let Some(err) =
                        server::charge_body_bytes(context, source, config, data.len())
                    {
                        recv.stop_sending(Code::H3_NO_ERROR);
                        return server::rejected_for(context, config, source, &err, accepts_html);
                    }
                    let remaining = limit.saturating_add(1).saturating_sub(buf.len());
                    let take = data.len().min(remaining);
                    if !guard.grow_to(buf.len().saturating_add(take)) {
                        context.record_overloaded();
                        recv.stop_sending(Code::H3_NO_ERROR);
                        return server::rejected_for(
                            context,
                            config,
                            source,
                            &server::inspection_capacity_error(),
                            accepts_html,
                        );
                    }
                    buf.extend_from_slice(&data[..take]);
                    if buf.len() > limit {
                        exceeded_limit = true;
                        break;
                    }
                }
            }
        }
        if !exceeded_limit && expected_length.is_some_and(|cl| received_total != cl) {
            recv.stop_sending(Code::H3_NO_ERROR);
            return server::rejected_for(
                context,
                config,
                source,
                &HttpError::new(
                    StatusCode::BAD_REQUEST,
                    "request body length does not match Content-Length",
                ),
                accepts_html,
            );
        }
        Bytes::from(buf)
    } else {
        Bytes::new()
    };
    recv.stop_sending(Code::H3_NO_ERROR);
    server::finish_local_decoy_body(context, config, source, parts, &bytes, target, false)
}

/// A streaming body over the receive half of an HTTP/3 request stream, used
/// when only a prefix of the request body was buffered for inspection.
struct RequestBody {
    recv: RequestStream<BoundedRecv, Bytes>,
    remaining_expected: Option<u64>,
    done: bool,
}

impl RequestBody {
    fn new(recv: RequestStream<BoundedRecv, Bytes>, remaining_expected: Option<u64>) -> Self {
        Self {
            recv,
            remaining_expected,
            done: false,
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = crate::proxy::BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match this.recv.poll_recv_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(mut chunk))) => {
                let data = chunk.copy_to_bytes(chunk.remaining());
                if let Some(remaining) = &mut this.remaining_expected {
                    let len = data.len() as u64;
                    if len > *remaining {
                        this.done = true;
                        return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "HTTP/3 request body exceeds Content-Length",
                        )))));
                    }
                    *remaining -= len;
                }
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Ok(None)) => {
                this.done = true;
                if this
                    .remaining_expected
                    .is_some_and(|remaining| remaining != 0)
                {
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "HTTP/3 request body shorter than Content-Length",
                    )))));
                }
                Poll::Ready(None)
            }
            Poll::Ready(Err(err)) => {
                this.done = true;
                Poll::Ready(Some(Err(Box::new(err))))
            }
        }
    }
}

/// Buffer a bounded prefix of the request body and keep the receive half for
/// the remainder, mirroring the TCP path's body policy: bodies larger than
/// `limits.max_body_bytes` are rejected by strict mode or streamed by `stream`
/// mode after the prefix is inspected.
async fn read_prefix(
    mut recv: RequestStream<BoundedRecv, Bytes>,
    config: &CompiledConfig,
    source: crate::client_ip::ClientSource,
    mut inspection: InspectionGuard,
    context: &Context,
    expected_length: Option<u64>,
) -> Result<(RequestPayload, InspectionGuard), HttpError> {
    let limit = config.limits.max_body_bytes;
    let deadline = tokio::time::Instant::now() + config.timeouts.body_read;
    let mut prefix: Vec<u8> = Vec::new();
    let mut pending: Vec<Frame<Bytes>> = Vec::new();
    let mut received: u64 = 0;
    let mut hit_limit = false;

    loop {
        let mut chunk = match tokio::time::timeout_at(deadline, recv.recv_data()).await {
            Err(_) => {
                return Err(HttpError::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                ));
            }
            Ok(Err(_)) => {
                return Err(HttpError::new(
                    StatusCode::BAD_REQUEST,
                    "malformed request body",
                ));
            }
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => chunk,
        };

        let chunk = chunk.copy_to_bytes(chunk.remaining());
        received = received.saturating_add(chunk.len() as u64);
        if expected_length.is_some_and(|cl| received > cl) {
            return Err(HttpError::new(
                StatusCode::BAD_REQUEST,
                "request body length does not match Content-Length",
            ));
        }
        if let Some(err) = server::charge_body_bytes(context, source, config, chunk.len()) {
            return Err(err);
        }
        let observed = prefix.len().saturating_add(chunk.len());
        if !server::grow_request_inspection_raw(&mut inspection, config, observed) {
            context.record_overloaded();
            return Err(server::inspection_capacity_error());
        }
        let room = limit.saturating_sub(prefix.len());
        if chunk.len() >= room {
            let take = room.min(chunk.len());
            prefix.extend_from_slice(&chunk[..take]);
            let remainder = chunk.slice(take..);
            if !remainder.is_empty() {
                pending.push(Frame::data(remainder));
            }
            hit_limit = true;
            break;
        }
        prefix.extend_from_slice(&chunk);
    }

    if !hit_limit && expected_length.is_some_and(|cl| received != cl) {
        return Err(HttpError::new(
            StatusCode::BAD_REQUEST,
            "request body length does not match Content-Length",
        ));
    }

    let mut rest = None;
    let mut truncated = hit_limit;
    if hit_limit {
        if let Some(cl) = expected_length {
            let remaining_expected = cl.saturating_sub(received);
            if remaining_expected == 0 && pending.is_empty() {
                // Verify the peer sends no further DATA frames past Content-Length.
                loop {
                    match tokio::time::timeout_at(deadline, recv.recv_data()).await {
                        Err(_) => {
                            return Err(HttpError::new(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body read timed out",
                            ));
                        }
                        Ok(Err(_)) => {
                            return Err(HttpError::new(
                                StatusCode::BAD_REQUEST,
                                "malformed request body",
                            ));
                        }
                        Ok(Ok(None)) => {
                            truncated = false;
                            break;
                        }
                        Ok(Ok(Some(chunk))) => {
                            if chunk.remaining() > 0 {
                                return Err(HttpError::new(
                                    StatusCode::BAD_REQUEST,
                                    "request body length does not match Content-Length",
                                ));
                            }
                        }
                    }
                }
            } else {
                let tail = RequestBody::new(recv, Some(remaining_expected));
                truncated = true;
                rest = Some(tail.boxed());
            }
        } else {
            let mut tail = RequestBody::new(recv, None);
            if pending.is_empty() {
                // HTTP/3 reports no size hint, so settle the boundary at the
                // limit with a one-frame look-ahead, mirroring the TCP path.
                truncated = settle_body_end(&mut tail, Some(deadline), &mut pending).await;
            }
            rest = Some(tail.boxed());
        }
    }
    let payload = RequestPayload {
        prefix: Bytes::from(prefix),
        pending,
        rest,
        truncated,
    };
    Ok((payload, inspection))
}

async fn send_response(
    stream: &mut RequestStream<BoundedSend, Bytes>,
    response: Response<ProxyBody>,
    head_request: bool,
    idle: std::time::Duration,
    total: Option<std::time::Duration>,
    active: &server::ActiveRequest,
) -> Result<(), StreamError> {
    let (parts, mut body) = response.into_parts();
    let deadline = total.map(|limit| tokio::time::Instant::now() + limit);
    let mut head = Response::new(());
    *head.status_mut() = parts.status;
    *head.headers_mut() = parts.headers;
    let Ok(sent) = tokio::time::timeout(idle, stream.send_response(head)).await else {
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        return Ok(());
    };
    sent?;
    active.record_progress();

    if head_request {
        if let Ok(finished) = tokio::time::timeout(idle, stream.finish()).await {
            finished?;
        }
        return Ok(());
    }

    loop {
        let idle_deadline = tokio::time::Instant::now() + idle;
        let read_deadline = deadline.map_or(idle_deadline, |limit| limit.min(idle_deadline));
        let frame = match tokio::time::timeout_at(read_deadline, body.frame()).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) => {
                // An upstream that withholds body bytes must not park this
                // task (and the connection guard it was spawned under)
                // indefinitely after the client stops reading. The total
                // deadline also bounds an origin that drips frames just
                // inside the idle interval.
                stream.stop_stream(Code::H3_REQUEST_CANCELLED);
                return Ok(());
            }
        };
        match frame {
            Ok(frame) => {
                // Drop trailer fields: they are not inspected, so they must
                // not reach the client.
                if let Ok(data) = frame.into_data() {
                    let idle_deadline = tokio::time::Instant::now() + idle;
                    let write_deadline =
                        deadline.map_or(idle_deadline, |limit| limit.min(idle_deadline));
                    let Ok(sent) =
                        tokio::time::timeout_at(write_deadline, stream.send_data(data)).await
                    else {
                        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
                        return Ok(());
                    };
                    sent?;
                    active.record_progress();
                }
            }
            Err(_) => {
                stream.stop_stream(Code::H3_INTERNAL_ERROR);
                return Ok(());
            }
        }
    }

    if let Ok(finished) = tokio::time::timeout(idle, stream.finish()).await {
        finished?;
    }
    Ok(())
}
