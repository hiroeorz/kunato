use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONNECTION, HeaderMap, HeaderValue, UPGRADE};
use http::{Method, Request, Response, StatusCode, Uri};
use hyper::client::conn::http1;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::client_ip::ClientSource;
use crate::config::CompiledConfig;
use crate::console::model::{Disposition, Phase, RejectionReason};
use crate::metrics::Metrics;
use crate::observations::WebsocketEventContext;
use crate::protection::{ConnectionGuard, Decision as ProtectionDecision, ProtectionState};
use crate::proxy::forward::{self, HttpError};
use crate::proxy::server::{InspectionBudget, InspectionGuard};
use crate::proxy::{ProxyBody, full_body};
use crate::request_view::{RequestView, ResponseView};
use crate::rules::eval::{evaluate_websocket, evaluate_websocket_response};
use crate::snapshot::Snapshot;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;
/// A fragmented message cannot spend unbounded memory on frame headers.
const MAX_FRAGMENTS: usize = 256;

pub(crate) struct Upgrade {
    pub on_upgrade: OnUpgrade,
    pub shutdown: watch::Receiver<bool>,
    pub guard_slot: Arc<Mutex<Option<ConnectionGuard>>>,
}

pub(crate) enum Handshake {
    /// The upstream accepted the upgrade; the response is the opaque `101`.
    Upgraded(Response<ProxyBody>),
    /// The upstream answered with a regular response that still needs the
    /// response phase.
    Response(Response<ProxyBody>),
}

#[derive(Clone)]
struct OwnedRequest {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_handshake(
    config: &CompiledConfig,
    snapshot: Arc<CompiledConfig>,
    live_config: Arc<Snapshot<CompiledConfig>>,
    inspection: Arc<InspectionBudget>,
    protection: Arc<ProtectionState>,
    admin_access: Arc<crate::admin_access::AdminAccessState>,
    metrics: Arc<Metrics>,
    jwt_observer: Arc<crate::jwt::JwtOriginObserver>,
    parts: &http::request::Parts,
    body: ProxyBody,
    scheme: &'static str,
    source: ClientSource,
    upgrade: Upgrade,
) -> Result<Handshake, HttpError> {
    // Draft-76 handshakes derive a 32-bit value from these fields in the
    // upstream parser. RFC 6455 replaced them with Sec-WebSocket-Key and
    // Sec-WebSocket-Version, so no current client sends them.
    if parts.headers.contains_key("sec-websocket-key1")
        || parts.headers.contains_key("sec-websocket-key2")
    {
        return Err(HttpError::new(
            StatusCode::BAD_REQUEST,
            "unsupported legacy WebSocket handshake",
        ));
    }
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    let base = config.upstream.request_uri("/").map_err(|err| {
        debug!(error = %err, "failed to build upstream URI");
        HttpError::new(StatusCode::BAD_GATEWAY, "invalid upstream URI")
    })?;
    let host = base
        .host()
        .ok_or_else(|| HttpError::new(StatusCode::BAD_GATEWAY, "invalid upstream host"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let port = base.port_u16().unwrap_or(80);

    let stream = match tokio::time::timeout(
        config.timeouts.upstream_connect,
        TcpStream::connect((host, port)),
    )
    .await
    {
        Err(_) => {
            return Err(HttpError::new(
                StatusCode::BAD_GATEWAY,
                "upstream connect timed out",
            ));
        }
        Ok(Err(err)) => {
            debug!(error = %err, "upstream connect failed");
            return Err(HttpError::new(
                StatusCode::BAD_GATEWAY,
                "upstream connect failed",
            ));
        }
        Ok(Ok(stream)) => stream,
    };

    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| {
            debug!(error = %err, "upstream handshake failed");
            HttpError::new(StatusCode::BAD_GATEWAY, "upstream handshake failed")
        })?;
    tokio::spawn(async move {
        if let Err(err) = connection.with_upgrades().await {
            debug!(error = %err, "upstream connection closed");
        }
    });

    let uri: Uri = path_and_query.parse().map_err(|err| {
        debug!(error = %err, "invalid request target");
        HttpError::new(StatusCode::BAD_GATEWAY, "invalid upstream URI")
    })?;
    let mut request = Request::new(body);
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = uri;
    copy_handshake_headers(&parts.headers, request.headers_mut());
    forward::coalesce_cookie_headers(request.headers_mut())?;
    forward::set_forwarded_headers(
        request.headers_mut(),
        &parts.headers,
        &parts.uri,
        source.client_ip,
        scheme,
    );

    let mut response = match tokio::time::timeout(
        config.timeouts.upstream_response,
        sender.send_request(request),
    )
    .await
    {
        Err(_) => {
            return Err(HttpError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream timed out",
            ));
        }
        Ok(Err(err)) => {
            debug!(error = %err, "upstream request failed");
            return Err(HttpError::new(
                StatusCode::BAD_GATEWAY,
                "upstream request failed",
            ));
        }
        Ok(Ok(response)) => response,
    };

    crate::observations::upstream_status(response.status().as_u16());
    if response.status() != StatusCode::SWITCHING_PROTOCOLS
        || (config.php.matches(parts) && config.php.rejects_response(response.headers()))
    {
        return Ok(Handshake::Response(forward::convert_response(response)));
    }

    // Application payloads can only be inspected when frames are not
    // compressed. Requesting the extension is removed above; an upstream that
    // negotiates it anyway cannot be inspected, so reject the tunnel.
    if response.headers().contains_key("sec-websocket-extensions") {
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "WebSocket extensions are not supported",
        ));
    }

    let upstream_upgrade = hyper::upgrade::on(&mut response);
    let mut handshake = Response::new(full_body(Bytes::new()));
    *handshake.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    copy_handshake_headers(response.headers(), handshake.headers_mut());
    let response_headers = handshake.headers().clone();

    let guard = upgrade
        .guard_slot
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    let owned = OwnedRequest {
        method: parts.method.clone(),
        uri: parts.uri.clone(),
        headers: parts.headers.clone(),
    };
    let site = crate::observations::site_for_request(config, parts);
    tokio::spawn(tunnel(
        upgrade.on_upgrade,
        upstream_upgrade,
        snapshot.timeouts.websocket_idle,
        upgrade.shutdown,
        guard,
        source,
        live_config,
        inspection,
        protection,
        admin_access,
        metrics,
        jwt_observer,
        owned,
        site,
        response_headers,
    ));
    Ok(Handshake::Upgraded(handshake))
}

fn copy_handshake_headers(source: &HeaderMap, target: &mut HeaderMap) {
    forward::copy_forward_headers(source, target);
    // The upgrade request has no body, so a satisfied `100-continue`
    // expectation must not reach the origin (CVE-2026-147420).
    target.remove(http::header::EXPECT);
    target.remove("sec-websocket-extensions");
    target.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    target.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

#[allow(clippy::too_many_arguments)]
async fn tunnel(
    downstream: OnUpgrade,
    upstream: OnUpgrade,
    idle: Duration,
    mut shutdown: watch::Receiver<bool>,
    guard: Option<ConnectionGuard>,
    source: ClientSource,
    live_config: Arc<Snapshot<CompiledConfig>>,
    inspection: Arc<InspectionBudget>,
    protection: Arc<ProtectionState>,
    admin_access: Arc<crate::admin_access::AdminAccessState>,
    metrics: Arc<Metrics>,
    jwt_observer: Arc<crate::jwt::JwtOriginObserver>,
    request: OwnedRequest,
    site: String,
    response_headers: HeaderMap,
) {
    let _guard = guard;

    let downstream = match downstream.await {
        Ok(upgraded) => upgraded,
        Err(err) => {
            debug!(client = %source.client_ip, peer = %source.peer, error = %err, "client upgrade failed");
            return;
        }
    };
    let upstream = match upstream.await {
        Ok(upgraded) => upgraded,
        Err(err) => {
            debug!(client = %source.client_ip, peer = %source.peer, error = %err, "upstream upgrade failed");
            return;
        }
    };

    debug!(client = %source.client_ip, peer = %source.peer, "WebSocket tunnel established");
    let activity = Arc::new(Mutex::new(Instant::now()));
    let downstream = ActivityIo::new(TokioIo::new(downstream), Arc::clone(&activity));
    let upstream = ActivityIo::new(TokioIo::new(upstream), Arc::clone(&activity));
    let (down_read, down_write) = tokio::io::split(downstream);
    let (up_read, up_write) = tokio::io::split(upstream);
    let (close_tx, close_rx) = mpsc::channel(1);
    let message_limit = live_config.load().limits.websocket_message_bytes;
    let to_client = pump_upstream_to_client(
        up_read,
        down_write,
        close_rx,
        Arc::clone(&live_config),
        Arc::clone(&protection),
        admin_access,
        inspection.clone(),
        Arc::clone(&metrics),
        request.clone(),
        site.clone(),
        source,
        response_headers,
        message_limit,
    );
    let to_upstream = pump_client_to_upstream(
        down_read,
        up_write,
        close_tx,
        live_config,
        protection,
        inspection,
        metrics,
        jwt_observer,
        request,
        site,
        source,
        message_limit,
    );

    tokio::select! {
        _ = to_client => {}
        _ = to_upstream => {}
        _ = idle_watchdog(activity, idle) => {
            debug!(client = %source.client_ip, peer = %source.peer, "WebSocket tunnel idle timeout");
        }
        _ = shutdown.changed() => {
            debug!(client = %source.client_ip, peer = %source.peer, "WebSocket tunnel closed for shutdown");
        }
    }
}

struct CloseCommand {
    code: u16,
    reason: String,
    ack: oneshot::Sender<()>,
}

#[allow(clippy::too_many_arguments)]
async fn pump_upstream_to_client<R, W>(
    mut reader: R,
    mut writer: W,
    mut close: mpsc::Receiver<CloseCommand>,
    live_config: Arc<Snapshot<CompiledConfig>>,
    protection: Arc<ProtectionState>,
    admin_access: Arc<crate::admin_access::AdminAccessState>,
    inspection: Arc<InspectionBudget>,
    metrics: Arc<Metrics>,
    request: OwnedRequest,
    site: String,
    source: ClientSource,
    response_headers: HeaderMap,
    message_limit: usize,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let source_ip = source.client_ip;
    let mut message = Message::default();
    let source_key = crate::protection::tracking_key(source_ip, &live_config.load().protection);
    let mut budget = MessageBudget::new(inspection, source_key);
    let mut message_deadline: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            frame = read_message_frame(
                &mut reader,
                message_limit.saturating_sub(message.payload_len()),
                false,
                &mut budget,
                message_deadline,
                live_config.load().timeouts.body_read,
            ) => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(WsError::TooLarge) => {
                        close_and_flush(&mut writer, 1009, "message too large").await;
                        return;
                    }
                    Err(WsError::Budget) => {
                        close_and_flush(&mut writer, 1013, "inspection budget exhausted").await;
                        return;
                    }
                    Err(WsError::Timeout) => {
                        close_and_flush(&mut writer, 1008, "message assembly timed out").await;
                        return;
                    }
                    Err(WsError::Protocol(reason)) => {
                        close_and_flush(&mut writer, 1002, reason).await;
                        return;
                    }
                    Err(WsError::Io) => return,
                };
                match frame.opcode {
                    OP_CLOSE | OP_PING | OP_PONG => {
                        if writer.write_all(&frame.raw).await.is_err() {
                            return;
                        }
                        if frame.opcode == OP_CLOSE {
                            return;
                        }
                        continue;
                    }
                    _ => {}
                }
                let fin = frame.fin;
                match message.push(frame, message_limit) {
                    Ok(()) => {}
                    Err(PushError::TooLarge) => {
                        close_and_flush(&mut writer, 1009, "message too large").await;
                        return;
                    }
                    Err(PushError::Protocol(reason)) => {
                        close_and_flush(&mut writer, 1002, reason).await;
                        return;
                    }
                }
                if !fin {
                    if message_deadline.is_none() {
                        message_deadline = Some(
                            tokio::time::Instant::now()
                                + live_config.load().timeouts.body_read,
                        );
                    }
                    continue;
                }
                message_deadline = None;
                let (opcode, payload, mut raw) = message.finish();
                // Established tunnels follow a hot reload: each message is
                // evaluated against the configuration current at that moment.
                let config = live_config.load();
                let country = config.geoip.lookup(source_ip);
                let view = RequestView::with_body_decoding(
                    &request.method,
                    &request.uri,
                    &request.headers,
                    b"",
                    source_ip,
                    false,
                )
                .with_country(country);
                let response = ResponseView::new(
                    StatusCode::SWITCHING_PROTOCOLS,
                    &response_headers,
                    &payload,
                    false,
                );
                let ws_ctx = WebsocketEventContext {
                    config: &config,
                    source,
                    country,
                    site: &site,
                    method: request.method.as_str(),
                    path: request.uri.path(),
                };
                let safe_path = crate::decoy::log_path(request.uri.path());
                let outcome = evaluate_websocket_response(&config, &view, &response);
                if let Some(blocked) = outcome.blocked {
                    metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                    metrics.observations.record_websocket_rejection(
                        &ws_ctx,
                        RejectionReason::ResponseRule,
                        Some((&blocked.category, &blocked.rule)),
                    );
                    warn!(
                        event = "response.blocked",
                        client = %source.client_ip,
                        peer = %source.peer,
                        method = %request.method,
                        path = %safe_path,
                        direction = "server_to_client",
                        category = %blocked.category,
                        rule = %blocked.rule,
                        action = "BLOCK",
                        status = blocked.response.status,
                        "WebSocket response payload blocked"
                    );
                    let reason = format!("{}/{}", blocked.category, blocked.rule);
                    close_and_flush(&mut writer, 1008, &reason).await;
                    return;
                }
                let mut response_detected_counted = false;
                let mut response_logged_counted = false;
                if let Some(finding) = crate::response_dlp::inspect_credit_cards(
                    &HeaderMap::new(),
                    &payload,
                    &config.limits.response_dlp.credit_card,
                    request.uri.path(),
                ) {
                    let detection_only =
                        config.mode() == crate::config::EnforcementMode::Detection;
                    match config.limits.response_dlp.credit_card.mode {
                        crate::config::ResponseDlpMode::Block if !detection_only => {
                            metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                            metrics.observations.record_websocket_rejection(
                                &ws_ctx,
                                RejectionReason::ResponseRule,
                                Some(("response-dlp", "credit-card-pan")),
                            );
                            warn!(
                                event = "response.blocked",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "credit-card-pan",
                                action = "BLOCK",
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                status = 403u16,
                                "WebSocket response payload blocked"
                            );
                            close_and_flush(&mut writer, 1008, "response-dlp/credit-card-pan")
                                .await;
                            return;
                        }
                        crate::config::ResponseDlpMode::Block => {
                            if !response_detected_counted {
                                metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                                response_detected_counted = true;
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "credit-card-pan",
                                crate::config::Action::Block,
                                Disposition::Observe,
                            );
                            warn!(
                                event = "response.detected",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "credit-card-pan",
                                action = "BLOCK",
                                enforced = false,
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                "WebSocket response payload would be blocked (detection-only mode)"
                            );
                        }
                        crate::config::ResponseDlpMode::Log => {
                            if !response_logged_counted {
                                metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                                response_logged_counted = true;
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "credit-card-pan",
                                crate::config::Action::Log,
                                Disposition::Log,
                            );
                            warn!(
                                event = "response.matched",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "credit-card-pan",
                                action = "LOG",
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                "WebSocket response payload logged"
                            );
                        }
                        crate::config::ResponseDlpMode::Off => {}
                    }
                }
                let email_policy = &config.limits.response_dlp.email;
                let user_directory_policy = &config.limits.response_dlp.user_directory;
                let ws_host = request
                    .uri
                    .authority()
                    .map(|value| value.host().to_ascii_lowercase())
                    .or_else(|| {
                        request
                            .headers
                            .get(http::header::HOST)
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| value.parse::<http::uri::Authority>().ok())
                            .map(|value| value.host().to_ascii_lowercase())
                    })
                    .unwrap_or_default();
                let email_action = crate::proxy::server::resolve_email_dlp_action(
                    &config,
                    &protection,
                    &admin_access,
                    source_ip,
                    &ws_host,
                    request.uri.path(),
                    &request.headers,
                );
                let user_directory_action =
                    crate::proxy::server::resolve_user_directory_dlp_action(
                        &config,
                        &protection,
                        &admin_access,
                        source_ip,
                        &ws_host,
                        request.uri.path(),
                        &request.headers,
                    );
                let mut json_headers = HeaderMap::new();
                json_headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                let email_finding = if email_action
                    != crate::proxy::response::ResponseDlpAction::Skip
                {
                    crate::response_dlp::inspect_emails_detailed(
                        &HeaderMap::new(),
                        &payload,
                        email_policy,
                        request.uri.path(),
                    )
                    .and_then(|inspection_result| {
                        let drip_trigger =
                            if email_policy.drip.is_active() && !inspection_result.is_sqlite_dump {
                                let cookies = crate::request_view::cookie_pairs(&request.headers);
                                let bearer = crate::protection::bearer_token(&request.headers);
                                protection.observe_response_emails(
                                    source_ip,
                                    &ws_host,
                                    &cookies,
                                    bearer,
                                    request.uri.path(),
                                    &inspection_result.unique_hashes,
                                    &config.protection,
                                    &email_policy.drip,
                                )
                            } else {
                                None
                            };
                        inspection_result.bulk.or_else(|| {
                            drip_trigger.map(|trigger| crate::response_dlp::EmailFinding {
                                kind: trigger.finding_kind(),
                                count: trigger.count(),
                            })
                        })
                    })
                } else {
                    None
                };
                let email_effective_action = email_finding.map(|finding| {
                    if finding.kind == crate::response_dlp::EmailFindingKind::SqliteDump {
                        crate::proxy::response::ResponseDlpAction::Block
                    } else {
                        email_action
                    }
                });
                let detection_only = config.mode() == crate::config::EnforcementMode::Detection;
                let email_enforced_block = email_finding.is_some()
                    && email_policy.mode == crate::config::ResponseDlpMode::Block
                    && !detection_only
                    && email_effective_action
                        == Some(crate::proxy::response::ResponseDlpAction::Block);
                let user_directory_finding = if user_directory_action
                    != crate::proxy::response::ResponseDlpAction::Skip
                {
                    crate::response_dlp::inspect_user_directory(
                        &json_headers,
                        &payload,
                        user_directory_policy,
                        request.uri.path(),
                        false,
                    )
                } else {
                    None
                };
                let mut masked_payload: Option<Vec<u8>> = None;
                let mut email_masked = false;
                let mut response_masked_counted = false;

                if let Some(finding) = user_directory_finding {
                    let scope = user_directory_policy.scope.as_str();
                    let action_label = match user_directory_action {
                        crate::proxy::response::ResponseDlpAction::Mask => "MASK",
                        crate::proxy::response::ResponseDlpAction::Block
                        | crate::proxy::response::ResponseDlpAction::Skip => "BLOCK",
                    };
                    match user_directory_policy.mode {
                        crate::config::ResponseDlpMode::Block
                            if !detection_only
                                && user_directory_action
                                    == crate::proxy::response::ResponseDlpAction::Mask =>
                        {
                            if email_enforced_block {
                                // A stronger independent email DLP block closes below.
                            } else if let Some((masked, masked_fields)) =
                                crate::response_dlp::mask_user_directory_bytes(&payload)
                            {
                                response_masked_counted = true;
                                metrics.response_masked.fetch_add(1, Ordering::Relaxed);
                                metrics.observations.record_websocket_rule_match(
                                    &ws_ctx,
                                    Phase::Response,
                                    "response-dlp",
                                    "user-directory-bulk",
                                    crate::config::Action::Log,
                                    Disposition::Log,
                                );
                                warn!(
                                    event = "response.masked",
                                    client = %source.client_ip,
                                    peer = %source.peer,
                                    method = %request.method,
                                    path = %safe_path,
                                    direction = "server_to_client",
                                    category = "response-dlp",
                                    rule = "user-directory-bulk",
                                    action = "MASK",
                                    kind = "user_directory",
                                    records = finding.records,
                                    truncated = finding.truncated,
                                    masked_fields,
                                    scope,
                                    "WebSocket response bulk user directory masked"
                                );
                                masked_payload = Some(masked);
                            } else {
                                metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                                metrics.observations.record_websocket_rejection(
                                    &ws_ctx,
                                    RejectionReason::ResponseRule,
                                    Some(("response-dlp", "user-directory-bulk")),
                                );
                                warn!(
                                    event = "response.blocked",
                                    client = %source.client_ip,
                                    peer = %source.peer,
                                    method = %request.method,
                                    path = %safe_path,
                                    direction = "server_to_client",
                                    category = "response-dlp",
                                    rule = "user-directory-bulk",
                                    action = "BLOCK",
                                    kind = "user_directory",
                                    records = finding.records,
                                    truncated = finding.truncated,
                                    scope,
                                    status = 403u16,
                                    "WebSocket response payload blocked"
                                );
                                close_and_flush(
                                    &mut writer,
                                    1008,
                                    "response-dlp/user-directory-bulk",
                                )
                                .await;
                                return;
                            }
                        }
                        crate::config::ResponseDlpMode::Block if !detection_only => {
                            metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                            metrics.observations.record_websocket_rejection(
                                &ws_ctx,
                                RejectionReason::ResponseRule,
                                Some(("response-dlp", "user-directory-bulk")),
                            );
                            warn!(
                                event = "response.blocked",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "user-directory-bulk",
                                action = "BLOCK",
                                kind = "user_directory",
                                records = finding.records,
                                truncated = finding.truncated,
                                scope,
                                status = 403u16,
                                "WebSocket response payload blocked"
                            );
                            close_and_flush(&mut writer, 1008, "response-dlp/user-directory-bulk")
                                .await;
                            return;
                        }
                        crate::config::ResponseDlpMode::Block => {
                            if !response_detected_counted {
                                metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                                response_detected_counted = true;
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "user-directory-bulk",
                                crate::config::Action::Block,
                                Disposition::Observe,
                            );
                            warn!(
                                event = "response.detected",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "user-directory-bulk",
                                action = action_label,
                                enforced = false,
                                kind = "user_directory",
                                records = finding.records,
                                truncated = finding.truncated,
                                scope,
                                "WebSocket response payload would be blocked (detection-only mode)"
                            );
                        }
                        crate::config::ResponseDlpMode::Log => {
                            if !response_logged_counted {
                                metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                                response_logged_counted = true;
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "user-directory-bulk",
                                crate::config::Action::Log,
                                Disposition::Log,
                            );
                            warn!(
                                event = "response.matched",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "user-directory-bulk",
                                action = "LOG",
                                disposition = action_label,
                                kind = "user_directory",
                                records = finding.records,
                                truncated = finding.truncated,
                                scope,
                                "WebSocket response payload logged"
                            );
                        }
                        crate::config::ResponseDlpMode::Off => {}
                    }
                }

                if let Some(finding) = email_finding {
                    let scope = email_policy.scope.as_str();
                    let effective_action =
                        email_effective_action.expect("email finding has an action");
                    let action_label = match effective_action {
                        crate::proxy::response::ResponseDlpAction::Mask => "MASK",
                        crate::proxy::response::ResponseDlpAction::Block
                        | crate::proxy::response::ResponseDlpAction::Skip => "BLOCK",
                    };
                    match email_policy.mode {
                        crate::config::ResponseDlpMode::Block
                            if !detection_only
                                && effective_action
                                    == crate::proxy::response::ResponseDlpAction::Mask =>
                        {
                            let source_bytes =
                                masked_payload.as_deref().unwrap_or(payload.as_slice());
                            let (masked, masked_total) =
                                crate::response_dlp::mask_emails_bytes(source_bytes);
                            raw = vec![server_data_frame(opcode, &masked)];
                            email_masked = true;
                            if !response_masked_counted {
                                metrics.response_masked.fetch_add(1, Ordering::Relaxed);
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "email-bulk-exfiltration",
                                crate::config::Action::Log,
                                Disposition::Log,
                            );
                            warn!(
                                event = "response.masked",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "email-bulk-exfiltration",
                                action = "MASK",
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                masked = masked_total,
                                scope,
                                "WebSocket response bulk emails masked"
                            );
                        }
                        crate::config::ResponseDlpMode::Block if !detection_only => {
                            metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                            metrics.observations.record_websocket_rejection(
                                &ws_ctx,
                                RejectionReason::ResponseRule,
                                Some(("response-dlp", "email-bulk-exfiltration")),
                            );
                            warn!(
                                event = "response.blocked",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "email-bulk-exfiltration",
                                action = "BLOCK",
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                scope,
                                status = 403u16,
                                "WebSocket response payload blocked"
                            );
                            close_and_flush(
                                &mut writer,
                                1008,
                                "response-dlp/email-bulk-exfiltration",
                            )
                            .await;
                            return;
                        }
                        crate::config::ResponseDlpMode::Block => {
                            if !response_detected_counted {
                                metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "email-bulk-exfiltration",
                                crate::config::Action::Block,
                                Disposition::Observe,
                            );
                            warn!(
                                event = "response.detected",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "email-bulk-exfiltration",
                                action = action_label,
                                enforced = false,
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                scope,
                                "WebSocket response payload would be blocked (detection-only mode)"
                            );
                        }
                        crate::config::ResponseDlpMode::Log => {
                            if !response_logged_counted {
                                metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                            }
                            metrics.observations.record_websocket_rule_match(
                                &ws_ctx,
                                Phase::Response,
                                "response-dlp",
                                "email-bulk-exfiltration",
                                crate::config::Action::Log,
                                Disposition::Log,
                            );
                            warn!(
                                event = "response.matched",
                                client = %source.client_ip,
                                peer = %source.peer,
                                method = %request.method,
                                path = %safe_path,
                                direction = "server_to_client",
                                category = "response-dlp",
                                rule = "email-bulk-exfiltration",
                                action = "LOG",
                                disposition = action_label,
                                kind = finding.kind.as_str(),
                                matches = finding.count,
                                scope,
                                "WebSocket response payload logged"
                            );
                        }
                        crate::config::ResponseDlpMode::Off => {}
                    }
                }
                if let Some(masked) = masked_payload.as_deref()
                    && !email_masked
                {
                    raw = vec![server_data_frame(opcode, masked)];
                }
                for record in outcome.logs {
                    metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                    metrics.observations.record_websocket_rule_match(
                        &ws_ctx,
                        Phase::Response,
                        &record.category,
                        &record.rule,
                        record.action,
                        Disposition::Log,
                    );
                    warn!(
                        event = "response.matched",
                        client = %source.client_ip,
                        peer = %source.peer,
                        method = %request.method,
                        path = %safe_path,
                        direction = "server_to_client",
                        category = %record.category,
                        rule = %record.rule,
                        action = record.action.as_str(),
                        "WebSocket response payload logged"
                    );
                }
                for record in outcome.detections {
                    metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                    metrics.observations.record_websocket_rule_match(
                        &ws_ctx,
                        Phase::Response,
                        &record.category,
                        &record.rule,
                        record.action,
                        Disposition::Observe,
                    );
                    warn!(
                        event = "response.detected",
                        client = %source.client_ip,
                        peer = %source.peer,
                        method = %request.method,
                        path = %safe_path,
                        direction = "server_to_client",
                        category = %record.category,
                        rule = %record.rule,
                        action = record.action.as_str(),
                        enforced = false,
                        "WebSocket response payload would be blocked (detection-only mode)"
                    );
                }
                for part in raw {
                    if writer.write_all(&part).await.is_err() {
                        return;
                    }
                }
                if writer.flush().await.is_err() {
                    return;
                }
                budget.finish();
            }
            command = close.recv() => {
                if let Some(command) = command {
                    let _ = writer.write_all(&close_frame(command.code, &command.reason)).await;
                    let _ = writer.flush().await;
                    let _ = command.ack.send(());
                }
                return;
            }
        }
    }
}

async fn close_and_flush<W>(writer: &mut W, code: u16, reason: &str)
where
    W: AsyncWrite + Unpin,
{
    let _ = writer.write_all(&close_frame(code, reason)).await;
    let _ = writer.flush().await;
}

#[allow(clippy::too_many_arguments)]
fn record_ws_protection(
    metrics: &Metrics,
    protection: &ProtectionState,
    config: &CompiledConfig,
    source: ClientSource,
    request: &OwnedRequest,
    ws_ctx: &WebsocketEventContext<'_>,
    decision: ProtectionDecision,
) {
    let safe_path = crate::decoy::log_path(request.uri.path());
    match decision {
        ProtectionDecision::Allow => {}
        ProtectionDecision::RateLimited { retry_after } => {
            metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            metrics.observations.record_websocket_rejection(
                ws_ctx,
                RejectionReason::RateLimit,
                None,
            );
            if let Some(report) =
                protection.record_throttle(source.client_ip, &config.protection, decision)
            {
                info!(
                    event = "protection.rate_limit",
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    retry_after_ms = retry_after.as_millis().min(u128::from(u64::MAX)) as u64,
                    suppressed = report.suppressed,
                    limit_rps = config.protection.requests_per_second,
                    method = %request.method,
                    path = %safe_path,
                    "WebSocket rate limit exceeded"
                );
            }
        }
        ProtectionDecision::Banned { retry_after } => {
            metrics.banned.fetch_add(1, Ordering::Relaxed);
            metrics
                .observations
                .record_websocket_rejection(ws_ctx, RejectionReason::Ban, None);
            if let Some(report) =
                protection.record_throttle(source.client_ip, &config.protection, decision)
            {
                warn!(
                    event = "protection.ban",
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    retry_after_ms = retry_after.as_millis().min(u128::from(u64::MAX)) as u64,
                    suppressed = report.suppressed,
                    method = %request.method,
                    path = %safe_path,
                    "WebSocket client temporarily banned"
                );
            }
        }
        ProtectionDecision::Overloaded { .. } => {
            metrics.overloaded.fetch_add(1, Ordering::Relaxed);
            metrics.observations.record_websocket_rejection(
                ws_ctx,
                RejectionReason::Overload,
                None,
            );
            warn!(
                event = "request.rejected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                status = StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                reason = "service overloaded",
                "WebSocket request overloaded"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_client_to_upstream<R, W>(
    mut reader: R,
    mut writer: W,
    close: mpsc::Sender<CloseCommand>,
    live_config: Arc<Snapshot<CompiledConfig>>,
    protection: Arc<ProtectionState>,
    inspection: Arc<InspectionBudget>,
    metrics: Arc<Metrics>,
    jwt_observer: Arc<crate::jwt::JwtOriginObserver>,
    request: OwnedRequest,
    site: String,
    source: ClientSource,
    message_limit: usize,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let source_ip = source.client_ip;
    let mut message = Message::default();
    let source_key = crate::protection::tracking_key(source_ip, &live_config.load().protection);
    let mut budget = MessageBudget::new(inspection, source_key);
    let mut message_deadline: Option<tokio::time::Instant> = None;
    loop {
        // A frame header may declare the whole message limit again even when
        // earlier fragments already filled it; clamp the read, and therefore
        // the budget it may reserve, to what is actually left.
        let remaining = message_limit.saturating_sub(message.payload_len());
        let frame = match read_message_frame(
            &mut reader,
            remaining,
            true,
            &mut budget,
            message_deadline,
            live_config.load().timeouts.body_read,
        )
        .await
        {
            Ok(frame) => frame,
            Err(WsError::TooLarge) => {
                send_close(&close, 1009, "message too large").await;
                return;
            }
            Err(WsError::Budget) => {
                send_close(&close, 1013, "inspection budget exhausted").await;
                return;
            }
            Err(WsError::Timeout) => {
                send_close(&close, 1008, "message assembly timed out").await;
                return;
            }
            Err(WsError::Protocol(reason)) => {
                send_close(&close, 1002, reason).await;
                return;
            }
            Err(WsError::Io) => return,
        };
        match frame.opcode {
            OP_CLOSE | OP_PING | OP_PONG => {
                if writer.write_all(&frame.raw).await.is_err() {
                    return;
                }
                if frame.opcode == OP_CLOSE {
                    return;
                }
                continue;
            }
            _ => {}
        }
        // Charge fragmented messages as each frame arrives. Waiting for the
        // final fragment lets a source hold a message assembly reservation
        // indefinitely while staying under the request rate limit.
        let frame_bytes = frame.payload.len();
        let frame_config = live_config.load();
        let decision =
            protection.charge_inspection(source_ip, &frame_config.protection, frame_bytes);
        match decision {
            ProtectionDecision::Allow => {}
            ProtectionDecision::RateLimited { .. } | ProtectionDecision::Banned { .. } => {
                let ws_ctx = WebsocketEventContext {
                    config: &frame_config,
                    source,
                    country: frame_config.geoip.lookup(source_ip),
                    site: &site,
                    method: request.method.as_str(),
                    path: request.uri.path(),
                };
                record_ws_protection(
                    &metrics,
                    &protection,
                    &frame_config,
                    source,
                    &request,
                    &ws_ctx,
                    decision,
                );
                send_close(&close, 1008, "rate limited").await;
                return;
            }
            ProtectionDecision::Overloaded { .. } => {
                let ws_ctx = WebsocketEventContext {
                    config: &frame_config,
                    source,
                    country: frame_config.geoip.lookup(source_ip),
                    site: &site,
                    method: request.method.as_str(),
                    path: request.uri.path(),
                };
                record_ws_protection(
                    &metrics,
                    &protection,
                    &frame_config,
                    source,
                    &request,
                    &ws_ctx,
                    decision,
                );
                send_close(&close, 1013, "service overloaded").await;
                return;
            }
        }
        let fin = frame.fin;
        match message.push(frame, message_limit) {
            Ok(()) => {}
            Err(PushError::TooLarge) => {
                send_close(&close, 1009, "message too large").await;
                return;
            }
            Err(PushError::Protocol(reason)) => {
                send_close(&close, 1002, reason).await;
                return;
            }
        }
        if !fin {
            if message_deadline.is_none() {
                message_deadline =
                    Some(tokio::time::Instant::now() + live_config.load().timeouts.body_read);
            }
            continue;
        }
        message_deadline = None;
        let (opcode, payload, raw) = message.finish();
        if opcode == OP_TEXT && std::str::from_utf8(&payload).is_err() {
            send_close(&close, 1007, "invalid UTF-8").await;
            return;
        }
        // Established tunnels follow a hot reload: each message is evaluated
        // against the configuration current at that moment, including the
        // content-route exemption (a route removed by a reload must re-enable
        // body rules on tunnels that are already open).
        let config = live_config.load();
        let country = config.geoip.lookup(source_ip);
        let exempt = config.is_content_route(&request.method, &request.uri);
        let decode_body =
            !exempt && (config.has_body_target_rules() || config.limits.hardening.ssrf.enabled);
        let view = RequestView::with_body_decoding(
            &request.method,
            &request.uri,
            &request.headers,
            &payload,
            source_ip,
            decode_body,
        )
        .with_body_rules_exempt(exempt)
        .with_country(country);
        let ws_ctx = WebsocketEventContext {
            config: &config,
            source,
            country,
            site: &site,
            method: request.method.as_str(),
            path: request.uri.path(),
        };
        let safe_path = crate::decoy::log_path(request.uri.path());
        // Application messages are user traffic: charge the same per-source
        // budget as an HTTP request so a tunnel cannot bypass rate limits and
        // bans by staying open.
        let decision = protection.check_request(source_ip, &config.protection);
        match decision {
            ProtectionDecision::Allow => {}
            ProtectionDecision::RateLimited { .. } | ProtectionDecision::Banned { .. } => {
                record_ws_protection(
                    &metrics,
                    &protection,
                    &config,
                    source,
                    &request,
                    &ws_ctx,
                    decision,
                );
                send_close(&close, 1008, "rate limited").await;
                return;
            }
            ProtectionDecision::Overloaded { .. } => {
                record_ws_protection(
                    &metrics,
                    &protection,
                    &config,
                    source,
                    &request,
                    &ws_ctx,
                    decision,
                );
                send_close(&close, 1013, "service overloaded").await;
                return;
            }
        }
        if let Some(violation) = crate::hardening::inspect(&view, &config.limits.hardening) {
            metrics.observations.record_websocket_rejection(
                &ws_ctx,
                RejectionReason::Hardening,
                None,
            );
            warn!(
                event = "request.rejected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                category = "hardening",
                reason = violation.reason(),
                status = StatusCode::BAD_REQUEST.as_u16(),
                "WebSocket request rejected by hardening"
            );
            send_close(&close, 1008, violation.reason()).await;
            return;
        }
        let jwt_origin = crate::jwt::origin_key(config.upstream.authority(), &request.headers);
        if let Some(reason) = crate::jwt::violation_in_request_with_observer(
            &request.headers,
            None,
            &payload,
            &config.limits.jwt,
            Some((&jwt_observer, &jwt_origin)),
        ) {
            metrics
                .observations
                .record_websocket_rejection(&ws_ctx, RejectionReason::Jwt, None);
            warn!(
                event = "request.rejected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                category = "jwt",
                reason = %reason,
                status = StatusCode::BAD_REQUEST.as_u16(),
                "WebSocket JWT policy violation"
            );
            send_close(&close, 1008, "jwt policy violation").await;
            return;
        }
        let graphql_path = config.limits.graphql.enabled
            && crate::request_view::path_forms(request.uri.path())
                .iter()
                .any(|form| config.limits.graphql.matches_path(form));
        if graphql_path
            && let Some(violation) = crate::graphql::inspect(
                None,
                &request.headers,
                &payload,
                false,
                crate::graphql::Limits {
                    max_depth: config.limits.graphql.max_depth,
                    max_fields: config.limits.graphql.max_fields,
                    block_introspection: config.limits.graphql.block_introspection,
                },
            )
        {
            metrics.graphql_rejected.fetch_add(1, Ordering::Relaxed);
            metrics.observations.record_websocket_rejection(
                &ws_ctx,
                RejectionReason::Graphql,
                None,
            );
            warn!(
                event = "request.rejected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                category = "graphql",
                ?violation,
                status = StatusCode::BAD_REQUEST.as_u16(),
                "WebSocket GraphQL payload rejected"
            );
            send_close(&close, 1008, "graphql policy violation").await;
            return;
        }
        let outcome = evaluate_websocket(&config, &view, Some(protection.as_ref()));
        if let Some(blocked) = outcome.blocked {
            let reason = if blocked.rate_limited {
                metrics.rule_limited.fetch_add(1, Ordering::Relaxed);
                RejectionReason::RateLimit
            } else {
                metrics.blocked.fetch_add(1, Ordering::Relaxed);
                RejectionReason::Rule
            };
            metrics.observations.record_websocket_rejection(
                &ws_ctx,
                reason,
                Some((&blocked.category, &blocked.rule)),
            );
            warn!(
                event = "request.blocked",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                direction = "client_to_server",
                category = %blocked.category,
                rule = %blocked.rule,
                action = "BLOCK",
                status = blocked.response.status,
                rate_limited = blocked.rate_limited,
                "WebSocket application payload blocked"
            );
            let reason = format!("{}/{}", blocked.category, blocked.rule);
            send_close(&close, 1008, &reason).await;
            return;
        }
        for record in outcome.logs {
            metrics.logged.fetch_add(1, Ordering::Relaxed);
            metrics.observations.record_websocket_rule_match(
                &ws_ctx,
                Phase::Request,
                &record.category,
                &record.rule,
                record.action,
                Disposition::Log,
            );
            warn!(
                event = "request.matched",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                direction = "client_to_server",
                category = %record.category,
                rule = %record.rule,
                action = record.action.as_str(),
                "WebSocket application payload logged"
            );
        }
        for record in outcome.detections {
            metrics.detected.fetch_add(1, Ordering::Relaxed);
            metrics.observations.record_websocket_rule_match(
                &ws_ctx,
                Phase::Request,
                &record.category,
                &record.rule,
                record.action,
                Disposition::Observe,
            );
            warn!(
                event = "request.detected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %request.method,
                path = %safe_path,
                direction = "client_to_server",
                category = %record.category,
                rule = %record.rule,
                action = record.action.as_str(),
                enforced = false,
                "WebSocket application payload would be blocked (detection-only mode)"
            );
        }
        for part in raw {
            if writer.write_all(&part).await.is_err() {
                return;
            }
        }
        if writer.flush().await.is_err() {
            return;
        }
        budget.finish();
    }
}

async fn send_close(close: &mpsc::Sender<CloseCommand>, code: u16, reason: &str) {
    let (ack, wait) = oneshot::channel();
    let command = CloseCommand {
        code,
        reason: reason.to_owned(),
        ack,
    };
    if close.send(command).await.is_ok() {
        let _ = wait.await;
    }
}

fn server_data_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len <= 125 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn close_frame(code: u16, reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(123);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let reason = &reason.as_bytes()[..end];
    let payload_len = 2 + reason.len();
    let mut frame = Vec::with_capacity(2 + payload_len);
    frame.push(0x80 | OP_CLOSE);
    frame.push(payload_len as u8);
    frame.extend_from_slice(&code.to_be_bytes());
    frame.extend_from_slice(reason);
    frame
}

#[derive(Default)]
struct Message {
    opcode: Option<u8>,
    payload: Vec<u8>,
    raw: Vec<Vec<u8>>,
}

enum PushError {
    Protocol(&'static str),
    TooLarge,
}

impl Message {
    fn push(&mut self, frame: Frame, limit: usize) -> Result<(), PushError> {
        match frame.opcode {
            OP_TEXT | OP_BINARY => {
                if self.opcode.is_some() {
                    return Err(PushError::Protocol("new message before fragment end"));
                }
                self.opcode = Some(frame.opcode);
            }
            OP_CONTINUATION => {
                if self.opcode.is_none() {
                    return Err(PushError::Protocol("unexpected continuation"));
                }
            }
            _ => return Err(PushError::Protocol("unexpected data opcode")),
        }
        if self.raw.len() >= MAX_FRAGMENTS {
            return Err(PushError::TooLarge);
        }
        if self.payload.len().saturating_add(frame.payload.len()) > limit {
            return Err(PushError::TooLarge);
        }
        self.payload.extend_from_slice(&frame.payload);
        self.raw.push(frame.raw);
        Ok(())
    }

    fn payload_len(&self) -> usize {
        self.payload.len()
    }

    fn finish(&mut self) -> (u8, Vec<u8>, Vec<Vec<u8>>) {
        (
            self.opcode.take().unwrap_or(OP_TEXT),
            std::mem::take(&mut self.payload),
            std::mem::take(&mut self.raw),
        )
    }
}

struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
    raw: Vec<u8>,
}

enum WsError {
    Io,
    Protocol(&'static str),
    TooLarge,
    Budget,
    Timeout,
}

struct MessageBudget {
    budget: Arc<InspectionBudget>,
    source_key: IpAddr,
    guard: Option<InspectionGuard>,
}

impl MessageBudget {
    fn new(budget: Arc<InspectionBudget>, source_key: IpAddr) -> Self {
        Self {
            budget,
            source_key,
            guard: None,
        }
    }

    fn ensure(&mut self, frame_bytes: usize) -> bool {
        let requested = frame_bytes.saturating_mul(2);
        if requested == 0 {
            return true;
        }
        if let Some(guard) = &mut self.guard {
            return guard.grow(requested);
        }
        match self.budget.reserve_for_key(self.source_key, requested) {
            Some(guard) => {
                self.guard = Some(guard);
                true
            }
            None => false,
        }
    }

    fn finish(&mut self) {
        self.guard = None;
    }
}

async fn read_message_frame<R>(
    reader: &mut R,
    max: usize,
    require_mask: bool,
    budget: &mut MessageBudget,
    deadline: Option<tokio::time::Instant>,
    payload_timeout: std::time::Duration,
) -> Result<Frame, WsError>
where
    R: AsyncRead + Unpin,
{
    let read = read_frame(reader, max, require_mask, Some(budget), payload_timeout);
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, read)
            .await
            .map_err(|_| WsError::Timeout)?,
        None => read.await,
    }
}

async fn read_frame<R>(
    reader: &mut R,
    max: usize,
    require_mask: bool,
    budget: Option<&mut MessageBudget>,
    payload_timeout: std::time::Duration,
) -> Result<Frame, WsError>
where
    R: AsyncRead + Unpin,
{
    let mut head = [0u8; 2];
    reader
        .read_exact(&mut head)
        .await
        .map_err(|_| WsError::Io)?;
    let fin = head[0] & 0x80 != 0;
    if head[0] & 0x70 != 0 {
        return Err(WsError::Protocol("reserved bits are set"));
    }
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    if masked != require_mask {
        return Err(WsError::Protocol("invalid masking"));
    }
    let mut raw = head.to_vec();
    let mut len = u64::from(head[1] & 0x7f);
    if head[1] & 0x7f == 126 {
        let mut extended = [0u8; 2];
        reader
            .read_exact(&mut extended)
            .await
            .map_err(|_| WsError::Io)?;
        len = u64::from(u16::from_be_bytes(extended));
        raw.extend_from_slice(&extended);
    } else if head[1] & 0x7f == 127 {
        let mut extended = [0u8; 8];
        reader
            .read_exact(&mut extended)
            .await
            .map_err(|_| WsError::Io)?;
        len = u64::from_be_bytes(extended);
        raw.extend_from_slice(&extended);
    }

    let control = opcode & 0x08 != 0;
    if !matches!(
        opcode,
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    ) {
        return Err(WsError::Protocol("invalid opcode"));
    }
    if control && (!fin || len > 125) {
        return Err(WsError::Protocol("invalid control frame"));
    }
    if !control && len > max as u64 {
        return Err(WsError::TooLarge);
    }

    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|_| WsError::Io)?;
        raw.extend_from_slice(&mask);
    }
    const READ_CHUNK_BYTES: usize = 16 * 1024;
    let total = len as usize;
    let mut payload = Vec::with_capacity(total.min(READ_CHUNK_BYTES));
    let payload_deadline = tokio::time::Instant::now() + payload_timeout;
    let mut budget = budget;
    let mut remaining = total;
    while remaining > 0 {
        let step = remaining.min(READ_CHUNK_BYTES);
        if !control
            && let Some(budget) = budget.as_deref_mut()
            && !budget.ensure(step)
        {
            return Err(WsError::Budget);
        }
        let start = payload.len();
        payload.resize(start + step, 0);
        tokio::time::timeout_at(payload_deadline, reader.read_exact(&mut payload[start..]))
            .await
            .map_err(|_| WsError::Timeout)?
            .map_err(|_| WsError::Io)?;
        remaining -= step;
    }
    raw.extend_from_slice(&payload);
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Frame {
        fin,
        opcode,
        payload,
        raw,
    })
}

async fn idle_watchdog(last: Arc<Mutex<Instant>>, idle: Duration) {
    loop {
        let idle_for = match last.lock() {
            Ok(last) => last.elapsed(),
            Err(_) => idle,
        };
        let remaining = idle.saturating_sub(idle_for);
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining).await;
    }
}

struct ActivityIo<T> {
    inner: T,
    last: Arc<Mutex<Instant>>,
}

impl<T> ActivityIo<T> {
    fn new(inner: T, last: Arc<Mutex<Instant>>) -> Self {
        Self { inner, last }
    }

    fn touch(&self) {
        if let Ok(mut last) = self.last.lock() {
            *last = Instant::now();
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.touch();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(_))) {
            this.touch();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_budget_is_bounded_and_released() {
        let mut budget = MessageBudget::new(
            Arc::new(InspectionBudget::new()),
            "203.0.113.1".parse().expect("source"),
        );
        assert!(budget.ensure(crate::proxy::server::SOURCE_INSPECTION_BUDGET_BYTES / 2));
        assert!(!budget.ensure(1));
        budget.finish();
        assert!(budget.ensure(1));
    }
}
