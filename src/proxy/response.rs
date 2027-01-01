use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, ETAG, TRANSFER_ENCODING};
use http::{HeaderValue, Response, StatusCode};
use hyper::body::{Body, Frame};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::client_ip::ClientSource;
use crate::config::CompiledConfig;
use crate::metrics::Metrics;
use crate::proxy::BodyExt;
use crate::proxy::forward::{self, HttpError};
use crate::proxy::server::{InspectionGuard, REQUEST_INSPECTION_FACTOR};
use crate::proxy::{BoxError, PrefixBody, ProxyBody, settle_body_end};
use crate::request_view::{RequestView, ResponseView};
use crate::rules::eval;

/// Marks a response produced by a response-phase rule. The ghost hook uses it
/// to distinguish a rule-generated 404 from an upstream 404.
#[derive(Clone, Copy)]
pub(crate) struct RuleGenerated;

/// Marks a non-root `200 text/html` upstream response whose body matches the
/// learned root SPA `index.html` shell so `behavior.enumeration` counts it as
/// a soft-404 when `detect_spa_soft_404` is enabled.
#[derive(Clone, Copy)]
pub(crate) struct SpaSoft404;

/// Marks an upstream non-404 error response whose body explicitly reports a
/// missing route (for example Express `500 Error: Unexpected path: ...`) so
/// the decoy ghost layer can treat it as a 404.
#[derive(Clone, Copy)]
pub(crate) struct SemanticNotFound;

/// Effective response-phase DLP disposition for the current client and policy
/// (email or user-directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseDlpAction {
    /// Disabled, excluded path, operator exemption, or unengaged under
    /// `scope: engaged`.
    Skip,
    /// Unengaged non-operator under `scope: tiered`: mask sensitive response
    /// data (bulk emails or user-directory fields).
    Mask,
    /// Confirmed attacker (engaged) under any scope, or non-operator under
    /// `scope: all`: block (or oracle-degrade) matching responses.
    Block,
}

/// Metadata attached to a response blocked (or detected in `mode: detection`)
/// by a response-phase rule so the proxy can couple response blocks into
/// behavioral sequence/probing/under-fire tracking and oracle degradation.
#[derive(Clone)]
pub(crate) struct ResponseBlockInfo {
    pub category: String,
    pub rule: String,
    pub enforced: bool,
}

pub struct Buffered {
    pub parts: http::response::Parts,
    pub prefix: Bytes,
    pub truncated: bool,
    pub body: PrefixBody,
}

/// The request body as it was evaluated, plus whether it was only a prefix.
pub(crate) struct InspectedRequest<'a> {
    pub body: &'a [u8],
    pub truncated: bool,
}

pub async fn buffer_prefix(
    response: Response<ProxyBody>,
    limit: usize,
) -> Result<Buffered, BoxError> {
    let (parts, mut body) = response.into_parts();
    let mut prefix: Vec<u8> = Vec::new();
    let mut pending: Vec<Frame<Bytes>> = Vec::new();
    let mut overflowed = false;
    let mut hit_limit = false;

    while let Some(frame) = body.frame().await {
        let frame = frame?;
        // Downstream trailer fields carry no inspected data and are dropped
        // for the same reason as request trailers.
        if let Ok(data) = frame.into_data() {
            let room = limit.saturating_sub(prefix.len());
            if data.len() >= room {
                let take = room.min(data.len());
                prefix.extend_from_slice(&data[..take]);
                let remainder = data.slice(take..);
                if !remainder.is_empty() {
                    pending.push(Frame::data(remainder));
                    overflowed = true;
                }
                hit_limit = true;
                break;
            }
            prefix.extend_from_slice(&data);
        }
    }

    // `size_hint` cannot classify chunked bodies, so a body that ends exactly
    // at the limit needs a look-ahead; the outer `upstream_response` timeout in
    // `inspect` bounds any stall the look-ahead may observe.
    let mut truncated = overflowed;
    if hit_limit && !truncated {
        truncated = match body.size_hint().exact() {
            Some(remaining) => remaining > 0,
            None => settle_body_end(&mut body, None, &mut pending).await,
        };
    }

    let prefix = Bytes::from(prefix);
    let body = PrefixBody::new(prefix.clone(), pending, body);

    Ok(Buffered {
        parts,
        prefix,
        truncated,
        body,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect(
    config: &Arc<CompiledConfig>,
    metrics: &Metrics,
    protection: &crate::protection::ProtectionState,
    upload_slots: &Arc<Semaphore>,
    jwt_observer: &crate::jwt::JwtOriginObserver,
    request: &http::request::Parts,
    inspected_request: InspectedRequest<'_>,
    source: ClientSource,
    response: Response<ProxyBody>,
    mut inspection: InspectionGuard,
    stealth_error: bool,
    email_dlp_action: ResponseDlpAction,
    user_directory_dlp_action: ResponseDlpAction,
    admin_access: Option<&crate::admin_access::AdminAccessState>,
) -> Result<Response<ProxyBody>, HttpError> {
    if config.php.matches(request) && config.php.rejects_response(response.headers()) {
        crate::observations::reject(crate::console::model::RejectionReason::PhpResponse);
        metrics
            .php_response_rejected
            .fetch_add(1, Ordering::Relaxed);
        warn!(client = %source.client_ip, peer = %source.peer, path = %crate::decoy::log_path(request.uri.path()), "PHP profile rejected an anomalous session cookie");
        return Ok(forward::error_response(
            StatusCode::FORBIDDEN,
            "invalid PHP session response",
        ));
    }
    let skip_body_buffering =
        should_skip_body_buffering(response.status(), request.uri.path(), response.headers());
    let semantic_candidate = crate::decoy::semantic_not_found_candidate(
        config,
        source,
        request,
        response.status(),
        response.headers(),
        admin_access,
    );
    let need_cc_dlp = config.limits.response_dlp.credit_card.is_active()
        && !config
            .limits
            .response_dlp
            .credit_card
            .is_path_excluded(request.uri.path())
        && crate::response_dlp::should_buffer_for_dlp(response.headers());
    let need_email_dlp = match email_dlp_action {
        ResponseDlpAction::Skip => false,
        ResponseDlpAction::Mask => {
            config.limits.response_dlp.email.is_active()
                && !config
                    .limits
                    .response_dlp
                    .email
                    .is_path_excluded(request.uri.path())
                && crate::response_dlp::should_buffer_for_email_masking(
                    response.headers(),
                    config.limits.response_dlp.email.include_sqlite_dump,
                )
        }
        ResponseDlpAction::Block => {
            config.limits.response_dlp.email.is_active()
                && !config
                    .limits
                    .response_dlp
                    .email
                    .is_path_excluded(request.uri.path())
                && crate::response_dlp::should_buffer_for_email_dlp(
                    response.headers(),
                    config.limits.response_dlp.email.include_sqlite_dump,
                )
        }
    };
    let need_user_directory_dlp = user_directory_dlp_action != ResponseDlpAction::Skip
        && config.limits.response_dlp.user_directory.is_active()
        && !config
            .limits
            .response_dlp
            .user_directory
            .is_path_excluded(request.uri.path())
        && crate::response_dlp::should_buffer_for_user_directory(response.headers());
    let need_dlp_body =
        !skip_body_buffering && (need_cc_dlp || need_email_dlp || need_user_directory_dlp);
    let need_body = !skip_body_buffering
        && (config.has_response_body_rules() || need_dlp_body || semantic_candidate);
    let mut buffered = if !need_body {
        let (parts, body) = response.into_parts();
        Buffered {
            parts,
            prefix: Bytes::new(),
            truncated: false,
            body: PrefixBody::new(Bytes::new(), Vec::new(), body),
        }
    } else {
        match tokio::time::timeout(
            config.timeouts.upstream_response,
            buffer_prefix(response, config.limits.max_response_body_bytes),
        )
        .await
        {
            Err(_) => {
                metrics.upstream_timeouts.fetch_add(1, Ordering::Relaxed);
                crate::observations::service_failure(true);
                debug!(
                    timeout = ?config.timeouts.upstream_response,
                    "timed out buffering upstream response for inspection"
                );
                return Err(HttpError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream response timed out",
                ));
            }
            Ok(Err(err)) => {
                crate::observations::service_failure(false);
                debug!(error = %err, "failed to buffer upstream response for inspection");
                return Err(HttpError::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream response failed",
                ));
            }
            Ok(Ok(buffered)) => buffered,
        }
    };

    if config.has_response_body_rules()
        && (buffered.parts.status == StatusCode::PARTIAL_CONTENT
            || buffered
                .parts
                .headers
                .contains_key(http::header::CONTENT_RANGE))
        && !is_allowed_partial_media_response(&buffered.parts.headers)
    {
        warn!(
            status = buffered.parts.status.as_u16(),
            client = %source.client_ip,
            peer = %source.peer,
            "partial response cannot be completely inspected; rejecting"
        );
        crate::observations::reject(crate::console::model::RejectionReason::ResponseInspection);
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "partial response cannot be completely inspected",
        ));
    }

    let decoded_prefix = if need_body
        && buffered
            .parts
            .headers
            .contains_key(http::header::CONTENT_ENCODING)
    {
        let permit = match Arc::clone(upload_slots).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                warn!("response decode semaphore is closed");
                return Err(HttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "response inspection unavailable",
                ));
            }
        };
        let prefix = buffered.prefix.clone();
        let headers = buffered.parts.headers.clone();
        let limit = config.limits.max_response_body_bytes;
        let truncated = buffered.truncated;
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crate::decoding::decode_response_body_for_inspection(
                &prefix, &headers, limit, truncated,
            )
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                warn!(error = %error, "response decode task failed");
                return Err(HttpError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "response decode failed",
                ));
            }
        }
    } else {
        crate::decoding::DecodeOutcome::NotEncoded
    };
    let mut body_truncated = buffered.truncated;
    let mut charset_checkable = true;
    let mut encoding_decodable = true;
    let mut inspected_prefix: Cow<'_, [u8]> = match decoded_prefix {
        crate::decoding::DecodeOutcome::NotEncoded => Cow::Borrowed(&buffered.prefix),
        crate::decoding::DecodeOutcome::Decoded { body, complete } => {
            if !complete {
                metrics
                    .response_decode_truncated
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    limit = config.limits.max_response_body_bytes,
                    status = buffered.parts.status.as_u16(),
                    "decompressed response body truncated for inspection"
                );
                body_truncated = true;
            }
            Cow::Owned(body)
        }
        crate::decoding::DecodeOutcome::Unsupported | crate::decoding::DecodeOutcome::Malformed => {
            charset_checkable = false;
            encoding_decodable = false;
            metrics
                .response_decode_skipped
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                status = buffered.parts.status.as_u16(),
                "response body encoding cannot be inspected; inspecting the raw prefix"
            );
            body_truncated = true;
            Cow::Borrowed(&buffered.prefix)
        }
    };
    if config.has_response_body_rules()
        && charset_checkable
        && !inspected_prefix.is_empty()
        && let Some(charset) = crate::decoding::uninspectable_response_charset(
            &buffered.parts.headers,
            inspected_prefix.as_ref(),
        )
    {
        metrics
            .response_decode_skipped
            .fetch_add(1, Ordering::Relaxed);
        warn!(
            status = buffered.parts.status.as_u16(),
            charset = %charset,
            "response body charset cannot be inspected; rejecting"
        );
        crate::observations::reject(crate::console::model::RejectionReason::ResponseInspection);
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "upstream response charset cannot be inspected",
        ));
    }
    if charset_checkable && !inspected_prefix.is_empty() {
        if config.decoys.enabled {
            config.decoys.runtime.observe_origin_json_body(
                buffered.parts.status,
                &buffered.parts.headers,
                inspected_prefix.as_ref(),
                body_truncated,
            );
        }
        if config.decoys.enabled
            || (config.protection.enabled
                && config.protection.behavior.enabled
                && config.protection.behavior.enumeration.enabled
                && config.protection.behavior.enumeration.detect_spa_soft_404)
        {
            config.decoys.runtime.observe_origin_html_body(
                buffered.parts.status,
                request.uri.path(),
                &buffered.parts.headers,
                inspected_prefix.as_ref(),
                inspected_prefix.len(),
                body_truncated,
            );
        }
    }
    let spa_soft_404 = charset_checkable
        && !inspected_prefix.is_empty()
        && matches!(request.method, http::Method::GET | http::Method::HEAD)
        && config.protection.enabled
        && config.protection.behavior.enabled
        && config.protection.behavior.enumeration.enabled
        && config.protection.behavior.enumeration.detect_spa_soft_404
        && config.decoys.runtime.matches_spa_shell(
            buffered.parts.status,
            request.uri.path(),
            &buffered.parts.headers,
            inspected_prefix.as_ref(),
            inspected_prefix.len(),
            body_truncated,
        );

    let semantic_not_found = semantic_candidate
        && charset_checkable
        && crate::decoy::body_looks_route_not_found(inspected_prefix.as_ref());

    let body_rules_exempt = config.is_content_route(&request.method, &request.uri);
    let request_body_targets = config.response_targets_request_body() && !body_rules_exempt;
    if request_body_targets && !inspected_request.body.is_empty() {
        // The request-phase reservation was shrunk before the upstream
        // exchange. A response rule that targets the request body rebuilds its
        // decoded forms now, so reserve the same worst case again until the
        // evaluation (and the form buffers) are gone.
        let target = inspected_request
            .body
            .len()
            .saturating_mul(REQUEST_INSPECTION_FACTOR);
        if !inspection.grow_to(target) {
            return Err(HttpError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "inspection capacity exhausted",
            ));
        }
    }
    let offload_eval = inspected_prefix.len() >= 64 * 1024
        || (request_body_targets && inspected_request.body.len() >= 64 * 1024);
    let (body_forms_complete, outcome) = if offload_eval {
        let permit = match Arc::clone(upload_slots).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                warn!("response rule evaluation semaphore is closed");
                return Err(HttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "response inspection unavailable",
                ));
            }
        };
        let cfg = Arc::clone(config);
        let req_method = request.method.clone();
        let req_uri = request.uri.clone();
        let req_headers = request.headers.clone();
        let req_body = inspected_request.body.to_vec();
        let req_truncated = inspected_request.truncated;
        let client_ip = source.client_ip;
        let resp_status = buffered.parts.status;
        let resp_headers = buffered.parts.headers.clone();
        let resp_prefix = inspected_prefix.as_ref().to_vec();
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let view = RequestView::with_body_decoding(
                &req_method,
                &req_uri,
                &req_headers,
                &req_body,
                client_ip,
                request_body_targets,
            )
            .with_body_truncated(req_truncated)
            .with_body_rules_exempt(body_rules_exempt)
            .with_country(cfg.geoip.lookup(client_ip));
            if !view.body_forms_complete {
                return (false, None);
            }
            let response_view =
                ResponseView::new(resp_status, &resp_headers, &resp_prefix, body_truncated);
            (
                true,
                Some(eval::evaluate_response(&cfg, &view, &response_view)),
            )
        })
        .await
        {
            Ok((complete, outcome)) => (complete, outcome),
            Err(error) => {
                warn!(error = %error, "response rule evaluation task failed");
                return Err(HttpError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "response inspection failed",
                ));
            }
        }
    } else {
        let view = RequestView::with_body_decoding(
            &request.method,
            &request.uri,
            &request.headers,
            inspected_request.body,
            source.client_ip,
            request_body_targets,
        )
        .with_body_truncated(inspected_request.truncated)
        .with_body_rules_exempt(body_rules_exempt)
        .with_country(config.geoip.lookup(source.client_ip));
        if !view.body_forms_complete {
            (false, None)
        } else {
            let response_view = ResponseView::new(
                buffered.parts.status,
                &buffered.parts.headers,
                inspected_prefix.as_ref(),
                body_truncated,
            );
            (
                true,
                Some(eval::evaluate_response(config, &view, &response_view)),
            )
        }
    };
    if !body_forms_complete {
        crate::observations::reject(crate::console::model::RejectionReason::ResponseInspection);
        return Err(HttpError::new(
            StatusCode::BAD_GATEWAY,
            "request body forms exceed the response inspection limit",
        ));
    }
    let outcome = outcome.expect("complete view produces evaluation outcome");

    if let Some(allowed) = &outcome.allowed {
        crate::observations::rule_match(crate::console::model::Phase::Response, false);
        crate::observations::dimension_match(
            crate::console::model::Phase::Response,
            &allowed.category,
            &allowed.rule,
            crate::config::Action::Allow,
        );
    }
    let mut response_logged_counted = false;
    if !outcome.logs.is_empty() || !outcome.detections.is_empty() {
        metrics.response_logged.fetch_add(1, Ordering::Relaxed);
        response_logged_counted = true;
    }
    for record in &outcome.logs {
        crate::observations::rule_match(crate::console::model::Phase::Response, true);
        crate::observations::dimension_match(
            crate::console::model::Phase::Response,
            &record.category,
            &record.rule,
            crate::config::Action::Log,
        );
        crate::observations::rule_detail(
            crate::console::model::Phase::Response,
            &record.category,
            &record.rule,
            crate::console::model::Disposition::Log,
        );
        info!(
            phase = record.phase.as_str(),
            category = %record.category,
            rule = %record.rule,
            action = record.action.as_str(),
            client = %source.client_ip, peer = %source.peer,
            status = buffered.parts.status.as_u16(),
            "response rule matched"
        );
    }

    let mut response_detected_counted = false;
    if !outcome.detections.is_empty() {
        metrics.response_detected.fetch_add(1, Ordering::Relaxed);
        response_detected_counted = true;
    }
    let mut response_masked_counted = false;

    for record in &outcome.detections {
        crate::observations::rule_match(crate::console::model::Phase::Response, true);
        crate::observations::dimension_match(
            crate::console::model::Phase::Response,
            &record.category,
            &record.rule,
            crate::config::Action::Log,
        );
        crate::observations::rule_detail(
            crate::console::model::Phase::Response,
            &record.category,
            &record.rule,
            crate::console::model::Disposition::Observe,
        );
        info!(
            event = "response.detected",
            phase = record.phase.as_str(),
            category = %record.category,
            rule = %record.rule,
            action = record.action.as_str(),
            enforced = false,
            rate_limited = record.rate_limited,
            client = %source.client_ip, peer = %source.peer,
            status = buffered.parts.status.as_u16(),
            "response would be blocked (detection-only mode)"
        );
    }

    if let Some(blocked) = &outcome.blocked {
        crate::observations::rule_match(crate::console::model::Phase::Response, false);
        crate::observations::dimension_match(
            crate::console::model::Phase::Response,
            &blocked.category,
            &blocked.rule,
            crate::config::Action::Block,
        );
        crate::observations::reject_rule(
            crate::console::model::RejectionReason::ResponseRule,
            &blocked.category,
            &blocked.rule,
        );
        metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
        info!(
            phase = blocked.phase.as_str(),
            category = %blocked.category,
            rule = %blocked.rule,
            action = "BLOCK",
            client = %source.client_ip, peer = %source.peer,
            status = buffered.parts.status.as_u16(),
            "response blocked"
        );
        let mut response = forward::block_response_with_stealth(
            &blocked.response,
            crate::error_page::accepts_html(&request.headers),
            stealth_error,
        );
        response.extensions_mut().insert(RuleGenerated);
        response.extensions_mut().insert(ResponseBlockInfo {
            category: blocked.category.clone(),
            rule: blocked.rule.clone(),
            enforced: true,
        });
        return Ok(response);
    }

    let mut dlp_detected: Option<&'static str> = None;
    if need_body
        && let Some(finding) = crate::response_dlp::inspect_credit_cards(
            &buffered.parts.headers,
            inspected_prefix.as_ref(),
            &config.limits.response_dlp.credit_card,
            request.uri.path(),
        )
    {
        let detection_only = config.mode() == crate::config::EnforcementMode::Detection;
        match config.limits.response_dlp.credit_card.mode {
            crate::config::ResponseDlpMode::Block if !detection_only => {
                crate::observations::rule_match(crate::console::model::Phase::Response, false);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "credit-card-pan",
                    crate::config::Action::Block,
                );
                crate::observations::reject_rule(
                    crate::console::model::RejectionReason::ResponseRule,
                    "response-dlp",
                    "credit-card-pan",
                );
                metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "credit-card-pan",
                    action = "BLOCK",
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response blocked"
                );
                let mut response = forward::block_response_with_stealth(
                    &crate::config::ResponseSpec::default(),
                    crate::error_page::accepts_html(&request.headers),
                    stealth_error,
                );
                response.extensions_mut().insert(RuleGenerated);
                response.extensions_mut().insert(ResponseBlockInfo {
                    category: "response-dlp".to_owned(),
                    rule: "credit-card-pan".to_owned(),
                    enforced: true,
                });
                return Ok(response);
            }
            crate::config::ResponseDlpMode::Block => {
                dlp_detected = Some("credit-card-pan");
                if !response_detected_counted {
                    metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                    response_detected_counted = true;
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "credit-card-pan",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "credit-card-pan",
                    crate::console::model::Disposition::Observe,
                );
                info!(
                    event = "response.detected",
                    phase = "response",
                    category = "response-dlp",
                    rule = "credit-card-pan",
                    action = "BLOCK",
                    enforced = false,
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response would be blocked (detection-only mode)"
                );
            }
            crate::config::ResponseDlpMode::Log => {
                if !response_logged_counted {
                    metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                    response_logged_counted = true;
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "credit-card-pan",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "credit-card-pan",
                    crate::console::model::Disposition::Log,
                );
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "credit-card-pan",
                    action = "LOG",
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response rule matched"
                );
            }
            crate::config::ResponseDlpMode::Off => {}
        }
    }

    let detection_only = config.mode() == crate::config::EnforcementMode::Detection;
    let mut user_directory_masked = false;

    if need_user_directory_dlp
        && !encoding_decodable
        && user_directory_dlp_action != ResponseDlpAction::Skip
        && config.limits.response_dlp.user_directory.mode == crate::config::ResponseDlpMode::Block
        && !detection_only
    {
        crate::observations::rule_match(crate::console::model::Phase::Response, false);
        crate::observations::dimension_match(
            crate::console::model::Phase::Response,
            "response-dlp",
            "user-directory-bulk",
            crate::config::Action::Block,
        );
        crate::observations::reject_rule(
            crate::console::model::RejectionReason::ResponseRule,
            "response-dlp",
            "user-directory-bulk",
        );
        metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
        info!(
            phase = "response",
            category = "response-dlp",
            rule = "user-directory-bulk",
            action = "BLOCK",
            kind = "undecodable_encoding",
            records = 0,
            scope = config.limits.response_dlp.user_directory.scope.as_str(),
            client = %source.client_ip,
            peer = %source.peer,
            status = buffered.parts.status.as_u16(),
            "response blocked"
        );
        let mut response = forward::block_response_with_stealth(
            &crate::config::ResponseSpec::default(),
            crate::error_page::accepts_html(&request.headers),
            stealth_error,
        );
        response.extensions_mut().insert(RuleGenerated);
        response.extensions_mut().insert(ResponseBlockInfo {
            category: "response-dlp".to_owned(),
            rule: "user-directory-bulk".to_owned(),
            enforced: true,
        });
        return Ok(response);
    }

    let user_directory_finding =
        if need_body && user_directory_dlp_action != ResponseDlpAction::Skip {
            crate::response_dlp::inspect_user_directory(
                &buffered.parts.headers,
                inspected_prefix.as_ref(),
                &config.limits.response_dlp.user_directory,
                request.uri.path(),
                body_truncated,
            )
        } else {
            None
        };

    let email_finding = if need_body
        && email_dlp_action != ResponseDlpAction::Skip
        && let Some(inspection_result) = crate::response_dlp::inspect_emails_detailed(
            &buffered.parts.headers,
            inspected_prefix.as_ref(),
            &config.limits.response_dlp.email,
            request.uri.path(),
        ) {
        let drip_trigger = if config.limits.response_dlp.email.drip.is_active()
            && !inspection_result.is_sqlite_dump
        {
            let cookies = crate::request_view::cookie_pairs(&request.headers);
            let bearer = crate::protection::bearer_token(&request.headers);
            let host = crate::proxy::server::session_host(request);
            protection.observe_response_emails(
                source.client_ip,
                &host,
                &cookies,
                bearer,
                request.uri.path(),
                &inspection_result.unique_hashes,
                &config.protection,
                &config.limits.response_dlp.email.drip,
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
    } else {
        None
    };
    let email_effective_action = email_finding.map(|finding| {
        if finding.kind == crate::response_dlp::EmailFindingKind::SqliteDump || !encoding_decodable
        {
            ResponseDlpAction::Block
        } else {
            email_dlp_action
        }
    });
    let email_enforced_block = email_finding.is_some()
        && config.limits.response_dlp.email.mode == crate::config::ResponseDlpMode::Block
        && !detection_only
        && email_effective_action == Some(ResponseDlpAction::Block);

    if let Some(finding) = user_directory_finding {
        let scope = config.limits.response_dlp.user_directory.scope.as_str();
        let action_label = match user_directory_dlp_action {
            ResponseDlpAction::Mask => "MASK",
            ResponseDlpAction::Block | ResponseDlpAction::Skip => "BLOCK",
        };
        match config.limits.response_dlp.user_directory.mode {
            crate::config::ResponseDlpMode::Block
                if !detection_only && user_directory_dlp_action == ResponseDlpAction::Mask =>
            {
                if email_enforced_block {
                    // A stronger independent email DLP block applies below.
                } else if !body_truncated
                    && !finding.truncated
                    && encoding_decodable
                    && let Some((masked, masked_fields)) =
                        crate::response_dlp::mask_user_directory_bytes(inspected_prefix.as_ref())
                {
                    if !response_masked_counted {
                        metrics.response_masked.fetch_add(1, Ordering::Relaxed);
                        response_masked_counted = true;
                    }
                    crate::observations::rule_match(crate::console::model::Phase::Response, true);
                    crate::observations::dimension_match(
                        crate::console::model::Phase::Response,
                        "response-dlp",
                        "user-directory-bulk",
                        crate::config::Action::Log,
                    );
                    crate::observations::rule_detail(
                        crate::console::model::Phase::Response,
                        "response-dlp",
                        "user-directory-bulk",
                        crate::console::model::Disposition::Log,
                    );
                    buffered.parts.headers.remove(CONTENT_ENCODING);
                    buffered.parts.headers.remove(TRANSFER_ENCODING);
                    buffered.parts.headers.remove(ETAG);
                    buffered
                        .parts
                        .headers
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    if let Ok(len) = HeaderValue::from_str(&masked.len().to_string()) {
                        buffered.parts.headers.insert(CONTENT_LENGTH, len);
                    } else {
                        buffered.parts.headers.remove(CONTENT_LENGTH);
                    }
                    inspected_prefix = Cow::Owned(masked);
                    user_directory_masked = true;
                    info!(
                        phase = "response",
                        category = "response-dlp",
                        rule = "user-directory-bulk",
                        action = "MASK",
                        kind = "user_directory",
                        records = finding.records,
                        truncated = finding.truncated,
                        masked_fields,
                        scope,
                        client = %source.client_ip,
                        peer = %source.peer,
                        status = buffered.parts.status.as_u16(),
                        "response bulk user directory masked"
                    );
                } else {
                    crate::observations::rule_match(crate::console::model::Phase::Response, false);
                    crate::observations::dimension_match(
                        crate::console::model::Phase::Response,
                        "response-dlp",
                        "user-directory-bulk",
                        crate::config::Action::Block,
                    );
                    crate::observations::reject_rule(
                        crate::console::model::RejectionReason::ResponseRule,
                        "response-dlp",
                        "user-directory-bulk",
                    );
                    metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                    info!(
                        phase = "response",
                        category = "response-dlp",
                        rule = "user-directory-bulk",
                        action = "BLOCK",
                        kind = "user_directory",
                        records = finding.records,
                        truncated = finding.truncated,
                        scope,
                        client = %source.client_ip,
                        peer = %source.peer,
                        status = buffered.parts.status.as_u16(),
                        "response blocked"
                    );
                    let mut response = forward::block_response_with_stealth(
                        &crate::config::ResponseSpec::default(),
                        crate::error_page::accepts_html(&request.headers),
                        stealth_error,
                    );
                    response.extensions_mut().insert(RuleGenerated);
                    response.extensions_mut().insert(ResponseBlockInfo {
                        category: "response-dlp".to_owned(),
                        rule: "user-directory-bulk".to_owned(),
                        enforced: true,
                    });
                    return Ok(response);
                }
            }
            crate::config::ResponseDlpMode::Block if !detection_only => {
                crate::observations::rule_match(crate::console::model::Phase::Response, false);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "user-directory-bulk",
                    crate::config::Action::Block,
                );
                crate::observations::reject_rule(
                    crate::console::model::RejectionReason::ResponseRule,
                    "response-dlp",
                    "user-directory-bulk",
                );
                metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "user-directory-bulk",
                    action = "BLOCK",
                    kind = "user_directory",
                    records = finding.records,
                    truncated = finding.truncated,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response blocked"
                );
                let mut response = forward::block_response_with_stealth(
                    &crate::config::ResponseSpec::default(),
                    crate::error_page::accepts_html(&request.headers),
                    stealth_error,
                );
                response.extensions_mut().insert(RuleGenerated);
                response.extensions_mut().insert(ResponseBlockInfo {
                    category: "response-dlp".to_owned(),
                    rule: "user-directory-bulk".to_owned(),
                    enforced: true,
                });
                return Ok(response);
            }
            crate::config::ResponseDlpMode::Block => {
                if dlp_detected.is_none() {
                    dlp_detected = Some("user-directory-bulk");
                }
                if !response_detected_counted {
                    metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                    response_detected_counted = true;
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "user-directory-bulk",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "user-directory-bulk",
                    crate::console::model::Disposition::Observe,
                );
                info!(
                    event = "response.detected",
                    phase = "response",
                    category = "response-dlp",
                    rule = "user-directory-bulk",
                    action = action_label,
                    enforced = false,
                    kind = "user_directory",
                    records = finding.records,
                    truncated = finding.truncated,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response would be blocked (detection-only mode)"
                );
            }
            crate::config::ResponseDlpMode::Log => {
                if !response_logged_counted {
                    metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                    response_logged_counted = true;
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "user-directory-bulk",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "user-directory-bulk",
                    crate::console::model::Disposition::Log,
                );
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "user-directory-bulk",
                    action = "LOG",
                    disposition = action_label,
                    kind = "user_directory",
                    records = finding.records,
                    truncated = finding.truncated,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response rule matched"
                );
            }
            crate::config::ResponseDlpMode::Off => {}
        }
    }

    if let Some(finding) = email_finding {
        let scope = config.limits.response_dlp.email.scope.as_str();
        // Binary SQLite dumps and undecodable Content-Encoding streams cannot
        // be text-masked safely; always fail closed to BLOCK.
        let effective_action = email_effective_action.expect("email finding has an action");
        let action_label = match effective_action {
            ResponseDlpAction::Mask => "MASK",
            ResponseDlpAction::Block | ResponseDlpAction::Skip => "BLOCK",
        };
        match config.limits.response_dlp.email.mode {
            crate::config::ResponseDlpMode::Block
                if !detection_only && effective_action == ResponseDlpAction::Mask =>
            {
                let encodings = if body_truncated {
                    crate::decoding::parse_content_encodings(&buffered.parts.headers)
                } else {
                    Some(Vec::new())
                };
                if let Some(encodings) = encodings {
                    if !response_masked_counted {
                        metrics.response_masked.fetch_add(1, Ordering::Relaxed);
                    }
                    crate::observations::rule_match(crate::console::model::Phase::Response, true);
                    crate::observations::dimension_match(
                        crate::console::model::Phase::Response,
                        "response-dlp",
                        "email-bulk-exfiltration",
                        crate::config::Action::Log,
                    );
                    crate::observations::rule_detail(
                        crate::console::model::Phase::Response,
                        "response-dlp",
                        "email-bulk-exfiltration",
                        crate::console::model::Disposition::Log,
                    );
                    let mut parts = buffered.parts;
                    parts.headers.remove(CONTENT_ENCODING);
                    parts.headers.remove(TRANSFER_ENCODING);
                    parts.headers.remove(ETAG);
                    parts
                        .headers
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

                    if !body_truncated {
                        let (masked, masked_total) =
                            crate::response_dlp::mask_emails_bytes(inspected_prefix.as_ref());
                        if let Ok(len) = HeaderValue::from_str(&masked.len().to_string()) {
                            parts.headers.insert(CONTENT_LENGTH, len);
                        } else {
                            parts.headers.remove(CONTENT_LENGTH);
                        }
                        info!(
                            phase = "response",
                            category = "response-dlp",
                            rule = "email-bulk-exfiltration",
                            action = "MASK",
                            kind = finding.kind.as_str(),
                            matches = finding.count,
                            masked = masked_total,
                            scope,
                            streaming = false,
                            client = %source.client_ip,
                            peer = %source.peer,
                            status = parts.status.as_u16(),
                            "response bulk emails masked"
                        );
                        return Ok(Response::from_parts(parts, crate::proxy::full_body(masked)));
                    }

                    parts.headers.remove(CONTENT_LENGTH);
                    info!(
                        phase = "response",
                        category = "response-dlp",
                        rule = "email-bulk-exfiltration",
                        action = "MASK",
                        kind = finding.kind.as_str(),
                        matches = finding.count,
                        scope,
                        streaming = true,
                        client = %source.client_ip,
                        peer = %source.peer,
                        status = parts.status.as_u16(),
                        "response bulk emails streaming masked"
                    );
                    inspection.shrink_to(buffered.body.held_bytes());
                    let guarded_raw = buffered.body.with_guard(Arc::new(inspection)).boxed();
                    if encodings.is_empty() {
                        let body = StreamingEmailMaskedBody::new(guarded_raw).boxed();
                        return Ok(Response::from_parts(parts, body));
                    }
                    let permit = match Arc::clone(upload_slots).acquire_owned().await {
                        Ok(permit) => permit,
                        Err(_) => {
                            warn!("response streaming mask semaphore is closed");
                            return Err(HttpError::new(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "response inspection unavailable",
                            ));
                        }
                    };
                    let max_decompressed = config
                        .limits
                        .max_response_body_bytes
                        .saturating_mul(8)
                        .max(STREAM_MASK_MIN_DECOMPRESSED_CAP_BYTES);
                    let body = spawn_streaming_decoded_email_masker(
                        guarded_raw,
                        encodings,
                        permit,
                        max_decompressed,
                    );
                    return Ok(Response::from_parts(parts, body));
                }
                // Unsupported encoding layers fall through to fail-closed block.
                crate::observations::rule_match(crate::console::model::Phase::Response, false);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::config::Action::Block,
                );
                crate::observations::reject_rule(
                    crate::console::model::RejectionReason::ResponseRule,
                    "response-dlp",
                    "email-bulk-exfiltration",
                );
                metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "email-bulk-exfiltration",
                    action = "BLOCK",
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response blocked"
                );
                let mut response = forward::block_response_with_stealth(
                    &crate::config::ResponseSpec::default(),
                    crate::error_page::accepts_html(&request.headers),
                    stealth_error,
                );
                response.extensions_mut().insert(RuleGenerated);
                response.extensions_mut().insert(ResponseBlockInfo {
                    category: "response-dlp".to_owned(),
                    rule: "email-bulk-exfiltration".to_owned(),
                    enforced: true,
                });
                return Ok(response);
            }
            crate::config::ResponseDlpMode::Block if !detection_only => {
                crate::observations::rule_match(crate::console::model::Phase::Response, false);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::config::Action::Block,
                );
                crate::observations::reject_rule(
                    crate::console::model::RejectionReason::ResponseRule,
                    "response-dlp",
                    "email-bulk-exfiltration",
                );
                metrics.response_blocked.fetch_add(1, Ordering::Relaxed);
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "email-bulk-exfiltration",
                    action = "BLOCK",
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response blocked"
                );
                let mut response = forward::block_response_with_stealth(
                    &crate::config::ResponseSpec::default(),
                    crate::error_page::accepts_html(&request.headers),
                    stealth_error,
                );
                response.extensions_mut().insert(RuleGenerated);
                response.extensions_mut().insert(ResponseBlockInfo {
                    category: "response-dlp".to_owned(),
                    rule: "email-bulk-exfiltration".to_owned(),
                    enforced: true,
                });
                return Ok(response);
            }
            crate::config::ResponseDlpMode::Block => {
                if dlp_detected.is_none() {
                    dlp_detected = Some("email-bulk-exfiltration");
                }
                if !response_detected_counted {
                    metrics.response_detected.fetch_add(1, Ordering::Relaxed);
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::console::model::Disposition::Observe,
                );
                info!(
                    event = "response.detected",
                    phase = "response",
                    category = "response-dlp",
                    rule = "email-bulk-exfiltration",
                    action = action_label,
                    enforced = false,
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response would be blocked (detection-only mode)"
                );
            }
            crate::config::ResponseDlpMode::Log => {
                if !response_logged_counted {
                    metrics.response_logged.fetch_add(1, Ordering::Relaxed);
                }
                crate::observations::rule_match(crate::console::model::Phase::Response, true);
                crate::observations::dimension_match(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::config::Action::Log,
                );
                crate::observations::rule_detail(
                    crate::console::model::Phase::Response,
                    "response-dlp",
                    "email-bulk-exfiltration",
                    crate::console::model::Disposition::Log,
                );
                info!(
                    phase = "response",
                    category = "response-dlp",
                    rule = "email-bulk-exfiltration",
                    action = "LOG",
                    disposition = action_label,
                    kind = finding.kind.as_str(),
                    matches = finding.count,
                    scope,
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = buffered.parts.status.as_u16(),
                    "response rule matched"
                );
            }
            crate::config::ResponseDlpMode::Off => {}
        }
    }

    if config.limits.jwt.algorithm_confusion && buffered.parts.status.is_success() {
        let origin = crate::jwt::origin_key(config.upstream.authority(), &request.headers);
        jwt_observer.observe_response(
            &origin,
            buffered.parts.status,
            &request.headers,
            request.uri.query(),
            inspected_request.body,
            &buffered.parts.headers,
            inspected_prefix.as_ref(),
        );
    }

    if buffered.truncated {
        metrics.response_truncated.fetch_add(1, Ordering::Relaxed);
        debug!(
            limit = config.limits.max_response_body_bytes,
            status = buffered.parts.status.as_u16(),
            "response body truncated for inspection"
        );
    }

    // Only the buffered bytes stay alive while the client drains the
    // response; release the rest of the worst-case reservation.
    let mut forwarded = if user_directory_masked {
        drop(buffered.body);
        inspection.shrink_to(0);
        Response::from_parts(
            buffered.parts,
            crate::proxy::full_body(Bytes::copy_from_slice(inspected_prefix.as_ref())),
        )
    } else {
        inspection.shrink_to(buffered.body.held_bytes());
        Response::from_parts(
            buffered.parts,
            buffered.body.with_guard(Arc::new(inspection)).boxed(),
        )
    };
    if spa_soft_404 {
        forwarded.extensions_mut().insert(SpaSoft404);
    }
    if semantic_not_found {
        forwarded.extensions_mut().insert(SemanticNotFound);
    }
    if let Some(detected) = outcome.detections.first() {
        forwarded.extensions_mut().insert(ResponseBlockInfo {
            category: detected.category.clone(),
            rule: detected.rule.clone(),
            enforced: false,
        });
    } else if let Some(rule) = dlp_detected {
        forwarded.extensions_mut().insert(ResponseBlockInfo {
            category: "response-dlp".to_owned(),
            rule: rule.to_owned(),
            enforced: false,
        });
    }
    Ok(forwarded)
}

const STREAM_MASK_MIN_DECOMPRESSED_CAP_BYTES: usize = 64 * 1024 * 1024;
const STREAM_MASK_READ_CHUNK_BYTES: usize = 16 * 1024;
const STREAM_MASK_CHANNEL_CAPACITY: usize = 4;

/// Streaming HTTP body wrapper that masks email addresses chunk-by-chunk across
/// an uncompressed upstream response without buffering the entire body.
struct StreamingEmailMaskedBody {
    inner: ProxyBody,
    masker: crate::response_dlp::StreamingEmailMasker,
    done: bool,
}

impl StreamingEmailMaskedBody {
    fn new(inner: ProxyBody) -> Self {
        Self {
            inner,
            masker: crate::response_dlp::StreamingEmailMasker::new(),
            done: false,
        }
    }
}

impl Body for StreamingEmailMaskedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    let masked = this.masker.push_chunk(&data);
                    if !masked.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(masked)))));
                    }
                }
                Poll::Ready(None) => {
                    this.done = true;
                    let final_bytes = this.masker.finish();
                    if !final_bytes.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(final_bytes)))));
                    }
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, String>>,
    current: Bytes,
    offset: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, String>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(msg)) => return Err(std::io::Error::other(msg)),
                None => return Ok(0),
            }
        }
        let available = &self.current[self.offset..];
        let take = available.len().min(buf.len());
        buf[..take].copy_from_slice(&available[..take]);
        self.offset += take;
        if self.offset >= self.current.len() {
            self.current = Bytes::new();
            self.offset = 0;
        }
        Ok(take)
    }
}

struct ChannelMaskedBody {
    rx: mpsc::Receiver<Result<Bytes, BoxError>>,
    _cancel: Option<oneshot::Sender<()>>,
    done: bool,
}

impl ChannelMaskedBody {
    fn new(rx: mpsc::Receiver<Result<Bytes, BoxError>>, cancel: oneshot::Sender<()>) -> Self {
        Self {
            rx,
            _cancel: Some(cancel),
            done: false,
        }
    }
}

impl Body for ChannelMaskedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(data))) => Poll::Ready(Some(Ok(Frame::data(data)))),
            Poll::Ready(Some(Err(err))) => {
                this.done = true;
                this._cancel = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.done = true;
                this._cancel = None;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

fn spawn_streaming_decoded_email_masker(
    mut raw_body: ProxyBody,
    encodings: Vec<String>,
    permit: tokio::sync::OwnedSemaphorePermit,
    max_decompressed_bytes: usize,
) -> ProxyBody {
    let (raw_tx, raw_rx) = mpsc::channel::<Result<Bytes, String>>(STREAM_MASK_CHANNEL_CAPACITY);
    let (out_tx, out_rx) = mpsc::channel::<Result<Bytes, BoxError>>(STREAM_MASK_CHANNEL_CAPACITY);
    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                _ = &mut cancel_rx => break,
                frame = raw_body.frame() => frame,
            };
            match next {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    let sent = tokio::select! {
                        _ = &mut cancel_rx => break,
                        res = raw_tx.send(Ok(data)) => res,
                    };
                    if sent.is_err() {
                        break;
                    }
                }
                Some(Err(err)) => {
                    let _ = raw_tx.send(Err(err.to_string())).await;
                    break;
                }
                None => break,
            }
        }
    });

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let reader: Box<dyn std::io::Read + Send> = Box::new(ChannelReader::new(raw_rx));
        let Some(mut decoder) = crate::decoding::streaming_content_decoder(reader, &encodings)
        else {
            let _ = out_tx.blocking_send(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unsupported response content-encoding for streaming masking",
            ))));
            return;
        };
        let mut masker = crate::response_dlp::StreamingEmailMasker::new();
        let mut buf = vec![0u8; STREAM_MASK_READ_CHUNK_BYTES];
        let mut total_decoded = 0usize;
        loop {
            match decoder.read(&mut buf) {
                Ok(0) => {
                    let tail = masker.finish();
                    if !tail.is_empty() {
                        let _ = out_tx.blocking_send(Ok(Bytes::from(tail)));
                    }
                    return;
                }
                Ok(n) => {
                    total_decoded = total_decoded.saturating_add(n);
                    if total_decoded > max_decompressed_bytes {
                        let _ = out_tx.blocking_send(Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "decompressed response exceeded streaming email mask limit",
                        ))));
                        return;
                    }
                    let masked = masker.push_chunk(&buf[..n]);
                    if !masked.is_empty() && out_tx.blocking_send(Ok(Bytes::from(masked))).is_err()
                    {
                        return;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = out_tx.blocking_send(Err(Box::new(err)));
                    return;
                }
            }
        }
    });

    ChannelMaskedBody::new(out_rx, cancel_tx).boxed()
}

fn response_media_type(headers: &http::HeaderMap) -> Option<String> {
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())?;
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    (!media.is_empty()).then_some(media)
}

/// True when the response is a Server-Sent Events stream (`text/event-stream`).
/// SSE streams must not be buffered waiting for EOF or capped by the fixed
/// `timeouts.response_body` deadline.
pub(crate) fn is_event_stream(headers: &http::HeaderMap) -> bool {
    response_media_type(headers).is_some_and(|media| media == "text/event-stream")
}

/// True when the response is a streaming meta-framework wire protocol such as
/// Next.js React Server Components Flight (`text/x-component`) or Hotwire Turbo
/// Streams (`text/vnd.turbo-stream.html`) whose chunks must flush progressively.
pub(crate) fn is_streaming_framework_response(headers: &http::HeaderMap) -> bool {
    response_media_type(headers)
        .is_some_and(|media| media == "text/x-component" || media == "text/vnd.turbo-stream.html")
}

/// True when a successful non-partial response is a static client asset or
/// non-markup binary media type that response-body leak scanning should stream
/// directly without decompressing and buffering up to `max_response_body_bytes`.
pub(crate) fn is_skippable_static_asset_response(
    status: StatusCode,
    path: &str,
    headers: &http::HeaderMap,
) -> bool {
    if !status.is_success()
        || status == StatusCode::PARTIAL_CONTENT
        || headers.contains_key(http::header::CONTENT_RANGE)
    {
        return false;
    }
    let Some(media) = response_media_type(headers) else {
        return false;
    };
    if media.starts_with("audio/")
        || media.starts_with("video/")
        || media.starts_with("font/")
        || media == "application/wasm"
        || (media.starts_with("image/") && media != "image/svg+xml" && !media.ends_with("+xml"))
    {
        return true;
    }
    if matches!(
        media.as_str(),
        "application/javascript" | "text/javascript" | "application/ecmascript" | "text/css"
    ) && crate::protection::all_path_forms_static(path)
    {
        return true;
    }
    false
}

/// True when upstream response-body buffering should be bypassed so streaming
/// responses and static client assets flow without stalling or truncation.
/// Status and response-header rules still evaluate on the response head.
pub(crate) fn should_skip_body_buffering(
    status: StatusCode,
    path: &str,
    headers: &http::HeaderMap,
) -> bool {
    is_event_stream(headers)
        || is_streaming_framework_response(headers)
        || is_skippable_static_asset_response(status, path, headers)
}

/// Allow HTTP `206 Partial Content` responses under active `response_body`
/// rules only when the partial representation is uncompressed and carries an
/// explicit non-markup media type (`audio/*`, `video/*`, raster `image/*`, or
/// `application/pdf`). Textual, JSON, SVG, generic octet-stream, untyped, and
/// compressed partial responses cannot be completely inspected across byte
/// ranges and fail closed.
fn is_allowed_partial_media_response(headers: &http::HeaderMap) -> bool {
    if headers.contains_key(http::header::CONTENT_ENCODING) {
        return false;
    }
    let Some(media) = response_media_type(headers) else {
        return false;
    };
    if media.starts_with("audio/") || media.starts_with("video/") || media == "application/pdf" {
        return true;
    }
    media.starts_with("image/") && media != "image/svg+xml" && !media.ends_with("+xml")
}
