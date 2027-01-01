//! Recognize upstream "route not found" responses that use a non-404 status
//! (for example Express `500 Error: Unexpected path: ...`) so decoys can treat
//! them as semantic 404s without per-site prefix configuration.

use http::{HeaderMap, StatusCode, request::Parts};
use std::time::Instant;

use crate::admin_access::AdminAccessState;
use crate::client_ip::ClientSource;
use crate::config::CompiledConfig;

const MAX_ERROR_BODY_SCAN_BYTES: usize = 8192;

const ROUTE_NOT_FOUND_MARKERS: &[&str] = &[
    "unexpected path:",
    "cannot get /",
    "cannot post /",
    "cannot put /",
    "cannot patch /",
    "cannot delete /",
    "cannot head /",
    "cannot options /",
    "404 page not found",
    "no route matched",
    "no route matches",
    "no route found for",
    "no matching route",
    "route not found",
    "routenotfoundexception",
    "\"error\":\"not_found\"",
    "\"error\": \"not_found\"",
];

fn response_media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(http::header::CONTENT_TYPE)?.to_str().ok()?;
    let media = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    Some(media)
}

fn is_candidate_media_type(media: &str) -> bool {
    matches!(
        media,
        "text/html" | "application/xhtml+xml" | "text/plain" | "application/json" | "text/json"
    ) || media.ends_with("+json")
}

/// Cheap pre-check for an upstream response that may carry a semantic 404 in
/// its body. Only selected error statuses and textual/JSON error pages qualify.
pub(crate) fn semantic_not_found_candidate(
    config: &CompiledConfig,
    source: ClientSource,
    parts: &Parts,
    status: StatusCode,
    headers: &HeaderMap,
    admin_access: Option<&AdminAccessState>,
) -> bool {
    if !super::active(config) || !config.decoys.ghost.upstream_404 {
        return false;
    }
    if !(status.is_server_error()
        || matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::METHOD_NOT_ALLOWED
        ))
    {
        return false;
    }
    if !response_media_type(headers).is_some_and(|media| is_candidate_media_type(&media)) {
        return false;
    }
    if crate::proxy::response::should_skip_body_buffering(status, parts.uri.path(), headers) {
        return false;
    }
    if super::exempt(source.client_ip, &config.protection) {
        return false;
    }
    let Some(site_index) = config.decoys.site_index(&parts.headers) else {
        return false;
    };
    let site = config.decoys.effective_site_for_request(site_index, parts);
    let forms = crate::request_view::path_forms(parts.uri.path());
    if forms
        .iter()
        .any(|form| site.disabled_paths.contains(form.as_ref()))
    {
        return false;
    }
    if let Some(state) = admin_access
        && config.admin_access.enabled
        && config.admin_access.has_operator_open_override(
            state,
            crate::protection::normalize_ip(source.client_ip),
            &forms,
            Instant::now(),
        )
    {
        return false;
    }
    true
}

/// True when the inspected error body explicitly reports a missing route.
pub(crate) fn body_looks_route_not_found(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let slice = &body[..body.len().min(MAX_ERROR_BODY_SCAN_BYTES)];
    let lower = String::from_utf8_lossy(slice).to_ascii_lowercase();
    ROUTE_NOT_FOUND_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_route_not_found_signatures() {
        assert!(body_looks_route_not_found(
            b"<title>Error: Unexpected path: /api/v1/storage/env</title>"
        ));
        assert!(body_looks_route_not_found(b"Cannot GET /missing"));
        assert!(body_looks_route_not_found(b"404 page not found\n"));
        assert!(body_looks_route_not_found(
            br#"{"error":"not_found","message":"unknown"}"#
        ));
        assert!(body_looks_route_not_found(br#"{"error": "not_found"}"#));
        assert!(body_looks_route_not_found(
            b"RouteNotFoundException: No routes matched"
        ));
        assert!(body_looks_route_not_found(
            b"No route matches [GET] /api/v1/storage/env"
        ));
        assert!(body_looks_route_not_found(
            b"No route found for GET /api/v1/storage/env"
        ));
    }

    #[test]
    fn ignores_normal_server_errors() {
        assert!(!body_looks_route_not_found(
            b"Internal Server Error: database unavailable"
        ));
        assert!(!body_looks_route_not_found(
            b"<h1>503 Service Unavailable</h1>"
        ));
        assert!(!body_looks_route_not_found(b"resource not found"));
        assert!(!body_looks_route_not_found(b""));
    }

    #[test]
    fn candidate_media_types_are_textual_or_json() {
        assert!(is_candidate_media_type("text/html"));
        assert!(is_candidate_media_type("application/problem+json"));
        assert!(is_candidate_media_type("text/plain"));
        assert!(!is_candidate_media_type("image/png"));
        assert!(!is_candidate_media_type("application/octet-stream"));
    }
}
