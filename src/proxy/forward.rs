use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::time::Duration;

use http::header::{
    CONNECTION, CONTENT_TYPE, COOKIE, EXPECT, HOST, HeaderMap, HeaderName, HeaderValue,
};
use http::{Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use tracing::debug;

use crate::client_ip::ClientSource;
use crate::config::{CompiledConfig, ResponseSpec};
use crate::protection::normalize_ip;
use crate::proxy::BodyExt;
use crate::proxy::client::UpstreamClient;
use crate::proxy::{BoxError, ProxyBody, full_body};

#[derive(Debug)]
pub struct HttpError {
    pub status: StatusCode,
    pub message: &'static str,
    pub retry_after: Option<Duration>,
    pub rejection_reason: Option<crate::console::model::RejectionReason>,
}

impl HttpError {
    pub fn new(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            message,
            retry_after: None,
            rejection_reason: if status == StatusCode::PAYLOAD_TOO_LARGE {
                Some(crate::console::model::RejectionReason::Body)
            } else if status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
                Some(crate::console::model::RejectionReason::Decode)
            } else if status == StatusCode::SERVICE_UNAVAILABLE {
                Some(crate::console::model::RejectionReason::Overload)
            } else if status.is_server_error() {
                None
            } else {
                Some(crate::console::model::RejectionReason::Protocol)
            },
        }
    }

    pub fn with_retry_after(
        status: StatusCode,
        message: &'static str,
        retry_after: Duration,
    ) -> Self {
        Self {
            retry_after: Some(retry_after),
            ..Self::new(status, message)
        }
    }

    pub fn with_reason(mut self, reason: crate::console::model::RejectionReason) -> Self {
        self.rejection_reason = Some(reason);
        self
    }
}

pub fn error_response(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let mut response = Response::new(full_body(message.to_owned()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub fn error_response_for(error: &HttpError, accepts_html: bool) -> Response<ProxyBody> {
    error_response_for_with_stealth(error, accepts_html, false)
}

pub fn error_response_for_with_stealth(
    error: &HttpError,
    accepts_html: bool,
    stealth: bool,
) -> Response<ProxyBody> {
    if accepts_html && let Some(mut response) = crate::error_page::page_for(error.status, stealth) {
        if let Some(retry_after) = error.retry_after
            && let Ok(value) = HeaderValue::from_str(&retry_after.as_secs().max(1).to_string())
        {
            response.headers_mut().insert("retry-after", value);
        }
        return response;
    }
    let mut response = error_response(error.status, error.message);
    if let Some(retry_after) = error.retry_after
        && let Ok(value) = HeaderValue::from_str(&retry_after.as_secs().max(1).to_string())
    {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

pub fn block_response(spec: &ResponseSpec, accepts_html: bool) -> Response<ProxyBody> {
    block_response_with_stealth(spec, accepts_html, false)
}

pub fn block_response_with_stealth(
    spec: &ResponseSpec,
    accepts_html: bool,
    stealth: bool,
) -> Response<ProxyBody> {
    let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::FORBIDDEN);
    if accepts_html
        && spec.body.is_none()
        && let Some(response) = crate::error_page::page_for(status, stealth)
    {
        return response;
    }
    let body = spec.body.clone().unwrap_or_else(|| "Forbidden".to_owned());
    error_response(status, &body)
}

pub async fn forward_request(
    client: &UpstreamClient,
    config: &CompiledConfig,
    parts: &http::request::Parts,
    body: ProxyBody,
    source: ClientSource,
    scheme: &'static str,
    exchange_timeout: Duration,
) -> Result<Response<ProxyBody>, HttpError> {
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    let uri = config.upstream.request_uri(path_and_query).map_err(|err| {
        debug!(error = %err, "failed to build upstream URI");
        HttpError::new(StatusCode::BAD_GATEWAY, "invalid upstream URI")
    })?;

    let mut request = Request::new(body);
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    copy_forward_headers(&parts.headers, request.headers_mut());
    // The body is already framed and read, so the client is past the point a
    // `100-continue` handshake would serve. Forwarding the expectation would
    // ask the origin for an interim response nobody waits for; drop it.
    request.headers_mut().remove(EXPECT);
    coalesce_cookie_headers(request.headers_mut())?;
    if let Some(host) = parts.headers.get(HOST).cloned() {
        request.headers_mut().insert(HOST, host);
    }
    set_forwarded_headers(
        request.headers_mut(),
        &parts.headers,
        &parts.uri,
        source.client_ip,
        scheme,
    );

    let result = tokio::time::timeout(exchange_timeout, client.request(request)).await;

    let response = match result {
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

    Ok(convert_response(response))
}

/// Headers that attest a client identity or rewrite the request target. A
/// client can forge all of them, so applications behind Kunato must rely on
/// the canonical `X-Forwarded-*` trio (rewritten below) instead; the forged
/// copies are removed from every forwarded request. Routing overrides
/// (`X-Original-URL` and friends) are removed too: letting them reach the
/// origin would let a request that passed path rules be routed somewhere else.
const LEGACY_IDENTITY_HEADERS: [&str; 13] = [
    "forwarded",
    "x-real-ip",
    "x-client-ip",
    "x-forwarded-port",
    "x-forwarded-host",
    "x-forwarded-uri",
    "cf-connecting-ip",
    "true-client-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-prefix",
    "x-http-method-override",
    "x-method-override",
];

/// Internal meta-framework routing headers (Next.js / Vercel edge-runtime
/// internal invocation headers) that an external client has no legitimate
/// reason to send and that can bypass middleware or rewrite route matching if
/// forwarded to the origin.
const INTERNAL_FRAMEWORK_HEADERS: [&str; 9] = [
    "x-middleware-subrequest",
    "x-middleware-invoke",
    "x-middleware-next",
    "x-matched-path",
    "x-now-route-matches",
    "x-invoke-path",
    "x-invoke-query",
    "x-invoke-status",
    "x-invoke-output",
];

/// The only forwarded-prefixed headers Kunato writes itself. Every other
/// `X-Forwarded-*` copy is client-controlled and is stripped, so a proxy or
/// authentication service behind Kunato cannot be steered by a forged value
/// such as `X-Forwarded-Uri` (OAuth2 Proxy CVE-2026-40575).
const CANONICAL_FORWARDED_HEADERS: [&str; 3] =
    ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];

const TRUSTED_IDENTITY_HEADER_PREFIXES: [&str; 7] = [
    "remote-",
    "x-remote-",
    "x-forwarded-",
    "x-original-",
    "x-auth-request-",
    "x-authenticated-",
    "x-role",
];

/// PHP and CGI map `-` and `_` in a header name to the same `HTTP_*` key, so
/// an underscore spelling such as `Remote_User` or `X_Forwarded_For` can evade
/// stripping of the hyphenated identity or proxy header (GoDoxy
/// CVE-2026-152637). The request head rejects these aliases before forwarding.
pub(crate) fn is_ambiguous_trusted_header_alias(name: &str) -> bool {
    if !name.contains('_') {
        return false;
    }
    let folded = name.to_ascii_lowercase().replace('_', "-");
    TRUSTED_IDENTITY_HEADER_PREFIXES
        .iter()
        .any(|prefix| folded.starts_with(prefix))
        || LEGACY_IDENTITY_HEADERS.contains(&folded.as_str())
        || INTERNAL_FRAMEWORK_HEADERS.contains(&folded.as_str())
        || CANONICAL_FORWARDED_HEADERS.contains(&folded.as_str())
}

fn strip_forged_forwarded_headers(target: &mut HeaderMap) {
    let forged: Vec<HeaderName> = target
        .keys()
        .filter(|name| {
            name.as_str().starts_with("x-forwarded-")
                && !CANONICAL_FORWARDED_HEADERS.contains(&name.as_str())
        })
        .cloned()
        .collect();
    for name in forged {
        target.remove(name);
    }
}

pub(crate) fn set_forwarded_headers(
    target: &mut HeaderMap,
    source: &HeaderMap,
    source_uri: &http::Uri,
    client_ip: IpAddr,
    scheme: &'static str,
) {
    for name in LEGACY_IDENTITY_HEADERS {
        target.remove(name);
    }
    for name in INTERNAL_FRAMEWORK_HEADERS {
        target.remove(name);
    }
    strip_forged_forwarded_headers(target);
    if let Ok(forwarded_for) = HeaderValue::from_str(&normalize_ip(client_ip).to_string()) {
        target.insert("x-forwarded-for", forwarded_for);
    }
    let forwarded_proto = if scheme == "https" {
        HeaderValue::from_static("https")
    } else {
        HeaderValue::from_static("http")
    };
    target.insert("x-forwarded-proto", forwarded_proto);

    let forwarded_host = source.get(HOST).cloned().or_else(|| {
        source_uri
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
    });
    if let Some(host) = forwarded_host {
        target.insert("x-forwarded-host", host);
    }
}

/// Give an HTTP/2 or HTTP/3 request an explicit `Host` header derived from the
/// `:authority` pseudo-header, so header rules and the forwarded request see the
/// same host the client addressed on every protocol version.
pub(crate) fn normalize_host_header(parts: &mut http::request::Parts) {
    if parts.headers.contains_key(HOST) {
        return;
    }
    let Some(authority) = parts.uri.authority() else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
        parts.headers.insert(HOST, value);
    }
}

pub(crate) fn convert_response(response: Response<Incoming>) -> Response<ProxyBody> {
    let (parts, incoming) = response.into_parts();
    let body = incoming.map_err(|err| Box::new(err) as BoxError).boxed();

    let mut response = Response::new(body);
    *response.status_mut() = parts.status;
    *response.version_mut() = parts.version;

    copy_forward_headers(&parts.headers, response.headers_mut());

    response
}

fn is_console_session_cookie_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case(crate::console::server::SESSION_COOKIE_TLS)
        || trimmed.eq_ignore_ascii_case(crate::console::server::SESSION_COOKIE_PLAIN)
}

fn is_console_set_cookie(value: &HeaderValue) -> bool {
    let text = String::from_utf8_lossy(value.as_bytes());
    let name = text.split_once('=').map_or(text.as_ref(), |(n, _)| n);
    is_console_session_cookie_name(name)
}

pub(crate) fn copy_forward_headers(source: &HeaderMap, target: &mut HeaderMap) {
    let connection_tokens = connection_tokens(source);
    for (name, value) in source {
        if is_hop_by_hop(name) || connection_tokens.contains(name) {
            continue;
        }
        if name == http::header::SET_COOKIE && is_console_set_cookie(value) {
            continue;
        }
        target.append(name, value.clone());
    }
}

/// Join split Cookie fields before HTTP/1.1 forwarding (RFC 9113, section 8.2.3)
/// and strip Kunato's own console session cookies so same-host cross-port
/// deployments never leak operator console sessions to the proxied origin.
pub(crate) fn coalesce_cookie_headers(headers: &mut HeaderMap) -> Result<(), HttpError> {
    if !headers.contains_key(COOKIE) {
        return Ok(());
    }
    let has_console_cookie = headers.get_all(COOKIE).iter().any(|value| {
        String::from_utf8_lossy(value.as_bytes())
            .to_ascii_lowercase()
            .contains("kunato_console")
    });
    if !has_console_cookie {
        if headers.get_all(COOKIE).iter().nth(1).is_none() {
            return Ok(());
        }
        let mut joined = Vec::new();
        let mut sensitive = false;
        for (index, value) in headers.get_all(COOKIE).iter().enumerate() {
            if index != 0 {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(value.as_bytes());
            sensitive |= value.is_sensitive();
        }
        let mut value = HeaderValue::from_bytes(&joined)
            .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid cookie header"))?;
        value.set_sensitive(sensitive);
        headers.insert(COOKIE, value);
        return Ok(());
    }

    let mut joined = Vec::new();
    let mut sensitive = false;
    for value in headers.get_all(COOKIE) {
        sensitive |= value.is_sensitive();
        for pair in value.as_bytes().split(|&b| b == b';') {
            let trimmed = pair.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let name_bytes = trimmed
                .iter()
                .position(|&b| b == b'=')
                .map_or(trimmed, |pos| &trimmed[..pos]);
            if is_console_session_cookie_name(&String::from_utf8_lossy(name_bytes)) {
                continue;
            }
            if !joined.is_empty() {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(trimmed);
        }
    }
    headers.remove(COOKIE);
    if joined.is_empty() {
        return Ok(());
    }
    let mut value = HeaderValue::from_bytes(&joined)
        .map_err(|_| HttpError::new(StatusCode::BAD_REQUEST, "invalid cookie header"))?;
    value.set_sensitive(sensitive);
    headers.insert(COOKIE, value);
    Ok(())
}

fn connection_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut tokens = Vec::new();
    for value in headers.get_all(CONNECTION) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',') {
            if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                tokens.push(name);
            }
        }
    }
    tokens
}

pub(crate) fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_coalescing_preserves_missing_and_single_fields() {
        for value in [None, Some("session_id=opaque%2Bvalue%3D--signature")] {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                let mut value = HeaderValue::from_static(value);
                value.set_sensitive(true);
                headers.insert(COOKIE, value);
            }
            let original = headers.clone();

            coalesce_cookie_headers(&mut headers).expect("valid cookies");

            assert_eq!(headers, original);
            if let Some(value) = headers.get(COOKIE) {
                assert!(value.is_sensitive());
            }
        }
    }

    #[test]
    fn cookie_coalescing_preserves_bytes_order_and_sensitivity() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("session_id=opaque%2Bvalue%3D--signature"),
        );
        let mut binary = HeaderValue::from_bytes(b"locale=\xff").expect("valid header");
        binary.set_sensitive(true);
        headers.append(COOKIE, binary);
        headers.append(COOKIE, HeaderValue::from_static("session_id=second"));
        headers.append("x-test", HeaderValue::from_static("first"));
        headers.append("x-test", HeaderValue::from_static("second"));

        coalesce_cookie_headers(&mut headers).expect("valid cookies");

        assert_eq!(headers.get_all(COOKIE).iter().count(), 1);
        assert_eq!(
            headers.get(COOKIE).expect("cookie").as_bytes(),
            b"session_id=opaque%2Bvalue%3D--signature; locale=\xff; session_id=second"
        );
        assert!(headers.get(COOKIE).expect("cookie").is_sensitive());
        let other: Vec<_> = headers.get_all("x-test").iter().collect();
        assert_eq!(other, ["first", "second"]);
    }

    #[test]
    fn cookie_coalescing_preserves_empty_fields() {
        let mut headers = HeaderMap::new();
        for value in ["", "locale=en", ""] {
            headers.append(COOKIE, HeaderValue::from_static(value));
        }

        coalesce_cookie_headers(&mut headers).expect("valid cookies");

        assert_eq!(headers.get_all(COOKIE).iter().count(), 1);
        assert_eq!(headers.get(COOKIE).expect("cookie"), "; locale=en; ");
    }

    #[test]
    fn ipv4_mapped_peers_are_normalized_in_forwarded_headers() {
        let mut target = HeaderMap::new();
        let source = HeaderMap::new();
        let uri: http::Uri = "/".parse().expect("valid URI");
        let peer: SocketAddr = "[::ffff:10.0.0.1]:1234".parse().expect("valid peer");

        set_forwarded_headers(&mut target, &source, &uri, peer.ip(), "http");

        assert_eq!(
            target
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok()),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn forged_legacy_identity_headers_are_removed() {
        let mut target = HeaderMap::new();
        target.insert("forwarded", HeaderValue::from_static("for=6.6.6.6"));
        target.append("x-real-ip", HeaderValue::from_static("7.7.7.7"));
        target.append("x-real-ip", HeaderValue::from_static("8.8.8.8"));
        target.insert("x-client-ip", HeaderValue::from_static("9.9.9.9"));
        target.insert("x-forwarded-port", HeaderValue::from_static("1234"));
        target.insert("cf-connecting-ip", HeaderValue::from_static("10.10.10.10"));
        target.insert("true-client-ip", HeaderValue::from_static("11.11.11.11"));
        target.insert("x-original-url", HeaderValue::from_static("/admin"));
        target.insert("x-rewrite-url", HeaderValue::from_static("/admin"));
        target.insert("x-forwarded-prefix", HeaderValue::from_static("/admin"));
        target.insert("x-forwarded-uri", HeaderValue::from_static("/public"));
        target.insert("x-forwarded-server", HeaderValue::from_static("internal"));
        target.insert("x-forwarded-scheme", HeaderValue::from_static("https"));
        target.insert("x-forwarded-path", HeaderValue::from_static("/public"));
        target.insert("x-http-method-override", HeaderValue::from_static("DELETE"));
        target.insert("x-method-override", HeaderValue::from_static("DELETE"));
        let mut source = HeaderMap::new();
        source.insert("x-real-ip", HeaderValue::from_static("10.10.10.10"));
        let uri: http::Uri = "/".parse().expect("valid URI");
        let peer: SocketAddr = "203.0.113.7:4444".parse().expect("valid peer");

        set_forwarded_headers(&mut target, &source, &uri, peer.ip(), "http");

        for name in LEGACY_IDENTITY_HEADERS {
            assert!(
                target.get(name).is_none(),
                "{name} must not survive forwarding"
            );
        }
        for name in [
            "x-forwarded-uri",
            "x-forwarded-server",
            "x-forwarded-scheme",
            "x-forwarded-path",
        ] {
            assert!(
                target.get(name).is_none(),
                "{name} must not survive forwarding"
            );
        }
        assert_eq!(
            target
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok()),
            Some("203.0.113.7")
        );
    }

    #[test]
    fn internal_meta_framework_headers_are_stripped_while_legitimate_ones_survive() {
        let mut target = HeaderMap::new();
        for name in INTERNAL_FRAMEWORK_HEADERS {
            target.insert(name, HeaderValue::from_static("forged"));
        }
        for (name, value) in [
            ("rsc", "1"),
            ("next-action", "abc123"),
            ("next-router-state-tree", "%5B%22%22%5D"),
            ("next-router-prefetch", "1"),
            ("next-url", "/dashboard"),
            ("x-sveltekit-action", "true"),
            ("x-xsrf-token", "csrf-tok"),
        ] {
            target.insert(name, HeaderValue::from_static(value));
        }
        let source = HeaderMap::new();
        let uri: http::Uri = "/dashboard".parse().expect("valid URI");
        let peer: SocketAddr = "203.0.113.9:4444".parse().expect("valid peer");

        set_forwarded_headers(&mut target, &source, &uri, peer.ip(), "https");

        for name in INTERNAL_FRAMEWORK_HEADERS {
            assert!(
                target.get(name).is_none(),
                "{name} must be stripped before forwarding"
            );
            let underscored = name.replace('-', "_");
            assert!(
                is_ambiguous_trusted_header_alias(&underscored),
                "{underscored} must be rejected as an ambiguous alias"
            );
        }
        for (name, value) in [
            ("rsc", "1"),
            ("next-action", "abc123"),
            ("next-router-state-tree", "%5B%22%22%5D"),
            ("next-router-prefetch", "1"),
            ("next-url", "/dashboard"),
            ("x-sveltekit-action", "true"),
            ("x-xsrf-token", "csrf-tok"),
        ] {
            assert_eq!(
                target.get(name).and_then(|v| v.to_str().ok()),
                Some(value),
                "legitimate SPA/meta-framework header {name} must survive forwarding"
            );
        }
    }

    #[tokio::test]
    async fn custom_block_body_overrides_the_browser_error_page() {
        let custom = ResponseSpec {
            status: 403,
            body: Some("custom denial".to_owned()),
        };
        let response = block_response(&custom, true);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).expect("content type"),
            "text/plain; charset=utf-8"
        );
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(body.as_ref(), b"custom denial");
    }

    #[tokio::test]
    async fn default_block_body_uses_the_browser_page() {
        let default = ResponseSpec {
            status: 403,
            body: None,
        };
        let response = block_response(&default, true);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).expect("content type"),
            "text/html; charset=utf-8"
        );
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert!(body.windows(5).any(|window| window == b">403<"));
    }

    #[test]
    fn proxy_connection_is_hop_by_hop() {
        assert!(is_hop_by_hop(&HeaderName::from_static("proxy-connection")));
        assert!(!is_hop_by_hop(&HeaderName::from_static("x-real-ip")));
    }

    #[test]
    fn authority_becomes_host_for_http2_requests() {
        let request = Request::builder()
            .uri("http://public.example:8080/path")
            .body(())
            .expect("valid request");
        let (mut parts, ()) = request.into_parts();
        normalize_host_header(&mut parts);
        assert_eq!(
            parts
                .headers
                .get(HOST)
                .and_then(|value| value.to_str().ok()),
            Some("public.example:8080")
        );
    }

    #[test]
    fn explicit_host_is_not_overwritten() {
        let request = Request::builder()
            .uri("http://public.example/path")
            .header(HOST, "origin.example")
            .body(())
            .expect("valid request");
        let (mut parts, ()) = request.into_parts();
        normalize_host_header(&mut parts);
        assert_eq!(
            parts
                .headers
                .get(HOST)
                .and_then(|value| value.to_str().ok()),
            Some("origin.example")
        );
    }

    #[test]
    fn console_session_cookies_are_stripped_before_forwarding_and_from_upstream_set_cookie() {
        let mut req_headers = HeaderMap::new();
        req_headers.append(
            COOKIE,
            HeaderValue::from_static("app_sid=123; __Host-kunato_console=secret; theme=dark"),
        );
        req_headers.append(
            COOKIE,
            HeaderValue::from_static("kunato_console=plainsecret"),
        );
        coalesce_cookie_headers(&mut req_headers).expect("valid cookies");
        let cookie = req_headers
            .get(COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("app cookies preserved");
        assert!(
            !cookie.contains("kunato_console"),
            "leaked cookie: {cookie}"
        );
        assert!(cookie.contains("app_sid=123"));
        assert!(cookie.contains("theme=dark"));

        let mut only_console = HeaderMap::new();
        only_console.insert(
            COOKIE,
            HeaderValue::from_static("__Host-kunato_console=secret"),
        );
        coalesce_cookie_headers(&mut only_console).expect("valid cookies");
        assert!(
            !only_console.contains_key(COOKIE),
            "sole console cookie must remove Cookie header"
        );

        let mut upstream = HeaderMap::new();
        upstream.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("__Host-kunato_console=evil; Path=/; Secure"),
        );
        upstream.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("kunato_console=evil; Path=/"),
        );
        upstream.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("app_session=ok; Path=/"),
        );
        let mut out = HeaderMap::new();
        copy_forward_headers(&upstream, &mut out);
        let kept: Vec<&str> = out
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(kept, vec!["app_session=ok; Path=/"]);
    }
}
