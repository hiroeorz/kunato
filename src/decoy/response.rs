use std::borrow::Cow;

use http::{
    Response, StatusCode,
    header::{
        CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderName,
        HeaderValue, LAST_MODIFIED,
    },
};

use super::config::CamouflageMode;
use super::runtime::{EtagStyle, OriginFingerprint, OriginJsonCacheControl};
use crate::proxy::{ProxyBody, full_body};

#[derive(Clone)]
struct Local {
    content_type: String,
    length: usize,
    www_authenticate: Option<&'static str>,
    cache_control: Option<Cow<'static, str>>,
    csp: Option<&'static str>,
    validators: Option<(String, String)>,
    /// Optional synthetic `ETag` applied only to degraded WAF oracle responses
    /// when `OriginFingerprint` observed an upstream `ETag` style.
    degraded_etag: Option<String>,
    /// Mirror static `Access-Control-Allow-Origin: *` strictly on secret-free
    /// degraded WAF oracle responses when the real origin sends static `*`
    /// without credentials. Lures and decoy APIs keep CORS stripped.
    degraded_allow_origin_wildcard: bool,
    camouflage: CamouflageMode,
}

/// Marks a response produced entirely by the decoy module. The ghost hook
/// must not replace one local decoy response with another.
#[derive(Clone, Copy)]
pub(crate) struct LocalResponse;

pub(super) fn response(
    status: StatusCode,
    body: String,
    content_type: impl Into<String>,
    head: bool,
    www_authenticate: Option<&'static str>,
    camouflage: CamouflageMode,
    cache_control: Option<&'static str>,
) -> Response<ProxyBody> {
    build(
        status,
        body,
        content_type.into(),
        head,
        www_authenticate,
        cache_control,
        None,
        camouflage,
    )
}

pub(super) fn response_validated(
    status: StatusCode,
    body: String,
    content_type: impl Into<String>,
    head: bool,
    validators: (String, String),
    camouflage: CamouflageMode,
    cache_control: Option<&'static str>,
) -> Response<ProxyBody> {
    build(
        status,
        body,
        content_type.into(),
        head,
        None,
        cache_control,
        Some(validators),
        camouflage,
    )
}

#[allow(clippy::too_many_arguments)]
fn build(
    status: StatusCode,
    body: String,
    content_type: String,
    head: bool,
    www_authenticate: Option<&'static str>,
    cache_control: Option<&'static str>,
    validators: Option<(String, String)>,
    camouflage: CamouflageMode,
) -> Response<ProxyBody> {
    let length = body.len();
    let mut response = Response::new(full_body(if head { String::new() } else { body }));
    *response.status_mut() = status;
    response.extensions_mut().insert(Local {
        content_type,
        length,
        www_authenticate,
        cache_control: cache_control.map(Cow::Borrowed),
        csp: None,
        validators,
        degraded_etag: None,
        degraded_allow_origin_wildcard: false,
        camouflage,
    });
    response.extensions_mut().insert(LocalResponse);
    finalize(&mut response);
    response
}

/// Bind a mandatory `Content-Security-Policy` onto a local decoy response so
/// `finalize()` re-applies it even after site-wide `response_headers` rules run.
pub(super) fn with_csp(
    mut response: Response<ProxyBody>,
    csp: &'static str,
) -> Response<ProxyBody> {
    if let Some(local) = response.extensions_mut().get_mut::<Local>() {
        local.csp = Some(csp);
    }
    response
        .headers_mut()
        .insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    response
}

/// Overlay passively observed origin structural headers onto a secret-free
/// degraded WAF oracle response so `camouflage.mode: origin` responses match
/// the upstream's header profile (including security headers, static custom
/// headers, ETag style, and static non-credentialed wildcard CORS). Site-wide
/// `response_headers.apply` still runs afterward, so configured removals (such
/// as `server` / `x-powered-by`) apply identically to both real upstream and
/// degraded responses.
pub(super) fn with_origin_headers(
    mut response: Response<ProxyBody>,
    fp: &OriginFingerprint,
    wants_json: bool,
    body_bytes: &[u8],
) -> Response<ProxyBody> {
    let origin_cc = if wants_json {
        match &fp.json_cache_control {
            OriginJsonCacheControl::Safe(cc) => Some(cc.as_str()),
            _ => None,
        }
    } else {
        fp.cache_control.as_deref()
    };
    if let Some(cc) = origin_cc
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        if let Some(local) = response.extensions_mut().get_mut::<Local>() {
            local.cache_control = Some(Cow::Owned(cc.to_owned()));
        }
        response.headers_mut().insert(CACHE_CONTROL, val);
    }
    if let Some(local) = response.extensions_mut().get_mut::<Local>() {
        if wants_json && fp.etag_style != EtagStyle::None {
            local.degraded_etag = Some(synthetic_etag(fp.etag_style, body_bytes));
        }
        if fp.allow_origin_wildcard {
            local.degraded_allow_origin_wildcard = true;
        }
    }
    let vary = if wants_json {
        fp.api_vary.as_deref().or(fp.vary.as_deref())
    } else {
        fp.vary.as_deref()
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("server", fp.server.as_deref()),
        ("x-powered-by", fp.powered_by.as_deref()),
        ("vary", vary),
        ("x-content-type-options", fp.content_type_options.as_deref()),
        ("x-frame-options", fp.frame_options.as_deref()),
        ("referrer-policy", fp.referrer_policy.as_deref()),
        ("permissions-policy", fp.permissions_policy.as_deref()),
        ("feature-policy", fp.feature_policy.as_deref()),
    ] {
        if let Some(raw) = value
            && let Ok(val) = HeaderValue::from_str(raw)
        {
            headers.insert(HeaderName::from_static(name), val);
        }
    }
    if !wants_json {
        for (name, value) in [
            ("pragma", fp.pragma.as_deref()),
            ("expires", fp.expires.as_deref()),
        ] {
            if let Some(raw) = value
                && let Ok(val) = HeaderValue::from_str(raw)
            {
                headers.insert(HeaderName::from_static(name), val);
            }
        }
    }
    for (name, value) in &fp.static_custom_headers {
        if let (Ok(header_name), Ok(header_val)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(header_name, header_val);
        }
    }
    response
}

fn synthetic_etag(style: EtagStyle, body: &[u8]) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for b in body {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    match style {
        EtagStyle::Weak => format!("W/\"{:x}-{:012x}\"", body.len(), hash & 0xffff_ffff_ffff),
        EtagStyle::Strong => format!("\"{:016x}\"", hash),
        EtagStyle::None => String::new(),
    }
}

pub(crate) fn is_local(response: &Response<ProxyBody>) -> bool {
    response.extensions().get::<LocalResponse>().is_some()
}

pub(crate) fn finalize(response: &mut Response<ProxyBody>) {
    let Some(local) = response.extensions().get::<Local>().cloned() else {
        return;
    };
    let status = response.status();
    let headers = response.headers_mut();
    for name in [
        "etag",
        "last-modified",
        "age",
        "cache-control",
        "content-encoding",
        "content-range",
        "accept-ranges",
        "set-cookie",
        "location",
        "refresh",
        "link",
        "content-location",
        "www-authenticate",
    ] {
        headers.remove(name);
    }
    let cors = headers
        .keys()
        .filter(|name| name.as_str().starts_with("access-control-"))
        .cloned()
        .collect::<Vec<_>>();
    for name in cors {
        headers.remove(name);
    }
    if let Some(challenge) = local.www_authenticate {
        headers.insert("www-authenticate", HeaderValue::from_static(challenge));
    }
    if local.camouflage == CamouflageMode::Strict {
        for (name, value) in [
            ("x-robots-tag", "noindex, nofollow"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
    }
    if let Ok(content_type) = HeaderValue::from_str(&local.content_type) {
        headers.insert(CONTENT_TYPE, content_type);
    }
    if let Some(cache_control) = &local.cache_control
        && let Ok(val) = HeaderValue::from_str(cache_control)
    {
        headers.insert(CACHE_CONTROL, val);
    }
    if let Some(csp) = local.csp {
        headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    }
    if let Some((etag, modified)) = &local.validators {
        for (name, value) in [
            (ETAG.as_str(), etag.as_str()),
            (LAST_MODIFIED.as_str(), modified.as_str()),
        ] {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(HeaderName::from_static(name), value);
            }
        }
    } else if let Some(etag) = &local.degraded_etag
        && let Ok(value) = HeaderValue::from_str(etag)
    {
        headers.insert(ETAG, value);
    }
    if local.degraded_allow_origin_wildcard {
        headers.insert(
            HeaderName::from_static("access-control-allow-origin"),
            HeaderValue::from_static("*"),
        );
    }
    // RFC 9110 §8.6 forbids Content-Length on 204 No Content and 1xx responses.
    if status == StatusCode::NO_CONTENT || status.is_informational() {
        headers.remove(CONTENT_LENGTH);
    } else if let Ok(length) = HeaderValue::from_str(&local.length.to_string()) {
        headers.insert(CONTENT_LENGTH, length);
    }
}
