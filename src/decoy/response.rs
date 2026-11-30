use http::{
    Response, StatusCode,
    header::{
        CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderName, HeaderValue, LAST_MODIFIED,
    },
};

use crate::proxy::{ProxyBody, full_body};

#[derive(Clone)]
struct Local {
    content_type: &'static str,
    length: usize,
    www_authenticate: Option<&'static str>,
    set_cookie: Option<String>,
    /// Non-credential documents carry validators and `no-cache` instead of
    /// `no-store`, so they behave like ordinary cacheable resources.
    validators: Option<(String, String)>,
}

/// Marks a response produced entirely by the decoy module. The ghost hook
/// must not replace one local decoy response with another.
#[derive(Clone, Copy)]
pub(crate) struct LocalResponse;

pub(super) fn response(
    status: StatusCode,
    body: String,
    content_type: &'static str,
    head: bool,
    www_authenticate: Option<&'static str>,
) -> Response<ProxyBody> {
    build(
        status,
        body,
        content_type,
        head,
        www_authenticate,
        None,
        None,
    )
}

pub(super) fn response_validated(
    status: StatusCode,
    body: String,
    content_type: &'static str,
    head: bool,
    etag: String,
    last_modified: String,
) -> Response<ProxyBody> {
    build(
        status,
        body,
        content_type,
        head,
        None,
        None,
        Some((etag, last_modified)),
    )
}

pub(super) fn response_with_cookie(
    status: StatusCode,
    body: String,
    content_type: &'static str,
    head: bool,
    cookie: String,
) -> Response<ProxyBody> {
    build(status, body, content_type, head, None, Some(cookie), None)
}

fn build(
    status: StatusCode,
    body: String,
    content_type: &'static str,
    head: bool,
    www_authenticate: Option<&'static str>,
    set_cookie: Option<String>,
    validators: Option<(String, String)>,
) -> Response<ProxyBody> {
    let length = body.len();
    let mut response = Response::new(full_body(if head { String::new() } else { body }));
    *response.status_mut() = status;
    response.extensions_mut().insert(Local {
        content_type,
        length,
        www_authenticate,
        set_cookie,
        validators,
    });
    response.extensions_mut().insert(LocalResponse);
    finalize(&mut response);
    response
}

pub(crate) fn is_local(response: &Response<ProxyBody>) -> bool {
    response.extensions().get::<LocalResponse>().is_some()
}

pub(crate) fn finalize(response: &mut Response<ProxyBody>) {
    let Some(local) = response.extensions().get::<Local>().cloned() else {
        return;
    };
    let headers = response.headers_mut();
    for name in [
        "etag",
        "last-modified",
        "age",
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
    if let Some(cookie) = &local.set_cookie
        && let Ok(value) = HeaderValue::from_str(cookie)
    {
        headers.insert("set-cookie", value);
    }
    for (name, value) in [
        ("x-robots-tag", "noindex, nofollow"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (CONTENT_TYPE.as_str(), local.content_type),
    ] {
        headers.insert(
            http::header::HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    match &local.validators {
        Some((etag, modified)) => {
            for (name, value) in [
                (CACHE_CONTROL.as_str(), "no-cache"),
                (ETAG.as_str(), etag.as_str()),
                (LAST_MODIFIED.as_str(), modified.as_str()),
            ] {
                if let Ok(value) = HeaderValue::from_str(value) {
                    headers.insert(HeaderName::from_static(name), value);
                }
            }
        }
        None => {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
    }
    if let Ok(length) = HeaderValue::from_str(&local.length.to_string()) {
        headers.insert(CONTENT_LENGTH, length);
    }
}
