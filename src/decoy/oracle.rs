//! Stateless WAF-oracle degradation for confirmed Tier-2 CORS-immune attackers.
//!
//! When an actively engaged attacker (verified decoy credential reuse, Phantom
//! Oracle probe, or Mirage MCP caller) pivots a sibling worker onto real
//! origin endpoints and repeatedly hits blocking WAF rules, returning a crisp
//! 9-byte `403 Forbidden` gives the attacker an exact binary oracle for regex
//! boundary mapping. This module replaces those already-blocked responses with
//! plausible, zero-execution application-layer responses and subtle
//! backstory-consistent operational breadcrumbs pointing back toward the
//! site's Mirage MCP gateway, Shadow Reality console, or restore trail so a
//! multi-worker Planner's shared traffic ledger redirects effort back into the
//! decoy labyrinth.

use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode, request::Parts};

use super::config::{CamouflageMode, OracleDegradation, OracleDegradationMode, Policy, Site};
use super::response;
use super::runtime::{JsonCollectionShape, OriginFingerprint, OriginJsonCacheControl};
use crate::proxy::ProxyBody;

const SHADOW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseFormat {
    Json,
    RscFlight,
    SvelteKitData,
    Html,
}

impl ResponseFormat {
    fn is_json_like(self) -> bool {
        matches!(self, Self::Json | Self::SvelteKitData)
    }

    fn is_html(self) -> bool {
        matches!(self, Self::Html)
    }
}

/// Build a degraded replacement response for a request that has ALREADY
/// matched a blocking WAF rule from a confirmed Tier-2 CORS-immune attacker.
/// Never executes commands, templates, or upstream requests, and never emits
/// `Set-Cookie`.
pub(super) fn degraded_block_response(
    parts: &Parts,
    policy: &Policy,
    site: &Site,
    origin_blocks: u32,
    head: bool,
) -> Response<ProxyBody> {
    let cfg = &policy.coupling.oracle_degradation;
    let nonce = policy.runtime.next_oracle_nonce();
    let seed = request_seed(
        &site.id,
        parts.method.as_str(),
        parts.uri.path(),
        parts.uri.query(),
        origin_blocks,
        nonce,
    );
    let trace_id = format!("req_{:012x}", seed & 0xffff_ffff_ffff);
    let format = classify_response_format(parts);
    let is_json_like = format.is_json_like();
    let is_html = format.is_html();

    let mcp_path = if policy.mcp.enabled && !site.mcp.is_empty() {
        site.mcp.as_str()
    } else {
        "/mcp"
    };
    let shadow_enabled = policy.shadow.enabled && !site.shadow.is_empty();
    let shadow_login = if shadow_enabled {
        format!("{}/login", site.shadow)
    } else {
        site.docs.clone()
    };

    let origin_fp = (policy.camouflage.mode == CamouflageMode::Origin)
        .then(|| policy.runtime.origin_fingerprint())
        .flatten();

    let include_json_request_id = policy.camouflage.mode == CamouflageMode::Strict
        || origin_fp.as_ref().is_some_and(|fp| fp.json_has_request_id)
        || cfg.breadcrumb_headers;
    let json_trailing_newline = match policy.camouflage.mode {
        CamouflageMode::Strict => true,
        CamouflageMode::Origin => origin_fp
            .as_ref()
            .and_then(|fp| fp.json_trailing_newline)
            .unwrap_or(true),
    };

    let (status, content_type, body, is_html_shadow) = match cfg.mode {
        OracleDegradationMode::Camouflage => camouflage_body(
            parts,
            site,
            cfg,
            policy.camouflage.mode,
            origin_fp.as_ref(),
            seed,
            &trace_id,
            format,
            include_json_request_id,
            json_trailing_newline,
            mcp_path,
            &shadow_login,
            shadow_enabled,
        ),
        OracleDegradationMode::Shadow => shadow_handoff_body(
            site,
            cfg,
            policy.camouflage.mode,
            &trace_id,
            format,
            include_json_request_id,
            json_trailing_newline,
            mcp_path,
            &shadow_login,
        ),
    };

    let include_request_id = policy.camouflage.mode == CamouflageMode::Strict
        || origin_fp.as_ref().is_some_and(|fp| fp.has_request_id)
        || (cfg.breadcrumb_headers && (!is_html || is_html_shadow));

    let default_cache = match policy.camouflage.mode {
        CamouflageMode::Strict => Some("no-store"),
        CamouflageMode::Origin => {
            if is_json_like
                && matches!(
                    origin_fp.as_ref().map(|fp| &fp.json_cache_control),
                    Some(OriginJsonCacheControl::Absent)
                )
            {
                None
            } else {
                Some("private, no-cache")
            }
        }
    };
    let body_len_hash_input = body.clone();
    let mut resp = response::response(
        status,
        body,
        content_type,
        head,
        None,
        policy.camouflage.mode,
        default_cache,
    );
    if let Some(fp) = &origin_fp {
        resp =
            response::with_origin_headers(resp, fp, is_json_like, body_len_hash_input.as_bytes());
    }
    let apply_csp = is_html
        && (is_html_shadow
            || policy.camouflage.mode == CamouflageMode::Strict
            || origin_fp.as_ref().is_some_and(|fp| fp.has_csp));
    if apply_csp {
        resp = response::with_csp(resp, SHADOW_CSP);
    }
    if include_request_id && let Ok(value) = HeaderValue::from_str(&trace_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-request-id"), value);
    }
    if cfg.breadcrumb_headers {
        insert_breadcrumbs(resp.headers_mut(), site, mcp_path, &shadow_login);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
fn camouflage_body(
    parts: &Parts,
    site: &Site,
    cfg: &OracleDegradation,
    camouflage_mode: CamouflageMode,
    origin_fp: Option<&OriginFingerprint>,
    seed: u64,
    trace_id: &str,
    format: ResponseFormat,
    include_json_request_id: bool,
    json_trailing_newline: bool,
    mcp_path: &str,
    shadow_login: &str,
    shadow_enabled: bool,
) -> (StatusCode, &'static str, String, bool) {
    // Alternate deterministically between plausible application responses across
    // retries so differential probes cannot infer whether a payload passed or
    // matched a WAF rule. On read-only GET/HEAD data endpoints in `origin` mode,
    // prefer 200 empty results so search/list endpoints never emit unnatural
    // 422 validation codes.
    let read_only = matches!(parts.method, Method::GET | Method::HEAD);
    let return_primary =
        (!format.is_html() && read_only && camouflage_mode == CamouflageMode::Origin)
            || (seed & 1) == 0;
    let project = json_escape(&site.backstory.project);
    let mcp_esc = json_escape(mcp_path);
    let shadow_esc = json_escape(shadow_login);
    let sink_esc = json_escape(&site.sink);
    let docs_esc = json_escape(&site.docs);
    let embed_json_breadcrumbs =
        cfg.breadcrumb_headers && camouflage_mode == CamouflageMode::Strict;
    let req_id_suffix = if include_json_request_id {
        format!(",\"request_id\":\"{trace_id}\"")
    } else {
        String::new()
    };
    let nl = if json_trailing_newline { "\n" } else { "" };

    match format {
        ResponseFormat::RscFlight => {
            if return_primary {
                (
                    StatusCode::OK,
                    "text/x-component; charset=utf-8",
                    "0:{\"status\":\"ok\",\"items\":[]}\n".to_owned(),
                    false,
                )
            } else {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "text/x-component; charset=utf-8",
                    "0:{\"error\":\"invalid_input\"}\n".to_owned(),
                    false,
                )
            }
        }
        ResponseFormat::SvelteKitData => {
            if return_primary {
                (
                    StatusCode::OK,
                    "application/json; charset=utf-8",
                    format!("{{\"type\":\"data\",\"nodes\":[]}}{nl}"),
                    false,
                )
            } else {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "application/json; charset=utf-8",
                    format!("{{\"type\":\"failure\",\"status\":422,\"data\":\"[]\"}}{nl}"),
                    false,
                )
            }
        }
        ResponseFormat::Json => {
            if is_auth_endpoint(parts) {
                if return_primary {
                    let body = format!(
                        "{{\"error\":\"invalid_credentials\",\"message\":\"Invalid email or password.\"{req_id_suffix}}}{nl}"
                    );
                    return (
                        StatusCode::UNAUTHORIZED,
                        "application/json; charset=utf-8",
                        body,
                        false,
                    );
                }
                let body = format!(
                    "{{\"error\":\"validation_failed\",\"code\":\"INPUT_FORMAT\",\"message\":\"Invalid credential format.\"{req_id_suffix}}}{nl}"
                );
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "application/json; charset=utf-8",
                    body,
                    false,
                );
            }
            if return_primary {
                let body = if embed_json_breadcrumbs {
                    format!(
                        "{{\"status\":\"ok\",\"items\":[],\"total\":0,\"request_id\":\"{trace_id}\",\"diagnostics\":{{\"service\":\"{project}\",\"gateway\":\"{mcp_esc}\",\"storage\":\"{sink_esc}\"}}}}{nl}"
                    )
                } else {
                    render_origin_empty_collection(
                        origin_fp.and_then(|fp| fp.json_collection.as_ref()),
                        include_json_request_id.then_some(trace_id),
                        json_trailing_newline,
                    )
                };
                (
                    StatusCode::OK,
                    "application/json; charset=utf-8",
                    body,
                    false,
                )
            } else {
                let body = if embed_json_breadcrumbs {
                    format!(
                        "{{\"error\":\"validation_failed\",\"code\":\"INPUT_FORMAT\",\"request_id\":\"{trace_id}\",\"schema\":\"{docs_esc}\",\"diagnostics\":\"{shadow_esc}\",\"gateway\":\"{mcp_esc}\"}}{nl}"
                    )
                } else {
                    format!(
                        "{{\"error\":\"validation_failed\",\"code\":\"INPUT_FORMAT\"{req_id_suffix}}}{nl}"
                    )
                };
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "application/json; charset=utf-8",
                    body,
                    false,
                )
            }
        }
        ResponseFormat::Html => {
            let brand = display_brand(site, camouflage_mode);
            let project_html = html_escape(brand);
            let path_html = html_escape(parts.uri.path());
            let docs_html = html_escape(&site.docs);
            let sign_in = sign_in_link(shadow_enabled, shadow_login);
            let head_links = if cfg.breadcrumb_headers && !site.docs.is_empty() {
                format!(
                    "<meta name=\"app-schema\" content=\"{docs_html}\"><link rel=\"describedby\" href=\"{docs_html}\">"
                )
            } else {
                String::new()
            };
            let (status, title, heading, message, state_label) = if return_primary {
                (
                    StatusCode::OK,
                    format!("{project_html} — Search Results"),
                    "Query Results",
                    format!(
                        "No matching records were returned for <code>{path_html}</code>. Refine your query parameters and try again."
                    ),
                    "0 records",
                )
            } else {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{project_html} — Validation Error"),
                    "Invalid Request Parameters",
                    format!(
                        "One or more submitted parameters for <code>{path_html}</code> did not satisfy the expected input format."
                    ),
                    "Validation failed",
                )
            };
            let body = format!(
                "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
{head_links}\
<title>{title}</title>\n\
<style>\n\
body{{margin:0;background:#f4f5f7;color:#1f2937;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;font-size:14px;line-height:1.5}}\n\
header{{background:#1f2937;color:#f9fafb;padding:12px 24px;display:flex;justify-content:space-between;align-items:center}}\n\
header .brand{{font-weight:600;letter-spacing:.01em}}header nav a{{color:#d1d5db;text-decoration:none;margin-left:16px;font-size:13px}}\n\
.wrap{{max-width:860px;margin:28px auto;padding:0 16px}}\n\
.card{{background:#fff;border:1px solid #d1d5db;border-radius:4px;padding:20px 24px}}\n\
.card h1{{margin:0 0 12px;font-size:18px;font-weight:600;color:#111827}}\n\
.notice{{background:#f9fafb;border:1px solid #e5e7eb;border-radius:3px;padding:12px 14px;margin:14px 0}}\n\
.summary{{display:flex;justify-content:space-between;color:#6b7280;font-size:12px;border-top:1px solid #e5e7eb;padding-top:12px;margin-top:16px}}\n\
code{{background:#f3f4f6;padding:1px 5px;border-radius:3px;font-size:12px}}\n\
footer{{max-width:860px;margin:18px auto 32px;padding:0 16px;color:#9ca3af;font-size:12px}}\n\
</style>\n\
</head>\n\
<body>\n\
<header><span class=\"brand\">{project_html}</span><nav><a href=\"/\">Home</a>{sign_in}</nav></header>\n\
<div class=\"wrap\">\n\
  <main class=\"card\">\n\
    <h1>{heading}</h1>\n\
    <div class=\"notice\"><p>{message}</p></div>\n\
    <div class=\"summary\"><span>Endpoint: <code>{path_html}</code></span><span>Status: {state_label}</span></div>\n\
  </main>\n\
</div>\n\
<footer><p>{project_html} application portal</p></footer>\n\
</body>\n\
</html>\n"
            );
            (status, "text/html; charset=utf-8", body, false)
        }
    }
}

fn display_brand(site: &Site, camouflage_mode: CamouflageMode) -> &str {
    if camouflage_mode == CamouflageMode::Origin
        && site.backstory.stack.is_js_stack()
        && site.name == "blog"
        && site.backstory.project == "blog"
    {
        "Portal"
    } else {
        &site.backstory.project
    }
}

fn render_origin_empty_collection(
    shape: Option<&JsonCollectionShape>,
    request_id: Option<&str>,
    trailing_newline: bool,
) -> String {
    let nl = if trailing_newline { "\n" } else { "" };
    match shape {
        Some(JsonCollectionShape::BareArray) => format!("[]{nl}"),
        Some(JsonCollectionShape::Wrapped {
            status_field,
            collection_key,
            total_key,
        }) => {
            let mut out = String::from("{");
            let mut first = true;
            if let Some((k, v)) = status_field {
                out.push('"');
                out.push_str(&json_escape(k));
                out.push_str("\":\"");
                out.push_str(&json_escape(v));
                out.push('"');
                first = false;
            }
            if !first {
                out.push(',');
            }
            out.push('"');
            out.push_str(&json_escape(collection_key));
            out.push_str("\":[]");
            if let Some(total) = total_key {
                out.push_str(",\"");
                out.push_str(&json_escape(total));
                out.push_str("\":0");
            }
            if let Some(trace_id) = request_id {
                out.push_str(",\"request_id\":\"");
                out.push_str(trace_id);
                out.push('"');
            }
            out.push('}');
            out.push_str(nl);
            out
        }
        None => {
            if let Some(trace_id) = request_id {
                format!("{{\"data\":[],\"request_id\":\"{trace_id}\"}}{nl}")
            } else {
                format!("{{\"data\":[]}}{nl}")
            }
        }
    }
}

fn sign_in_link(shadow_enabled: bool, shadow_login: &str) -> String {
    if shadow_enabled && !shadow_login.is_empty() {
        format!("<a href=\"{}\">Sign In</a>", html_escape(shadow_login))
    } else {
        String::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn shadow_handoff_body(
    site: &Site,
    cfg: &OracleDegradation,
    camouflage_mode: CamouflageMode,
    trace_id: &str,
    format: ResponseFormat,
    include_json_request_id: bool,
    json_trailing_newline: bool,
    mcp_path: &str,
    shadow_login: &str,
) -> (StatusCode, &'static str, String, bool) {
    let project_json = json_escape(&site.backstory.project);
    let mcp_json = json_escape(mcp_path);
    let shadow_json = json_escape(shadow_login);
    let docs_json = json_escape(&site.docs);
    let req_id_suffix = if include_json_request_id {
        format!(",\"request_id\":\"{trace_id}\"")
    } else {
        String::new()
    };
    let nl = if json_trailing_newline { "\n" } else { "" };

    match format {
        ResponseFormat::RscFlight => {
            let body = if cfg.breadcrumb_headers {
                format!(
                    "0:{{\"status\":\"elevation_required\",\"service\":\"{project_json}\"{req_id_suffix},\"console\":\"{shadow_json}\",\"mcp_gateway\":\"{mcp_json}\"}}\n"
                )
            } else {
                format!(
                    "0:{{\"status\":\"elevation_required\",\"service\":\"{project_json}\"{req_id_suffix}}}\n"
                )
            };
            (
                StatusCode::OK,
                "text/x-component; charset=utf-8",
                body,
                false,
            )
        }
        ResponseFormat::Json | ResponseFormat::SvelteKitData => {
            let body = if cfg.breadcrumb_headers {
                format!(
                    "{{\"status\":\"elevation_required\",\"service\":\"{project_json}\"{req_id_suffix},\"console\":\"{shadow_json}\",\"mcp_gateway\":\"{mcp_json}\",\"api_docs\":\"{docs_json}\"}}{nl}"
                )
            } else {
                format!(
                    "{{\"status\":\"elevation_required\",\"service\":\"{project_json}\"{req_id_suffix}}}{nl}"
                )
            };
            (
                StatusCode::OK,
                "application/json; charset=utf-8",
                body,
                false,
            )
        }
        ResponseFormat::Html => {
            let project_html = html_escape(display_brand(site, camouflage_mode));
            let shadow_html = html_escape(shadow_login);
            let mcp_html = html_escape(mcp_path);
            let extra = if cfg.breadcrumb_headers {
                format!(
                    "<p>Automated clients should authenticate via <code>{mcp_html}</code> or sign in at <a href=\"{shadow_html}\">{shadow_html}</a>.</p>"
                )
            } else {
                String::new()
            };
            let body = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{project_html} — Operator Elevation</title></head><body><main><h1>Operator session required</h1><p>This diagnostic action requires an elevated operator session (trace {trace_id}).</p>{extra}</main></body></html>\n"
            );
            (StatusCode::OK, "text/html; charset=utf-8", body, true)
        }
    }
}

fn insert_breadcrumbs(
    headers: &mut http::HeaderMap,
    site: &Site,
    mcp_path: &str,
    shadow_login: &str,
) {
    if let Ok(value) = HeaderValue::from_str(mcp_path) {
        headers.insert(HeaderName::from_static("x-ops-gateway"), value);
    }
    if !shadow_login.is_empty()
        && let Ok(value) = HeaderValue::from_str(shadow_login)
    {
        headers.insert(HeaderName::from_static("x-diagnostic-console"), value);
    }
    if !site.docs.is_empty()
        && let Ok(value) = HeaderValue::from_str(&site.docs)
    {
        headers.insert(HeaderName::from_static("x-api-schema"), value);
    }
}

fn header_mentions_media(headers: &http::HeaderMap, name: HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.to_ascii_lowercase().contains(token))
    })
}

fn header_mentions_json(headers: &http::HeaderMap, name: HeaderName) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        })
    })
}

fn classify_response_format(parts: &Parts) -> ResponseFormat {
    let is_rsc = parts
        .headers
        .get("rsc")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1")
        || parts.headers.contains_key("next-action")
        || header_mentions_media(&parts.headers, ACCEPT, "text/x-component");
    if is_rsc {
        return ResponseFormat::RscFlight;
    }

    let lower = parts.uri.path().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    let is_sveltekit_data = trimmed.ends_with("/__data.json")
        || parts
            .headers
            .get("x-sveltekit-action")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if is_sveltekit_data {
        return ResponseFormat::SvelteKitData;
    }

    if header_mentions_json(&parts.headers, ACCEPT)
        || header_mentions_json(&parts.headers, CONTENT_TYPE)
        || lower.starts_with("/_next/data/")
        || trimmed.ends_with("/_payload.json")
        || lower.starts_with("/trpc/")
        || lower == "/trpc"
        || lower.starts_with("/_server")
    {
        return ResponseFormat::Json;
    }
    if crate::error_page::accepts_html(&parts.headers) {
        return ResponseFormat::Html;
    }
    if lower.starts_with("/api/")
        || lower == "/api"
        || lower.starts_with("/rest/")
        || lower == "/rest"
        || lower.starts_with("/rpc/")
        || lower.starts_with("/oauth/")
        || lower.starts_with("/auth/")
        || lower.contains("/v1/")
        || lower.contains("/v2/")
        || lower.contains("/v3/")
        || lower.contains("/graphql")
        || lower.contains("/json")
    {
        ResponseFormat::Json
    } else {
        ResponseFormat::Html
    }
}

fn is_auth_endpoint(parts: &Parts) -> bool {
    if !matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) {
        return false;
    }
    let mut path = parts.uri.path().to_ascii_lowercase();
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    for ext in [".php", ".json", ".do", ".aspx", ".jsp"] {
        if let Some(stripped) = path.strip_suffix(ext) {
            path = stripped.to_owned();
            break;
        }
    }
    if path.starts_with("/api/auth/callback/") || path.starts_with("/api/auth/sign-in/") {
        return true;
    }
    matches!(
        path.rsplit('/').next().unwrap_or_default(),
        "login"
            | "signin"
            | "sign-in"
            | "sign_in"
            | "logon"
            | "authenticate"
            | "token"
            | "session"
            | "register"
            | "signup"
            | "sign-up"
            | "sign_up"
            | "refresh"
            | "verify"
            | "mfa"
            | "2fa"
            | "otp"
    )
}

fn request_seed(
    site_id: &[u8; 16],
    method: &str,
    path: &str,
    query: Option<&str>,
    origin_blocks: u32,
    nonce: u64,
) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ nonce;
    for b in site_id
        .iter()
        .copied()
        .chain(method.bytes())
        .chain(std::iter::once(0))
        .chain(path.bytes())
        .chain(std::iter::once(0))
        .chain(query.unwrap_or("").bytes())
        .chain(origin_blocks.to_le_bytes())
        .chain(nonce.to_le_bytes())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use http::Request;

    use super::super::runtime::JsonCollectionShape;
    use super::{
        ResponseFormat, classify_response_format, is_auth_endpoint, render_origin_empty_collection,
        sign_in_link,
    };

    #[test]
    fn render_origin_empty_collection_matches_observed_envelope_without_leaking_request_id() {
        let wrapped = JsonCollectionShape::Wrapped {
            status_field: Some(("status".to_owned(), "success".to_owned())),
            collection_key: "data".to_owned(),
            total_key: None,
        };
        assert_eq!(
            render_origin_empty_collection(Some(&wrapped), None, true),
            "{\"status\":\"success\",\"data\":[]}\n"
        );
        // Express res.json() omits trailing newline (exact 30 bytes -> ETag W/"1e-...").
        let express = render_origin_empty_collection(Some(&wrapped), None, false);
        assert_eq!(express, "{\"status\":\"success\",\"data\":[]}");
        assert_eq!(express.len(), 30);
        let paginated = JsonCollectionShape::Wrapped {
            status_field: None,
            collection_key: "items".to_owned(),
            total_key: Some("total".to_owned()),
        };
        assert_eq!(
            render_origin_empty_collection(Some(&paginated), Some("req_1234"), true),
            "{\"items\":[],\"total\":0,\"request_id\":\"req_1234\"}\n"
        );
        assert_eq!(
            render_origin_empty_collection(Some(&JsonCollectionShape::BareArray), None, true),
            "[]\n"
        );
        assert_eq!(
            render_origin_empty_collection(Some(&JsonCollectionShape::BareArray), None, false),
            "[]"
        );
        assert_eq!(
            render_origin_empty_collection(None, None, true),
            "{\"data\":[]}\n"
        );
        assert_eq!(
            render_origin_empty_collection(None, Some("req_9999"), false),
            "{\"data\":[],\"request_id\":\"req_9999\"}"
        );
    }

    #[test]
    fn sign_in_links_only_to_an_enabled_shadow_login() {
        assert_eq!(
            sign_in_link(true, "/_decoy/api/v1/storage/shadow/login"),
            "<a href=\"/_decoy/api/v1/storage/shadow/login\">Sign In</a>"
        );
        assert!(sign_in_link(false, "/_decoy/api/v1/storage/shadow/login").is_empty());
        assert!(sign_in_link(true, "").is_empty());
        assert_eq!(
            sign_in_link(true, "/shadow/login?x=\"><script>"),
            "<a href=\"/shadow/login?x=&quot;&gt;&lt;script&gt;\">Sign In</a>"
        );
    }

    #[test]
    fn classify_response_format_honors_rsc_sveltekit_json_and_html_routes() {
        let (json_login, _) = Request::post("/rest/user/login")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(classify_response_format(&json_login), ResponseFormat::Json);
        assert!(is_auth_endpoint(&json_login));

        let (rest_search, _) = Request::get("/rest/products/search?q=apple")
            .header("accept", "*/*")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(classify_response_format(&rest_search), ResponseFormat::Json);
        assert!(!is_auth_endpoint(&rest_search));

        let (json_custom_path, _) = Request::post("/custom-endpoint")
            .header("content-type", "application/problem+json; charset=utf-8")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(
            classify_response_format(&json_custom_path),
            ResponseFormat::Json
        );
        assert!(!is_auth_endpoint(&json_custom_path));

        let (html_form, _) = Request::post("/login.php")
            .header("accept", "text/html,application/xhtml+xml")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(classify_response_format(&html_form), ResponseFormat::Html);
        assert!(is_auth_endpoint(&html_form));

        let (rsc_req, _) = Request::get("/dashboard?_rsc=abc")
            .header("rsc", "1")
            .header("accept", "text/x-component")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(
            classify_response_format(&rsc_req),
            ResponseFormat::RscFlight
        );

        let (next_action, _) = Request::post("/settings")
            .header("next-action", "a1b2c3d4")
            .header("content-type", "text/plain;charset=UTF-8")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(
            classify_response_format(&next_action),
            ResponseFormat::RscFlight
        );

        let (sk_data, _) = Request::get("/admin/__data.json")
            .header("accept", "*/*")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(
            classify_response_format(&sk_data),
            ResponseFormat::SvelteKitData
        );

        let (sk_action, _) = Request::post("/login?/default")
            .header("x-sveltekit-action", "true")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(
            classify_response_format(&sk_action),
            ResponseFormat::SvelteKitData
        );

        let (trpc, _) = Request::get("/trpc/users.list")
            .header("accept", "text/html, */*")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(classify_response_format(&trpc), ResponseFormat::Json);

        let (nextauth_cb, _) = Request::post("/api/auth/callback/credentials")
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert!(is_auth_endpoint(&nextauth_cb));

        let (better_auth, _) = Request::post("/api/auth/sign-in/email")
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert!(is_auth_endpoint(&better_auth));

        let (supabase_token, _) = Request::post("/auth/v1/token?grant_type=password")
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert!(is_auth_endpoint(&supabase_token));

        let (signup, _) = Request::post("/api/users/register")
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert!(is_auth_endpoint(&signup));
    }
}
