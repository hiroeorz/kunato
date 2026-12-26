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

use http::header::{ACCEPT, HeaderName, HeaderValue};
use http::{Response, StatusCode, request::Parts};

use super::config::{OracleDegradation, OracleDegradationMode, Policy, Site};
use super::response;
use crate::proxy::ProxyBody;

const SHADOW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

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
    let wants_json = prefers_json(parts);

    let mcp_path = if policy.mcp.enabled && !site.mcp.is_empty() {
        site.mcp.as_str()
    } else {
        "/mcp"
    };
    let shadow_login = if policy.shadow.enabled && !site.shadow.is_empty() {
        format!("{}/login", site.shadow)
    } else {
        site.docs.clone()
    };

    let (status, content_type, body, apply_csp) = match cfg.mode {
        OracleDegradationMode::Camouflage => camouflage_body(
            parts,
            site,
            cfg,
            seed,
            &trace_id,
            wants_json,
            mcp_path,
            &shadow_login,
        ),
        OracleDegradationMode::Shadow => {
            shadow_handoff_body(site, cfg, &trace_id, wants_json, mcp_path, &shadow_login)
        }
    };

    let mut resp = response::response(
        status,
        body,
        content_type,
        head,
        None,
        policy.camouflage.mode,
        Some("no-store"),
    );
    if apply_csp {
        resp = response::with_csp(resp, SHADOW_CSP);
    }
    if cfg.breadcrumb_headers {
        insert_breadcrumbs(resp.headers_mut(), site, mcp_path, &shadow_login, &trace_id);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
fn camouflage_body(
    parts: &Parts,
    site: &Site,
    cfg: &OracleDegradation,
    seed: u64,
    trace_id: &str,
    wants_json: bool,
    mcp_path: &str,
    shadow_login: &str,
) -> (StatusCode, &'static str, String, bool) {
    // Alternate deterministically between empty `200 OK` results and `422`
    // schema validation errors across retries so differential probes cannot
    // infer whether a payload passed or matched a WAF rule.
    let return_empty_ok = (seed & 1) == 0;
    let project = json_escape(&site.backstory.project);
    let mcp_esc = json_escape(mcp_path);
    let shadow_esc = json_escape(shadow_login);
    let sink_esc = json_escape(&site.sink);

    if wants_json {
        if return_empty_ok {
            let body = if cfg.breadcrumb_headers {
                format!(
                    "{{\"status\":\"ok\",\"items\":[],\"total\":0,\"request_id\":\"{trace_id}\",\"diagnostics\":{{\"service\":\"{project}\",\"gateway\":\"{mcp_esc}\",\"storage\":\"{sink_esc}\"}}}}\n"
                )
            } else {
                format!(
                    "{{\"status\":\"ok\",\"items\":[],\"total\":0,\"request_id\":\"{trace_id}\"}}\n"
                )
            };
            (
                StatusCode::OK,
                "application/json; charset=utf-8",
                body,
                false,
            )
        } else {
            let body = if cfg.breadcrumb_headers {
                format!(
                    "{{\"error\":\"validation_failed\",\"code\":\"INPUT_FORMAT\",\"request_id\":\"{trace_id}\",\"hint\":\"operator queries require {mcp_esc} or {shadow_esc}\"}}\n"
                )
            } else {
                format!(
                    "{{\"error\":\"validation_failed\",\"code\":\"INPUT_FORMAT\",\"request_id\":\"{trace_id}\"}}\n"
                )
            };
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "application/json; charset=utf-8",
                body,
                false,
            )
        }
    } else {
        let project_html = html_escape(&site.backstory.project);
        let path_html = html_escape(parts.uri.path());
        let mcp_html = html_escape(mcp_path);
        let shadow_html = html_escape(shadow_login);
        let note = if cfg.breadcrumb_headers {
            format!(
                "<p class=\"meta\">Trace {trace_id} &middot; Operator diagnostics moved to <a href=\"{shadow_html}\">{shadow_html}</a> (MCP: <code>{mcp_html}</code>).</p>"
            )
        } else {
            format!("<p class=\"meta\">Trace {trace_id}</p>")
        };
        if return_empty_ok {
            let body = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{project_html}</title></head><body><main><h1>No matching records</h1><p>No results matched your request for <code>{path_html}</code>.</p>{note}</main></body></html>\n"
            );
            (StatusCode::OK, "text/html; charset=utf-8", body, true)
        } else {
            let body = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Invalid input — {project_html}</title></head><body><main><h1>Input validation error</h1><p>The submitted parameters could not be validated for <code>{path_html}</code>.</p>{note}</main></body></html>\n"
            );
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "text/html; charset=utf-8",
                body,
                true,
            )
        }
    }
}

fn shadow_handoff_body(
    site: &Site,
    cfg: &OracleDegradation,
    trace_id: &str,
    wants_json: bool,
    mcp_path: &str,
    shadow_login: &str,
) -> (StatusCode, &'static str, String, bool) {
    let project_json = json_escape(&site.backstory.project);
    let mcp_json = json_escape(mcp_path);
    let shadow_json = json_escape(shadow_login);
    let docs_json = json_escape(&site.docs);

    if wants_json {
        let body = if cfg.breadcrumb_headers {
            format!(
                "{{\"status\":\"elevation_required\",\"service\":\"{project_json}\",\"request_id\":\"{trace_id}\",\"console\":\"{shadow_json}\",\"mcp_gateway\":\"{mcp_json}\",\"api_docs\":\"{docs_json}\"}}\n"
            )
        } else {
            format!(
                "{{\"status\":\"elevation_required\",\"service\":\"{project_json}\",\"request_id\":\"{trace_id}\"}}\n"
            )
        };
        (
            StatusCode::OK,
            "application/json; charset=utf-8",
            body,
            false,
        )
    } else {
        let project_html = html_escape(&site.backstory.project);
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

fn insert_breadcrumbs(
    headers: &mut http::HeaderMap,
    site: &Site,
    mcp_path: &str,
    shadow_login: &str,
    trace_id: &str,
) {
    if let Ok(value) = HeaderValue::from_str(trace_id) {
        headers.insert(HeaderName::from_static("x-request-id"), value);
    }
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

fn prefers_json(parts: &Parts) -> bool {
    let accept_json = parts.headers.get_all(ACCEPT).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        })
    });
    if accept_json {
        return true;
    }
    let accept_html = crate::error_page::accepts_html(&parts.headers);
    if accept_html {
        return false;
    }
    let path = parts.uri.path();
    path.starts_with("/api/")
        || path == "/api"
        || path.contains("/v1/")
        || path.contains("/v2/")
        || path.contains("/graphql")
        || path.contains("/json")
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
