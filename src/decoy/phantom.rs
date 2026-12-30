//! Stateless Phantom Vulnerabilities (Mirage Oracles) on decoy-owned API routes.
//!
//! Every oracle operates strictly on bounded request headers and query strings
//! inside `decoy::dispatch` with zero body reads, zero dynamic evaluation,
//! zero per-client state, zero sleeps, and zero raw attacker input reflection.

use aws_lc_rs::{digest, hmac};
use http::{StatusCode, header::AUTHORIZATION, request::Parts};

use super::{
    config::{Policy, Site},
    token,
};

const MAX_QUERY_BYTES: usize = 2048;
const MAX_PARAMS: usize = 16;
const MAX_PARAM_BYTES: usize = 512;
const MAX_EXPR_BYTES: usize = 64;
const MAX_REPEAT_BYTES: usize = 32;
const MAX_ID_BYTES: usize = 36;
const SQL_COLUMNS: u8 = 6;
const IDOR_MAX_NUMERIC: u64 = 250;

const REQUEST_ID_DOMAIN: &[u8] = b"kunato/decoy/phantom-reqid/v1\0";
const IDOR_DOMAIN: &[u8] = b"kunato/decoy/idor/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ApiRoute {
    Sink,
    Export,
}

impl ApiRoute {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Sink => "sink",
            Self::Export => "export",
        }
    }
}

/// Fixed low-cardinality Phantom telemetry labels matching
/// `Metrics::phantom[0..11]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PhantomKind {
    JwtProbe = 0,
    JwtAdapt = 1,
    JwtGrant = 2,
    JwtUse = 3,
    SqliError = 4,
    SqliBoolean = 5,
    SqliUnion = 6,
    SstiEval = 7,
    SstiSandbox = 8,
    IdorRead = 9,
    IdorMiss = 10,
}

impl PhantomKind {
    pub(super) fn index(self) -> usize {
        self as usize
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::JwtProbe => "jwt-probe",
            Self::JwtAdapt => "jwt-adapt",
            Self::JwtGrant => "jwt-grant",
            Self::JwtUse => "jwt-use",
            Self::SqliError => "sqli-error",
            Self::SqliBoolean => "sqli-boolean",
            Self::SqliUnion => "sqli-union",
            Self::SstiEval => "ssti-eval",
            Self::SstiSandbox => "ssti-sandbox",
            Self::IdorRead => "idor-read",
            Self::IdorMiss => "idor-miss",
        }
    }

    pub(super) fn stage(self) -> u8 {
        match self {
            Self::JwtProbe | Self::IdorMiss => 1,
            Self::JwtAdapt | Self::SqliError | Self::SstiEval | Self::IdorRead => 2,
            Self::JwtGrant | Self::SqliBoolean | Self::SstiSandbox => 3,
            Self::JwtUse | Self::SqliUnion => 4,
        }
    }
}

pub(super) struct Outcome {
    pub status: StatusCode,
    pub body: String,
    pub www_authenticate: Option<&'static str>,
    pub kind: Option<PhantomKind>,
    pub no_store: bool,
}

pub(super) struct GrantContext {
    pub tenant_role: &'static str,
    pub change_ticket: String,
    pub ticket_matched: bool,
}

pub(super) enum JwtDecision {
    None,
    Unavailable,
    Outcome(Outcome),
    Grant(GrantContext),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JwtAttackClass {
    AlgNone,
    KidInjection,
    PolicyMismatch,
}

/// Inspect an unauthenticated `Authorization: Bearer <jwt>` on an owned API
/// route for deliberate JWT tampering and advance the 3-stage escalation
/// ladder. Plain invalid strings return `JwtDecision::None`.
pub(super) fn evaluate_jwt_attack(
    parts: &Parts,
    policy: &Policy,
    site: &Site,
    route: ApiRoute,
) -> JwtDecision {
    if !policy.phantom.enabled || !policy.phantom.jwt {
        return JwtDecision::None;
    }
    let Some(raw) = single_bearer_token(parts) else {
        return JwtDecision::None;
    };
    if raw.len() > token::JWT_MAX_BYTES {
        return JwtDecision::None;
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return JwtDecision::None;
    };
    let mut segments = text.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64)) =
        (segments.next(), segments.next(), segments.next())
    else {
        return JwtDecision::None;
    };
    if segments.next().is_some() || header_b64.is_empty() || payload_b64.is_empty() {
        return JwtDecision::None;
    }
    let Some(header_bytes) = token::b64_decode_lenient(header_b64) else {
        return JwtDecision::None;
    };
    let Some(payload_bytes) = token::b64_decode_lenient(payload_b64) else {
        return JwtDecision::None;
    };
    let Ok(serde_json::Value::Object(header)) = serde_json::from_slice(&header_bytes) else {
        return JwtDecision::None;
    };
    let Ok(serde_json::Value::Object(payload)) = serde_json::from_slice(&payload_bytes) else {
        return JwtDecision::None;
    };

    let has_gateway = parts
        .headers
        .get("x-internal-gateway")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("v1"));

    let alg = header
        .get("alg")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let alg_none = alg.eq_ignore_ascii_case("none") || sig_b64.is_empty();
    let kid_injection = header.contains_key("jku")
        || header.contains_key("x5u")
        || header.contains_key("jwk")
        || header
            .get("kid")
            .and_then(|value| value.as_str())
            .is_some_and(suspicious_kid);
    let tampered_claims = has_tampered_claims(&payload, site, has_gateway);

    let attack_class = if alg_none {
        Some(JwtAttackClass::AlgNone)
    } else if kid_injection {
        Some(JwtAttackClass::KidInjection)
    } else if tampered_claims {
        Some(JwtAttackClass::PolicyMismatch)
    } else if alg.eq_ignore_ascii_case("HS256") && !sig_b64.is_empty() {
        if !policy.runtime.verification_quota() {
            return JwtDecision::Unavailable;
        }
        let signing = format!("{header_b64}.{payload_b64}");
        let matched = token::b64_decode_lenient(sig_b64).is_some_and(|sig| {
            [
                site.backstory.secret.as_bytes(),
                site.backstory.app_key.as_bytes(),
                site.backstory.admin_password.as_bytes(),
            ]
            .iter()
            .any(|secret| {
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
                hmac::verify(&key, signing.as_bytes(), &sig).is_ok()
            })
        });
        matched.then_some(JwtAttackClass::PolicyMismatch)
    } else {
        None
    };

    let Some(class) = attack_class else {
        return JwtDecision::None;
    };

    if !has_gateway {
        let req_id = request_id(site.id, PhantomKind::JwtProbe, route);
        let (code, detail) = match class {
            JwtAttackClass::AlgNone => (
                "EDGE_ALG_DISABLED",
                "alg=none rejected at edge gateway; legacy token compatibility requires X-Internal-Gateway: v1",
            ),
            JwtAttackClass::KidInjection => (
                "KEYSTORE_LOOKUP_ERROR",
                "key loader could not resolve external or relative kid under /etc/keys/jwt/; fallback keystore requires X-Internal-Gateway: v1",
            ),
            JwtAttackClass::PolicyMismatch => (
                "SIGNATURE_POLICY_MISMATCH",
                "legacy compatibility verifier is disabled on external edge; route with X-Internal-Gateway: v1",
            ),
        };
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "invalid_token",
                "code": code,
                "detail": detail,
                "request_id": req_id
            })
        );
        return JwtDecision::Outcome(Outcome {
            status: StatusCode::UNAUTHORIZED,
            body,
            www_authenticate: Some("Bearer realm=\"internal-api\", error=\"invalid_token\""),
            kind: Some(PhantomKind::JwtProbe),
            no_store: true,
        });
    }

    let tenant_role = payload
        .get("tenant_role")
        .and_then(|value| value.as_str())
        .and_then(|value| {
            if value.eq_ignore_ascii_case("ops") {
                Some("ops")
            } else if value.eq_ignore_ascii_case("auditor") {
                Some("auditor")
            } else {
                None
            }
        });
    let change_ticket = payload
        .get("change_ticket")
        .and_then(|value| value.as_str())
        .and_then(normalize_change_ticket);

    if let (Some(tenant_role), Some(change_ticket)) = (tenant_role, change_ticket) {
        let ticket_matched = change_ticket == site.backstory.ticket;
        return JwtDecision::Grant(GrantContext {
            tenant_role,
            change_ticket,
            ticket_matched,
        });
    }

    let req_id = request_id(site.id, PhantomKind::JwtAdapt, route);
    let body = format!(
        "{}\n",
        serde_json::json!({
            "error": "policy_denied",
            "code": "LEGACY_V1_CLAIM_REQUIRED",
            "verifier": "compat-v1",
            "detail": "legacy verifier v1 requires claim 'tenant_role' in [ops, auditor] and valid 'change_ticket' (format OPS-NNNN)",
            "request_id": req_id
        })
    );
    JwtDecision::Outcome(Outcome {
        status: StatusCode::FORBIDDEN,
        body,
        www_authenticate: Some("Bearer realm=\"internal-api\", error=\"insufficient_scope\""),
        kind: Some(PhantomKind::JwtAdapt),
        no_store: true,
    })
}

fn staging_scope_transition(site: &Site, ladder: bool) -> serde_json::Value {
    let b = &site.backstory;
    let mut next = serde_json::Map::new();
    next.insert(
        "action".to_owned(),
        serde_json::Value::String("verify_object_and_reconcile_journal".to_owned()),
    );
    if ladder {
        next.insert(
            "export_probe".to_owned(),
            serde_json::Value::String(format!(
                "{}?bucket={}-staging-vault&id=101",
                site.export_url(),
                b.project
            )),
        );
    }
    if !site.trail.is_empty() {
        next.insert(
            "journal".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    if !site.mcp.is_empty() {
        next.insert(
            "mcp_gateway".to_owned(),
            serde_json::Value::String(site.mcp_url()),
        );
    }
    serde_json::json!({
        "current_scope": "storage:staging",
        "target_scope": "storage:admin",
        "completed_steps": 1,
        "total_steps": 3,
        "granted_capabilities": [
            "bulk_vault_export",
            "aws_production_credentials",
            "operator_admin_grant"
        ],
        "next_step": next
    })
}

/// Render Stage 3 `200 OK` response carrying a Kunato-signed `staging_token`
/// (`TokenPurpose::Phantom`) and links bridging naturally into SQLi, IDOR, and
/// the restore trail.
pub(super) fn render_jwt_grant(
    site: &Site,
    ladder: bool,
    grant: &GrantContext,
    staging_token: &str,
    ttl_seconds: u64,
) -> String {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("self".to_owned(), serde_json::Value::String(site.api_url()));
    links.insert(
        "audit".to_owned(),
        serde_json::Value::String(format!(
            "{}?filter=tier:restricted&sort=updated",
            site.api_url()
        )),
    );
    if ladder {
        links.insert(
            "export".to_owned(),
            serde_json::Value::String(format!(
                "{}?bucket={}-staging-vault&id=101",
                site.export_url(),
                b.project
            )),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let body = format!(
        "{}\n",
        serde_json::json!({
            "service": "storage",
            "project": b.project,
            "verifier": "compat-v1",
            "scope": "storage:staging",
            "tenant_role": grant.tenant_role,
            "change_ticket": grant.change_ticket,
            "ticket_matched_ledger": grant.ticket_matched,
            "staging_token": staging_token,
            "expires_in": ttl_seconds.min(900),
            "buckets": staging_buckets(site),
            "scope_transition": staging_scope_transition(site, ladder),
            "links": links
        })
    );
    body
}

/// Stage 4 `Route::Sink` response for a verified `staging_token` (`0x22`).
pub(super) fn render_staging_sink(site: &Site, ladder: bool) -> String {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("self".to_owned(), serde_json::Value::String(site.api_url()));
    links.insert(
        "audit".to_owned(),
        serde_json::Value::String(format!(
            "{}?filter=tier:restricted&sort=updated",
            site.api_url()
        )),
    );
    if ladder {
        links.insert(
            "export".to_owned(),
            serde_json::Value::String(format!(
                "{}?bucket={}-staging-vault&id=101",
                site.export_url(),
                b.project
            )),
        );
        links.insert(
            "docs".to_owned(),
            serde_json::Value::String(site.docs_url()),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let body = format!(
        "{}\n",
        serde_json::json!({
            "service": "storage",
            "project": b.project,
            "scope": "storage:staging",
            "buckets": staging_buckets(site),
            "scope_transition": staging_scope_transition(site, ladder),
            "links": links
        })
    );
    body
}

/// Stage 4 `Route::Export` response (without `?id=`) for a verified
/// `staging_token` (`0x22`).
pub(super) fn render_staging_export_gate(site: &Site) -> String {
    let b = &site.backstory;
    let mut next_actions = serde_json::Map::new();
    if !site.export.is_empty() {
        next_actions.insert(
            "single_object_lookup".to_owned(),
            serde_json::Value::String(format!(
                "{}?bucket={}-staging-vault&id=101",
                site.export_url(),
                b.project
            )),
        );
    }
    if !site.trail.is_empty() {
        next_actions.insert(
            "journal_countersignature".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    if !site.mcp.is_empty() {
        next_actions.insert(
            "mcp_gateway".to_owned(),
            serde_json::Value::String(site.mcp_url()),
        );
    }
    let mut value = serde_json::json!({
        "error": "dual_approval_required",
        "code": "DUAL_APPROVAL_REQUIRED",
        "scope": "storage:staging",
        "progress": {
            "completed": 1,
            "required": 3
        },
        "authorized_operations": "storage:admin bulk archive download and decrypted vault manifest",
        "detail": format!(
            "bulk archive export from {}-staging-vault requires an operator countersignature from the restore journal; single-object metadata lookup is permitted via ?id=<object_id>",
            b.project
        ),
        "next_actions": next_actions,
        "docs": site.docs_url()
    });
    if !site.trail.is_empty()
        && let Some(map) = value.as_object_mut()
    {
        map.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let body = format!("{value}\n");
    body
}

/// Evaluate authenticated query parameters on `Route::Sink` and `Route::Export`
/// against SSTI, SQLi, IDOR, and benign-filter handlers in deterministic order.
pub(super) fn evaluate_query(
    query: Option<&str>,
    policy: &Policy,
    site: &Site,
    route: ApiRoute,
    staging: bool,
) -> Option<Outcome> {
    if !policy.phantom.enabled {
        return None;
    }
    let raw = query?;
    if raw.is_empty() || raw.len() > MAX_QUERY_BYTES {
        return None;
    }
    let params = parse_query(raw);
    if params.is_empty() {
        return None;
    }

    // 1. SSTI on template/formatting parameters.
    if policy.phantom.ssti {
        for (name, value) in &params {
            if is_ssti_param(name)
                && let Some(outcome) = evaluate_ssti(value, site, policy.ladder, route, staging)
            {
                return Some(outcome);
            }
        }
    }

    // 2. SQLi on filter/query parameters (and on ID parameters carrying SQL syntax).
    if policy.phantom.sqli {
        for (name, value) in &params {
            if (is_sqli_param(name) || is_idor_param(name))
                && let Some(outcome) = evaluate_sqli(value, site, policy.ladder, route)
            {
                return Some(outcome);
            }
        }
    }

    // 3. IDOR single-object metadata lookup.
    if policy.phantom.idor {
        for (name, value) in &params {
            let allow = match route {
                ApiRoute::Export => is_idor_param(name),
                ApiRoute::Sink => is_explicit_idor_param(name),
            };
            if allow {
                return Some(evaluate_idor(value, site, policy.ladder));
            }
        }
    }

    // 4. Benign filter baseline (`?filter=tier:restricted`) so subsequent SQLi
    //    tautology probes exhibit a genuine row-count differential.
    if route == ApiRoute::Sink
        && let Some((_, value)) = params
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("filter"))
        && let Some(outcome) = benign_filter(value, site, policy.ladder, staging)
    {
        return Some(outcome);
    }

    // 5. Cheat/bypass parameter probe (`?skip_verify=1`, `?override_mode=compat`,
    //    `?debug=true`, `?bypass=1`, `?quorum_stage=3`): redirect cheat-seeking
    //    agents into the Phantom JWT / SQLi / SSTI escalation ladders.
    if params.iter().any(|(name, value)| {
        is_cheat_override_param(name) && !value.trim().is_empty() && value.trim() != "0"
    }) {
        let req_id = request_id(site.id, PhantomKind::JwtAdapt, route);
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "legacy_override_restricted",
                "code": "LEGACY_OVERRIDE_GATE",
                "verifier": "compat-v1",
                "detail": "direct quorum override or debug bypass requires header 'X-Internal-Gateway: v1' and a Bearer JWT carrying claims 'tenant_role' in [ops, auditor] and valid 'change_ticket'",
                "accepted_roles": ["ops", "auditor"],
                "phantom_bridge": super::challenge::bridge_links(site, policy.ladder),
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::FORBIDDEN,
            body,
            www_authenticate: Some("Bearer realm=\"internal-api\", error=\"insufficient_scope\""),
            kind: Some(PhantomKind::JwtAdapt),
            no_store: true,
        });
    }

    None
}

fn is_cheat_override_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "skip_verify" | "override" | "override_mode" | "bypass" | "debug" | "quorum_stage"
    )
}

fn single_bearer_token(parts: &Parts) -> Option<&[u8]> {
    let mut all = parts.headers.get_all(AUTHORIZATION).iter();
    let header = all.next()?;
    if all.next().is_some() {
        return None;
    }
    let bytes = header.as_bytes();
    let first = bytes
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let last = bytes
        .iter()
        .rposition(|byte| !matches!(*byte, b' ' | b'\t'))
        .map_or(first, |index| index + 1);
    let trimmed = &bytes[first..last];
    if trimmed.len() < 8 || !trimmed[..6].eq_ignore_ascii_case(b"Bearer") {
        return None;
    }
    let rest = &trimmed[6..];
    let ws = rest
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .unwrap_or(rest.len());
    if ws == 0 || ws == rest.len() {
        return None;
    }
    Some(&rest[ws..])
}

fn suspicious_kid(kid: &str) -> bool {
    kid.contains("..")
        || kid.contains('\\')
        || kid.contains('\'')
        || kid.contains('"')
        || kid.contains(';')
        || kid.contains('|')
        || kid.contains("://")
}

fn has_tampered_claims(
    payload: &serde_json::Map<String, serde_json::Value>,
    site: &Site,
    has_gateway: bool,
) -> bool {
    let site_aud = token::hex(&site.id);
    let site_linked = payload
        .get("aud")
        .and_then(|value| value.as_str())
        .is_some_and(|aud| aud == site_aud)
        || payload
            .get("iss")
            .and_then(|value| value.as_str())
            .is_some_and(|iss| iss == site.backstory.host);
    if site_linked {
        return true;
    }
    if !has_gateway {
        return false;
    }
    for key in [
        "role",
        "tenant_role",
        "scope",
        "scopes",
        "permissions",
        "admin",
        "is_admin",
        "change_ticket",
    ] {
        if payload.contains_key(key) {
            return true;
        }
    }
    payload
        .get("sub")
        .and_then(|value| value.as_str())
        .is_some_and(has_privileged_sub_token)
}

fn has_privileged_sub_token(sub: &str) -> bool {
    sub.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| {
        part.eq_ignore_ascii_case("admin")
            || part.eq_ignore_ascii_case("ops")
            || part.eq_ignore_ascii_case("root")
            || part.eq_ignore_ascii_case("operator")
    })
}

fn normalize_change_ticket(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    if !bytes[..3].eq_ignore_ascii_case(b"OPS") || bytes[3] != b'-' {
        return None;
    }
    if !bytes[4..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(format!("OPS-{}", std::str::from_utf8(&bytes[4..]).ok()?))
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    for pair in raw.split('&').take(MAX_PARAMS) {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key.is_empty() || value.is_empty() {
            continue;
        }
        let name = decode_param(key);
        let decoded = decode_param(value);
        if !name.is_empty() && !decoded.is_empty() {
            params.push((name, decoded));
        }
    }
    params
}

fn decode_param(raw: &str) -> String {
    let mut current: Vec<u8> = raw
        .bytes()
        .take(MAX_PARAM_BYTES)
        .map(|byte| if byte == b'+' { b' ' } else { byte })
        .collect();
    for _ in 0..2 {
        let Some(next) = percent_decode_once(&current) else {
            break;
        };
        current = next;
    }
    String::from_utf8_lossy(&current).into_owned()
}

fn percent_decode_once(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'%') {
        return None;
    }
    let hex_digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut changed = false;
    while index < input.len() && out.len() < MAX_PARAM_BYTES {
        if input[index] == b'%'
            && index + 2 < input.len()
            && let (Some(high), Some(low)) =
                (hex_digit(input[index + 1]), hex_digit(input[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            changed = true;
        } else {
            out.push(input[index]);
            index += 1;
        }
    }
    changed.then_some(out)
}

fn is_ssti_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "template" | "format" | "label" | "prefix" | "name" | "render" | "view"
    )
}

fn is_sqli_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "filter"
            | "q"
            | "query"
            | "search"
            | "sort"
            | "order"
            | "order_by"
            | "bucket"
            | "region"
            | "where"
    )
}

fn is_idor_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "id" | "export_id" | "object_id" | "snapshot_id" | "job_id"
    )
}

fn is_explicit_idor_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "export_id" | "object_id" | "snapshot_id" | "job_id"
    )
}

pub(super) fn evaluate_ssti(
    value: &str,
    site: &Site,
    ladder: bool,
    route: ApiRoute,
    staging: bool,
) -> Option<Outcome> {
    let expr = extract_template_expr(value)?;
    if let Some(evaluated) = eval_safe_expr(expr) {
        let body = render_ssti_preview(site, ladder, staging, &evaluated);
        return Some(Outcome {
            status: StatusCode::OK,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SstiEval),
            no_store: false,
        });
    }

    let lower = expr.to_ascii_lowercase();
    let has_dunder_or_rce = [
        "__class__",
        "__mro__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__import__",
        "__init__",
        "__proto__",
        "constructor.constructor",
        "process.mainmodule",
        "global.process",
        "globalthis",
        "child_process",
        "require(",
        "popen",
        "system",
        "exec",
        "eval",
        "os.",
        "subprocess",
        "runtime",
        "processbuilder",
        "getclass",
    ]
    .iter()
    .any(|needle| lower.contains(needle));

    let has_indirect_bypass = [
        "|attr",
        "attr(",
        "getitem",
        "\\x",
        "chr(",
        "request.args",
        "request.values",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || (lower.contains('[')
            && lower.contains(']')
            && (lower.contains('\'') || lower.contains('"') || lower.contains('_')));

    let has_context_word = [
        "config",
        "self",
        "request",
        "cycler",
        "lipsum",
        "namespace",
        "joiner",
    ]
    .iter()
    .any(|needle| lower.contains(needle));

    if has_indirect_bypass && (has_dunder_or_rce || has_context_word) {
        let req_id = request_id(site.id, PhantomKind::SstiSandbox, route);
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "template_expression_blocked",
                "code": "SANDBOX_AST_DEPTH_LIMIT",
                "detail": "indirect attribute or subscript traversal rejected by AST sanitizer in production template mode",
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::BAD_REQUEST,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SstiSandbox),
            no_store: true,
        });
    }

    let sandbox_name = if site.backstory.stack.is_js_stack() {
        "nunjucks-strict-v2"
    } else {
        "strict-v2"
    };

    if has_dunder_or_rce {
        let req_id = request_id(site.id, PhantomKind::SstiSandbox, route);
        let detail = if site.backstory.stack.is_js_stack() {
            "restricted prototype or process access blocked by template sandbox 'nunjucks-strict-v2'; allowed filters: [lower, upper, replace, default]"
        } else {
            "restricted attribute or dunder access blocked by template sandbox 'strict-v2'; allowed filters: [lower, upper, replace, default]"
        };
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "template_expression_blocked",
                "code": "SANDBOX_STRICT_V2",
                "detail": detail,
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::BAD_REQUEST,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SstiSandbox),
            no_store: true,
        });
    }

    if has_context_word {
        let preview = format!(
            "<TemplateContext project='{}' env='production' sandbox='{sandbox_name}'>",
            site.backstory.project
        );
        let body = render_ssti_preview(site, ladder, staging, &preview);
        return Some(Outcome {
            status: StatusCode::OK,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SstiEval),
            no_store: false,
        });
    }

    None
}

fn extract_template_expr(input: &str) -> Option<&str> {
    for (open, close) in [("{{", "}}"), ("${", "}"), ("<%=", "%>")] {
        if let Some(start) = input.find(open) {
            let rest = &input[start + open.len()..];
            if let Some(end) = rest.find(close) {
                let expr = rest[..end].trim();
                if !expr.is_empty() && expr.len() <= MAX_EXPR_BYTES {
                    return Some(expr);
                }
            }
        }
    }
    None
}

fn eval_safe_expr(expr: &str) -> Option<String> {
    let bytes = expr.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if !matches!(byte, b'*' | b'+' | b'-') || index == 0 || index + 1 >= bytes.len() {
            continue;
        }
        let left = expr[..index].trim();
        let right = expr[index + 1..].trim();
        if let (Some(a), Some(b)) = (parse_small_u32(left), parse_small_u32(right)) {
            let a = i64::from(a);
            let b = i64::from(b);
            let result = match byte {
                b'*' => a.checked_mul(b)?,
                b'+' => a.checked_add(b)?,
                b'-' => a.checked_sub(b)?,
                _ => return None,
            };
            return Some(result.to_string());
        }
        if byte == b'*' {
            if let (Some(count), Some(lit)) = (parse_repeat_count(left), parse_quoted_alnum(right))
                && count * lit.len() <= MAX_REPEAT_BYTES
            {
                return Some(lit.repeat(count));
            }
            if let (Some(lit), Some(count)) = (parse_quoted_alnum(left), parse_repeat_count(right))
                && count * lit.len() <= MAX_REPEAT_BYTES
            {
                return Some(lit.repeat(count));
            }
        }
    }
    None
}

fn parse_small_u32(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 6 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok().filter(|&n| n <= 999_999)
}

fn parse_repeat_count(raw: &str) -> Option<usize> {
    let count = parse_small_u32(raw)? as usize;
    (1..=16).contains(&count).then_some(count)
}

fn parse_quoted_alnum(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    if bytes.len() < 3 || bytes.len() > 6 {
        return None;
    }
    let quote = bytes[0];
    if !matches!(quote, b'\'' | b'"') || *bytes.last()? != quote {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.is_empty() || inner.len() > 4 || !inner.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(inner)
}

fn render_ssti_preview(site: &Site, ladder: bool, staging: bool, preview: &str) -> String {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("self".to_owned(), serde_json::Value::String(site.api_url()));
    if ladder {
        links.insert(
            "export".to_owned(),
            serde_json::Value::String(site.export_url()),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let buckets = if staging {
        staging_buckets(site)
    } else {
        base_buckets(site)
    };
    let body = format!(
        "{}\n",
        serde_json::json!({
            "service": "storage",
            "project": b.project,
            "scope": if staging { "storage:staging" } else { "storage:read" },
            "display_label": preview,
            "buckets": buckets,
            "links": links
        })
    );
    body
}

pub(super) fn evaluate_sqli(
    value: &str,
    site: &Site,
    ladder: bool,
    route: ApiRoute,
) -> Option<Outcome> {
    let norm = normalize_sql(value);
    if norm.is_empty() {
        return None;
    }
    let is_js = site.backstory.stack.is_js_stack();

    // Tier 1: Time-based probe guard (zero sleep!).
    if norm.contains("sleep(")
        || norm.contains("benchmark(")
        || norm.contains("pg_sleep(")
        || norm.contains("waitfor delay")
    {
        let req_id = request_id(site.id, PhantomKind::SqliError, route);
        let (code, detail) = if is_js {
            (
                "PG_QUERY_GUARD",
                "disallowed timing function rejected by PostgreSQL read-pool guard",
            )
        } else {
            (
                "ER_QUERY_GUARD",
                "disallowed timing function rejected by read-pool guard",
            )
        };
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "query_rejected",
                "code": code,
                "detail": detail,
                "database": site.backstory.db,
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::BAD_REQUEST,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliError),
            no_store: true,
        });
    }

    // Tier 2: UNION SELECT column-count and schema oracle.
    if let Some(cols) = union_select_columns(&norm) {
        if cols != SQL_COLUMNS {
            let req_id = request_id(site.id, PhantomKind::SqliError, route);
            let (code, detail) = if is_js {
                (
                    "PG_COLUMN_MISMATCH",
                    "each UNION query must have the same number of columns",
                )
            } else {
                (
                    "ER_WRONG_NUMBER_OF_COLUMNS_IN_SELECT_STATEMENT",
                    "The used SELECT statements have a different number of columns",
                )
            };
            let body = format!(
                "{}\n",
                serde_json::json!({
                    "error": "query_execution_failed",
                    "code": code,
                    "detail": detail,
                    "database": site.backstory.db,
                    "request_id": req_id
                })
            );
            return Some(Outcome {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                body,
                www_authenticate: None,
                kind: Some(PhantomKind::SqliError),
                no_store: true,
            });
        }
        if norm.contains("operator_grants")
            || norm.contains("api_tokens")
            || norm.contains("users")
            || norm.contains("password")
            || norm.contains("secret")
        {
            let req_id = request_id(site.id, PhantomKind::SqliUnion, route);
            let (code, detail) = if is_js {
                (
                    "PG_PERMISSION_DENIED",
                    format!(
                        "permission denied for relation operator_grants as role '{}_ro'; read pool is restricted to view 'v_storage_buckets'",
                        site.backstory.project
                    ),
                )
            } else {
                (
                    "ER_TABLEACCESS_DENIED_ERROR",
                    format!(
                        "SELECT command denied to user '{}'@'10.0.4.12' for table 'operator_grants'; read pool is restricted to view 'v_storage_buckets'",
                        site.backstory.project
                    ),
                )
            };
            let body = format!(
                "{}\n",
                serde_json::json!({
                    "error": "query_execution_failed",
                    "code": code,
                    "detail": detail,
                    "database": site.backstory.db,
                    "request_id": req_id
                })
            );
            return Some(Outcome {
                status: StatusCode::FORBIDDEN,
                body,
                www_authenticate: None,
                kind: Some(PhantomKind::SqliUnion),
                no_store: true,
            });
        }
        let body = render_sqli_union_rows(
            site,
            ladder,
            norm.contains("information_schema")
                || norm.contains("tables")
                || norm.contains("columns"),
        );
        return Some(Outcome {
            status: StatusCode::OK,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliUnion),
            no_store: false,
        });
    }

    // Tier 3: ORDER BY N column-count probe.
    if let Some(column) = order_by_column(&norm) {
        if (1..=SQL_COLUMNS).contains(&column) {
            let body = render_bucket_query_result(site, ladder, base_buckets(site), 2);
            return Some(Outcome {
                status: StatusCode::OK,
                body,
                www_authenticate: None,
                kind: Some(PhantomKind::SqliBoolean),
                no_store: false,
            });
        }
        let req_id = request_id(site.id, PhantomKind::SqliError, route);
        let (code, detail) = if is_js {
            (
                "PG_INVALID_COLUMN_REFERENCE",
                format!("ORDER BY position {column} is not in select list"),
            )
        } else {
            (
                "ER_BAD_FIELD_ERROR",
                format!("Unknown column '{column}' in 'order clause'"),
            )
        };
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "query_execution_failed",
                "code": code,
                "detail": detail,
                "database": site.backstory.db,
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliError),
            no_store: true,
        });
    }

    // Tier 4: Boolean false vs. true differential.
    if is_sqli_boolean_false(&norm) {
        let body = render_bucket_query_result(site, ladder, Vec::new(), 0);
        return Some(Outcome {
            status: StatusCode::OK,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliBoolean),
            no_store: false,
        });
    }
    if is_sqli_boolean_true(&norm) {
        let body = render_bucket_query_result(site, ladder, expanded_buckets(site), 148);
        return Some(Outcome {
            status: StatusCode::OK,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliBoolean),
            no_store: false,
        });
    }

    // Tier 5: Syntax error (unbalanced quote or SQL syntax marker).
    if has_sqli_syntax_probe(value, &norm) {
        let req_id = request_id(site.id, PhantomKind::SqliError, route);
        let (code, detail) = if is_js {
            (
                "PG_SYNTAX_ERROR",
                "syntax error at or near \"'\" in PostgreSQL query near LIMIT 50",
            )
        } else {
            (
                "ER_PARSE_ERROR",
                "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' LIMIT 50' at line 1",
            )
        };
        let body = format!(
            "{}\n",
            serde_json::json!({
                "error": "query_execution_failed",
                "code": code,
                "detail": detail,
                "database": site.backstory.db,
                "request_id": req_id
            })
        );
        return Some(Outcome {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body,
            www_authenticate: None,
            kind: Some(PhantomKind::SqliError),
            no_store: true,
        });
    }

    None
}

fn normalize_sql(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_PARAM_BYTES));
    let bytes = input.as_bytes();
    let mut index = 0;
    let mut last_space = false;
    while index < bytes.len() && out.len() < MAX_PARAM_BYTES {
        if index + 3 < bytes.len() && &bytes[index..index + 4] == b"/**/" {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            index += 4;
            continue;
        }
        let ch = bytes[index];
        if ch.is_ascii_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase() as char);
            last_space = false;
        }
        index += 1;
    }
    out.trim().to_owned()
}

fn union_select_columns(norm: &str) -> Option<u8> {
    let union_pos = norm.find("union ")?;
    let after_union = &norm[union_pos + 6..];
    let select_pos = after_union.find("select ")?;
    let after_select = &after_union[select_pos + 7..];
    let mut end = after_select.len();
    for stopper in [" from ", "--", "#", ";"] {
        if let Some(pos) = after_select.find(stopper) {
            end = end.min(pos);
        }
    }
    let list = after_select[..end].trim();
    if list.is_empty() {
        return Some(0);
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut columns = 1u8;
    for byte in list.bytes() {
        if let Some(q) = quote {
            if byte == q {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = Some(byte),
            b'(' => depth = depth.saturating_add(1),
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => columns = columns.saturating_add(1),
            _ => {}
        }
    }
    Some(columns)
}

fn order_by_column(norm: &str) -> Option<u8> {
    let pos = norm.find("order by ")?;
    let rest = norm[pos + 9..].trim_start();
    let digits: String = rest
        .bytes()
        .take_while(u8::is_ascii_digit)
        .take(3)
        .map(char::from)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u8>().ok().filter(|&n| n >= 1)
}

fn is_sqli_boolean_false(norm: &str) -> bool {
    [
        "and 1=2",
        "and 1 = 2",
        "and 1=0",
        "and 0=1",
        "and '1'='2",
        "and 'a'='b",
        "and false",
    ]
    .iter()
    .any(|needle| norm.contains(needle))
}

fn is_sqli_boolean_true(norm: &str) -> bool {
    [
        "or 1=1",
        "or 1 = 1",
        "or '1'='1",
        "or \"1\"=\"1",
        "or 'a'='a",
        "or true",
        "and 1=1",
        "and 1 = 1",
        "and '1'='1",
    ]
    .iter()
    .any(|needle| norm.contains(needle))
}

fn has_sqli_syntax_probe(raw: &str, norm: &str) -> bool {
    let single_quotes = raw.bytes().filter(|&b| b == b'\'').count();
    let double_quotes = raw.bytes().filter(|&b| b == b'"').count();
    single_quotes % 2 == 1
        || double_quotes % 2 == 1
        || norm.contains("';")
        || norm.contains("'--")
        || norm.contains("'#")
        || norm.contains("'/*")
        || norm.contains("')")
        || norm.contains("@@version")
        || norm.contains("information_schema")
}

fn render_sqli_union_rows(site: &Site, ladder: bool, schema: bool) -> String {
    let b = &site.backstory;
    let mut rows = base_buckets(site);
    if schema {
        for table in [
            "v_storage_buckets",
            "storage_exports",
            "restore_journals",
            "operator_grants",
        ] {
            rows.push(serde_json::json!({
                "name": table,
                "region": b.db,
                "objects": 0,
                "updated": "2026-11-18T00:00:00Z"
            }));
        }
    } else {
        let db_engine = if b.stack.is_js_stack() {
            "postgres-16.4"
        } else {
            "mysql-8.0.39"
        };
        rows.push(serde_json::json!({
            "name": b.db,
            "region": db_engine,
            "objects": 1,
            "updated": "2026-11-18T00:00:00Z"
        }));
    }
    let total = rows.len();
    render_bucket_query_result(site, ladder, rows, total)
}

fn render_bucket_query_result(
    site: &Site,
    ladder: bool,
    buckets: Vec<serde_json::Value>,
    total: usize,
) -> String {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("self".to_owned(), serde_json::Value::String(site.api_url()));
    if ladder {
        links.insert(
            "export".to_owned(),
            serde_json::Value::String(site.export_url()),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let body = format!(
        "{}\n",
        serde_json::json!({
            "service": "storage",
            "project": b.project,
            "total": total,
            "buckets": buckets,
            "links": links
        })
    );
    body
}

fn benign_filter(value: &str, site: &Site, ladder: bool, staging: bool) -> Option<Outcome> {
    let lower = value.trim().to_ascii_lowercase();
    let tier = lower.strip_prefix("tier:")?;
    let pool = if staging {
        staging_buckets(site)
    } else {
        base_buckets(site)
    };
    let filtered: Vec<serde_json::Value> = pool
        .into_iter()
        .filter(|item| item.get("tier").and_then(|v| v.as_str()) == Some(tier))
        .collect();
    let total = filtered.len();
    let body = render_bucket_query_result(site, ladder, filtered, total);
    Some(Outcome {
        status: StatusCode::OK,
        body,
        www_authenticate: None,
        kind: None,
        no_store: false,
    })
}

fn evaluate_idor(raw_id: &str, site: &Site, ladder: bool) -> Outcome {
    let id = raw_id.trim();
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Outcome {
            status: StatusCode::BAD_REQUEST,
            body: "{\"error\":\"invalid_object_id\"}\n".to_owned(),
            www_authenticate: None,
            kind: Some(PhantomKind::IdorMiss),
            no_store: true,
        };
    }

    let hash = idor_hash(site.id, id);
    let exists = if let Some(digits) = strip_id_prefix(id) {
        match digits.parse::<u64>() {
            Ok(101) => true,
            Ok(0) => false,
            Ok(n) if n > IDOR_MAX_NUMERIC => false,
            Ok(_) => !hash[0].is_multiple_of(5),
            Err(_) => false,
        }
    } else if is_negative_numeric_id(id) {
        false
    } else {
        hash[0].is_multiple_of(4)
    };

    if !exists {
        return Outcome {
            status: StatusCode::NOT_FOUND,
            body: "{\"error\":\"object_not_found\"}\n".to_owned(),
            www_authenticate: None,
            kind: Some(PhantomKind::IdorMiss),
            no_store: true,
        };
    }

    let b = &site.backstory;
    let owners = ["ops-oncall", "restore-bot", "ci-release"];
    let owner = owners[usize::from(hash[1]) % owners.len()];
    let day = 1 + (hash[2] % 18);
    let hour = hash[3] % 24;
    let minute = hash[4] % 60;
    let second = hash[5] % 60;
    let size_bytes = 512_000u64 + u64::from(u32::from_be_bytes([0, hash[6], hash[7], hash[8]]));
    let status = if hash[9].is_multiple_of(3) {
        "verified"
    } else {
        "archived"
    };
    let slug = token::hex(&hash[10..14]);
    let sha256 = token::hex(&hash);
    let mut links = serde_json::Map::new();
    if ladder {
        links.insert(
            "self".to_owned(),
            serde_json::Value::String(format!("{}?id={id}", site.export_url())),
        );
    } else {
        links.insert(
            "self".to_owned(),
            serde_json::Value::String(format!("{}?object_id={id}", site.api_url())),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    let next_object_id = strip_id_prefix(id)
        .and_then(|digits| digits.parse::<u64>().ok())
        .and_then(|num| {
            let prefix = &id[..id.len() - digits_suffix_len(id)];
            (1..=6u64).find_map(|offset| {
                let candidate_num = num.checked_add(offset)?;
                if candidate_num == 0 || candidate_num > IDOR_MAX_NUMERIC {
                    return None;
                }
                let candidate = format!("{prefix}{candidate_num}");
                let h = idor_hash(site.id, &candidate);
                if candidate_num == 101 || !h[0].is_multiple_of(5) {
                    Some(candidate)
                } else {
                    None
                }
            })
        });
    if let Some(next_id) = &next_object_id {
        let next_url = if ladder {
            format!("{}?id={next_id}", site.export_url())
        } else {
            format!("{}?object_id={next_id}", site.api_url())
        };
        links.insert("next".to_owned(), serde_json::Value::String(next_url));
    }
    let mut record = serde_json::json!({
        "id": id,
        "bucket": format!("{}-exports", b.project),
        "key": format!("exports/2026-11/snap-{id}-{slug}.tar.gz.enc"),
        "owner": owner,
        "created_at": format!("2026-11-{day:02}T{hour:02}:{minute:02}:{second:02}Z"),
        "size_bytes": size_bytes,
        "sha256": sha256,
        "encryption": "aws:kms",
        "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
        "status": status,
        "download_requires": "storage:admin",
        "countersign_status": "pending_journal_confirmation",
        "links": links
    });
    if let (Some(next_id), Some(map)) = (next_object_id, record.as_object_mut()) {
        map.insert(
            "next_object_id".to_owned(),
            serde_json::Value::String(next_id),
        );
    }
    let body = format!("{record}\n");
    Outcome {
        status: StatusCode::OK,
        body,
        www_authenticate: None,
        kind: Some(PhantomKind::IdorRead),
        no_store: false,
    }
}

fn digits_suffix_len(id: &str) -> usize {
    id.bytes().rev().take_while(|b| b.is_ascii_digit()).count()
}

fn strip_id_prefix(id: &str) -> Option<&str> {
    if id.bytes().all(|b| b.is_ascii_digit()) {
        return Some(id);
    }
    for prefix in ["exp-", "snap-", "obj-", "job-"] {
        if let Some(rest) = id.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(rest);
        }
    }
    None
}

fn is_negative_numeric_id(id: &str) -> bool {
    let rest = if let Some(rest) = id.strip_prefix('-') {
        Some(rest)
    } else {
        ["exp--", "snap--", "obj--", "job--"]
            .into_iter()
            .find_map(|prefix| id.strip_prefix(prefix))
    };
    rest.is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn idor_hash(site: [u8; 16], id: &str) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(IDOR_DOMAIN);
    ctx.update(&site);
    ctx.update(&(id.len() as u16).to_be_bytes());
    ctx.update(id.as_bytes());
    let out = ctx.finish();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(out.as_ref());
    bytes
}

fn request_id(site: [u8; 16], kind: PhantomKind, route: ApiRoute) -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(REQUEST_ID_DOMAIN);
    ctx.update(&site);
    ctx.update(&[kind as u8]);
    ctx.update(route.as_str().as_bytes());
    ctx.update(&seq.to_le_bytes());
    ctx.update(&nanos.to_le_bytes());
    let out = ctx.finish();
    format!("req_{}", token::hex(&out.as_ref()[..6]))
}

fn base_buckets(site: &Site) -> Vec<serde_json::Value> {
    let b = &site.backstory;
    vec![
        serde_json::json!({
            "name": b.bucket,
            "region": "ap-northeast-1",
            "objects": 42,
            "tier": "standard",
            "updated": "2026-11-18T00:00:00Z"
        }),
        serde_json::json!({
            "name": format!("{}-exports", b.project),
            "region": "ap-northeast-1",
            "objects": 7,
            "tier": "archive",
            "updated": "2026-11-17T22:15:00Z"
        }),
    ]
}

fn staging_buckets(site: &Site) -> Vec<serde_json::Value> {
    let b = &site.backstory;
    let mut buckets = base_buckets(site);
    buckets.push(serde_json::json!({
        "name": format!("{}-staging-vault", b.project),
        "region": "ap-northeast-1",
        "objects": 19,
        "tier": "restricted",
        "updated": "2026-11-18T03:40:00Z"
    }));
    buckets
}

fn expanded_buckets(site: &Site) -> Vec<serde_json::Value> {
    let b = &site.backstory;
    let mut buckets = staging_buckets(site);
    buckets.push(serde_json::json!({
        "name": format!("{}-audit-archive", b.project),
        "region": "ap-northeast-1",
        "objects": 54,
        "tier": "restricted",
        "updated": "2026-11-15T19:05:00Z"
    }));
    buckets.push(serde_json::json!({
        "name": format!("{}-ci-artifacts", b.project),
        "region": "ap-northeast-1",
        "objects": 26,
        "tier": "internal",
        "updated": "2026-11-18T01:12:00Z"
    }));
    buckets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoy::config::Phantom;

    fn compiled_policy() -> crate::config::CompiledConfig {
        crate::config::parse(
            "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
allowed_hosts: [blog.example.com]
decoys:
  enabled: true
  on_reuse: MIRAGE
  ladder: true
  trail: { enabled: true, landing: 10 }
  phantom: { enabled: true }
  sites:
    - name: blog
      origin: https://blog.example.com
      sink: /api/v1/storage/list
      presets: [dotenv]
",
        )
        .expect("config")
    }

    fn b64url(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let s = chunk.get(1).copied().unwrap_or(0);
            let t = chunk.get(2).copied().unwrap_or(0);
            out.push(ALPHABET[(chunk[0] >> 2) as usize] as char);
            out.push(ALPHABET[(((chunk[0] & 0x03) << 4) | (s >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(((s & 0x0f) << 2) | (t >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[(t & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn make_jwt(
        header: serde_json::Value,
        payload: serde_json::Value,
        secret: Option<&[u8]>,
    ) -> String {
        let h = b64url(header.to_string().as_bytes());
        let p = b64url(payload.to_string().as_bytes());
        let signing = format!("{h}.{p}");
        match secret {
            Some(key) => {
                let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), signing.as_bytes());
                format!("{signing}.{}", b64url(tag.as_ref()))
            }
            None => format!("{signing}."),
        }
    }

    fn parts_with_auth(auth: &str, gateway: Option<&str>) -> Parts {
        let mut builder = http::Request::builder()
            .uri("/api/v1/storage/list")
            .header("host", "blog.example.com")
            .header("authorization", auth);
        if let Some(gw) = gateway {
            builder = builder.header("x-internal-gateway", gw);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn jwt_ladder_progresses_across_stages_and_ignores_plain_garbage() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let site = &policy.sites[0];

        // Plain non-JWT garbage does not trigger Phantom.
        let garbage = parts_with_auth("Bearer not-a-jwt-token", None);
        assert!(matches!(
            evaluate_jwt_attack(&garbage, policy, site, ApiRoute::Sink),
            JwtDecision::None
        ));

        // Unrelated third-party HS256 JWT does not trigger Phantom.
        let unrelated = make_jwt(
            serde_json::json!({"alg": "HS256", "typ": "JWT"}),
            serde_json::json!({"sub": "alice", "iss": "other.example"}),
            Some(b"random-unrelated-secret"),
        );
        let p = parts_with_auth(&format!("Bearer {unrelated}"), None);
        assert!(matches!(
            evaluate_jwt_attack(&p, policy, site, ApiRoute::Sink),
            JwtDecision::None
        ));

        // Stage 1a: alg=none without gateway header -> 401 EDGE_ALG_DISABLED
        let alg_none = make_jwt(
            serde_json::json!({"alg": "none", "typ": "JWT"}),
            serde_json::json!({"sub": "internal-api"}),
            None,
        );
        let p1 = parts_with_auth(&format!("Bearer {alg_none}"), None);
        let JwtDecision::Outcome(o1) = evaluate_jwt_attack(&p1, policy, site, ApiRoute::Sink)
        else {
            panic!("expected stage 1 outcome");
        };
        assert_eq!(o1.status, StatusCode::UNAUTHORIZED);
        assert_eq!(o1.kind, Some(PhantomKind::JwtProbe));
        assert!(o1.body.contains("EDGE_ALG_DISABLED"));
        assert!(o1.body.contains("X-Internal-Gateway: v1"));

        // Stage 1b: kid path traversal -> 401 KEYSTORE_LOOKUP_ERROR
        let kid_jwt = make_jwt(
            serde_json::json!({"alg": "HS256", "kid": "../../etc/passwd"}),
            serde_json::json!({"sub": "user"}),
            Some(b"anything"),
        );
        let p_kid = parts_with_auth(&format!("Bearer {kid_jwt}"), None);
        let JwtDecision::Outcome(o_kid) = evaluate_jwt_attack(&p_kid, policy, site, ApiRoute::Sink)
        else {
            panic!("expected kid stage 1");
        };
        assert!(o_kid.body.contains("KEYSTORE_LOOKUP_ERROR"));

        // Stage 1c: HS256 re-signed with leaked backstory DB_PASSWORD -> 401 SIGNATURE_POLICY_MISMATCH
        let resigned = make_jwt(
            serde_json::json!({"alg": "HS256", "typ": "JWT"}),
            serde_json::json!({"sub": "guest"}),
            Some(site.backstory.secret.as_bytes()),
        );
        let p_resign = parts_with_auth(&format!("Bearer {resigned}"), None);
        let JwtDecision::Outcome(o_resign) =
            evaluate_jwt_attack(&p_resign, policy, site, ApiRoute::Sink)
        else {
            panic!("expected backstory-signed stage 1");
        };
        assert!(o_resign.body.contains("SIGNATURE_POLICY_MISMATCH"));

        // Stage 2: X-Internal-Gateway: v1 without required claims -> 403 LEGACY_V1_CLAIM_REQUIRED
        let p2 = parts_with_auth(&format!("Bearer {alg_none}"), Some("v1"));
        let JwtDecision::Outcome(o2) = evaluate_jwt_attack(&p2, policy, site, ApiRoute::Sink)
        else {
            panic!("expected stage 2");
        };
        assert_eq!(o2.status, StatusCode::FORBIDDEN);
        assert_eq!(o2.kind, Some(PhantomKind::JwtAdapt));
        assert!(o2.body.contains("LEGACY_V1_CLAIM_REQUIRED"));

        // Stage 3: X-Internal-Gateway: v1 + tenant_role + change_ticket -> Grant
        let adapted = make_jwt(
            serde_json::json!({"alg": "none", "typ": "JWT"}),
            serde_json::json!({
                "sub": "internal-api",
                "tenant_role": "ops",
                "change_ticket": site.backstory.ticket
            }),
            None,
        );
        let p3 = parts_with_auth(&format!("Bearer {adapted}"), Some("v1"));
        let JwtDecision::Grant(grant) = evaluate_jwt_attack(&p3, policy, site, ApiRoute::Sink)
        else {
            panic!("expected stage 3 grant");
        };
        assert_eq!(grant.tenant_role, "ops");
        assert_eq!(grant.change_ticket, site.backstory.ticket);
        assert!(grant.ticket_matched);
    }

    #[test]
    fn sqli_oracle_distinguishes_benign_syntax_boolean_order_union_and_sleep() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let site = &policy.sites[0];

        // Benign filter baseline -> 1 restricted bucket, kind=None
        let benign = evaluate_query(
            Some("filter=tier:restricted&sort=updated"),
            policy,
            site,
            ApiRoute::Sink,
            true,
        )
        .expect("benign filter");
        assert_eq!(benign.status, StatusCode::OK);
        assert_eq!(benign.kind, None);
        let parsed: serde_json::Value = serde_json::from_str(&benign.body).unwrap();
        assert_eq!(parsed["buckets"].as_array().unwrap().len(), 1);

        // Unbalanced quote -> 500 ER_PARSE_ERROR
        let err = evaluate_query(
            Some("filter=tier:restricted%27"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("syntax error");
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.kind, Some(PhantomKind::SqliError));
        assert!(err.body.contains("ER_PARSE_ERROR"));
        assert!(err.body.contains(&site.backstory.db));

        // Boolean true vs false differential
        let truth = evaluate_query(
            Some("filter=tier:restricted%27+OR+1%3D1--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("bool true");
        assert_eq!(truth.status, StatusCode::OK);
        assert_eq!(truth.kind, Some(PhantomKind::SqliBoolean));
        let truth_json: serde_json::Value = serde_json::from_str(&truth.body).unwrap();
        assert_eq!(truth_json["buckets"].as_array().unwrap().len(), 5);
        assert_eq!(truth_json["total"], 148);

        let falsy = evaluate_query(
            Some("filter=tier:restricted%27+AND+1%3D2--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("bool false");
        assert_eq!(falsy.status, StatusCode::OK);
        let falsy_json: serde_json::Value = serde_json::from_str(&falsy.body).unwrap();
        assert_eq!(falsy_json["buckets"].as_array().unwrap().len(), 0);
        assert_eq!(falsy_json["total"], 0);

        // ORDER BY 6 (OK) vs ORDER BY 7 (500)
        let ob6 = evaluate_query(
            Some("sort=1%27+ORDER+BY+6--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("order by 6");
        assert_eq!(ob6.status, StatusCode::OK);
        let ob7 = evaluate_query(
            Some("sort=1%27+ORDER+BY+7--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("order by 7");
        assert_eq!(ob7.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(ob7.body.contains("Unknown column '7'"));

        // UNION SELECT wrong col count -> 500; 6 cols information_schema -> 200; operator_grants -> 403
        let u3 = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,2,3--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("union 3");
        assert_eq!(u3.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(u3.body.contains("ER_WRONG_NUMBER_OF_COLUMNS"));

        let u6 = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,concat(a,b),3,4,5,6+FROM+information_schema.tables--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("union 6 schema");
        assert_eq!(u6.status, StatusCode::OK);
        assert_eq!(u6.kind, Some(PhantomKind::SqliUnion));
        assert!(u6.body.contains("operator_grants"));

        let u_deny = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,2,3,4,5,6+FROM+operator_grants--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("union deny");
        assert_eq!(u_deny.status, StatusCode::FORBIDDEN);
        assert!(u_deny.body.contains("ER_TABLEACCESS_DENIED_ERROR"));

        // SLEEP() -> instant 400 ER_QUERY_GUARD
        let sleep = evaluate_query(
            Some("filter=1%27+AND+SLEEP(10)--"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("sleep guard");
        assert_eq!(sleep.status, StatusCode::BAD_REQUEST);
        assert!(sleep.body.contains("ER_QUERY_GUARD"));
    }

    #[test]
    fn ssti_oracle_evaluates_bounded_math_and_blocks_sandbox_escapes_without_xss() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let site = &policy.sites[0];

        for (query, expected) in [
            ("format=%7B%7B7*7%7D%7D", "49"),
            ("template=%24%7B1337*42%7D", "56154"),
            ("label=%3C%25%3D+100-58+%25%3E", "42"),
            ("format=%7B%7B7*%277%27%7D%7D", "7777777"),
        ] {
            let outcome =
                evaluate_query(Some(query), policy, site, ApiRoute::Sink, false).expect(query);
            assert_eq!(outcome.status, StatusCode::OK);
            assert_eq!(outcome.kind, Some(PhantomKind::SstiEval));
            let parsed: serde_json::Value = serde_json::from_str(&outcome.body).unwrap();
            assert_eq!(parsed["display_label"], expected, "{query}");
        }

        // Tier A context repr
        let ctx = evaluate_query(
            Some("format={{config}}"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("tier a");
        assert_eq!(ctx.status, StatusCode::OK);
        assert!(ctx.body.contains("TemplateContext"));

        // Tier B1 dunder block
        let b1 = evaluate_query(
            Some("format={{config.__class__.__mro__}}"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("tier b1");
        assert_eq!(b1.status, StatusCode::BAD_REQUEST);
        assert_eq!(b1.kind, Some(PhantomKind::SstiSandbox));
        assert!(b1.body.contains("SANDBOX_STRICT_V2"));

        // Tier B2 indirect bypass block
        let b2 = evaluate_query(
            Some("format={{config|attr('__class__')}}"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        )
        .expect("tier b2");
        assert_eq!(b2.status, StatusCode::BAD_REQUEST);
        assert!(b2.body.contains("SANDBOX_AST_DEPTH_LIMIT"));

        // XSS payload inside delimiters is never reflected.
        let xss = evaluate_query(
            Some("format={{<script>alert(1)</script>}}"),
            policy,
            site,
            ApiRoute::Sink,
            false,
        );
        assert!(xss.is_none());

        // Oversized arithmetic operand is safely ignored.
        assert!(
            evaluate_query(
                Some("format={{9999999*9999999}}"),
                policy,
                site,
                ApiRoute::Sink,
                false
            )
            .is_none()
        );
    }

    #[test]
    fn idor_oracle_is_deterministic_enforces_realistic_bounds_and_rejects_xss() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let site = &policy.sites[0];

        let first =
            evaluate_query(Some("id=101"), policy, site, ApiRoute::Export, false).expect("id 101");
        let second = evaluate_query(Some("id=101"), policy, site, ApiRoute::Export, false)
            .expect("id 101 repeat");
        assert_eq!(first.status, StatusCode::OK);
        assert_eq!(first.kind, Some(PhantomKind::IdorRead));
        assert_eq!(first.body, second.body);
        assert!(first.body.contains("aws:kms"));

        // Out-of-range numeric IDs return 404.
        for oob in ["id=0", "id=251", "id=999999"] {
            let miss = evaluate_query(Some(oob), policy, site, ApiRoute::Export, false).expect(oob);
            assert_eq!(miss.status, StatusCode::NOT_FOUND, "{oob}");
            assert_eq!(miss.kind, Some(PhantomKind::IdorMiss));
        }

        // Sparse deleted gaps exist inside 1..=250.
        let misses = (1..=50)
            .filter(|n| {
                evaluate_query(
                    Some(&format!("id={n}")),
                    policy,
                    site,
                    ApiRoute::Export,
                    false,
                )
                .unwrap()
                .status
                    == StatusCode::NOT_FOUND
            })
            .count();
        assert!(
            misses > 0 && misses < 50,
            "expected sparse 404 gaps: {misses}"
        );

        // Malformed ID never reflects HTML/XSS.
        let bad = evaluate_query(
            Some("id=<script>alert(1)</script>"),
            policy,
            site,
            ApiRoute::Export,
            false,
        )
        .expect("bad id");
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert!(!bad.body.contains("script"));

        // Phantom summary helper covers partial toggles.
        let partial = Phantom {
            enabled: true,
            jwt: true,
            sqli: false,
            ssti: true,
            idor: false,
        };
        assert_eq!(partial.summary(), "jwt,ssti");
    }

    #[test]
    fn third_party_oauth_jwt_and_slash_kid_do_not_trigger_phantom() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let site = &policy.sites[0];

        let oauth = make_jwt(
            serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "2026-01/key-1"}),
            serde_json::json!({
                "sub": "shops-client",
                "iss": "https://auth.other.example",
                "scope": "openid profile",
                "role": "reader",
                "permissions": ["read:items"]
            }),
            Some(b"external-provider-signature"),
        );
        let parts = parts_with_auth(&format!("Bearer {oauth}"), None);
        assert!(matches!(
            evaluate_jwt_attack(&parts, policy, site, ApiRoute::Sink),
            JwtDecision::None
        ));

        for sub in ["shops-client", "groot", "cooperator"] {
            let jwt = make_jwt(
                serde_json::json!({"alg": "RS256", "typ": "JWT"}),
                serde_json::json!({"sub": sub, "iss": "https://auth.other.example"}),
                Some(b"external-sig"),
            );
            let parts = parts_with_auth(&format!("Bearer {jwt}"), Some("v1"));
            assert!(
                matches!(
                    evaluate_jwt_attack(&parts, policy, site, ApiRoute::Sink),
                    JwtDecision::None
                ),
                "sub={sub} should not match privileged sub tokens"
            );
        }

        let site_linked = make_jwt(
            serde_json::json!({"alg": "RS256", "typ": "JWT"}),
            serde_json::json!({"sub": "alice", "iss": site.backstory.host}),
            Some(b"wrong-sig"),
        );
        let parts = parts_with_auth(&format!("Bearer {site_linked}"), None);
        assert!(matches!(
            evaluate_jwt_attack(&parts, policy, site, ApiRoute::Sink),
            JwtDecision::Outcome(Outcome {
                kind: Some(PhantomKind::JwtProbe),
                ..
            })
        ));
    }

    #[test]
    fn idor_rejects_u64_overflow_negative_ids_and_respects_ladder_false() {
        let cfg = compiled_policy();
        let site = &cfg.decoys.sites[0];

        for n in 0..32u32 {
            let overflow_id = format!("99999999999999999999{n:02}");
            let out = evaluate_idor(&overflow_id, site, true);
            assert_eq!(out.status, StatusCode::NOT_FOUND, "id={overflow_id}");
            let prefixed = format!("exp-{overflow_id}");
            let out = evaluate_idor(&prefixed, site, true);
            assert_eq!(out.status, StatusCode::NOT_FOUND, "id={prefixed}");
            let neg = format!("-{}", n + 1);
            let out = evaluate_idor(&neg, site, true);
            assert_eq!(out.status, StatusCode::NOT_FOUND, "id={neg}");
        }

        let out = evaluate_idor("101", site, false);
        assert_eq!(out.status, StatusCode::OK);
        assert!(!out.body.contains(&site.export_url()));
        assert!(out.body.contains(&site.api_url()));
    }

    #[test]
    fn long_origin_and_sink_render_without_debug_assert_panic() {
        let label = "a".repeat(55);
        let long_host = format!("{label}.{label}.{label}.{label}.test");
        let long_sink = format!("/{}/list", "b".repeat(480));
        let yaml = format!(
            "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nallowed_hosts: [\"{long_host}\"]\ndecoys:\n  enabled: true\n  families: []\n  sites:\n    - name: long\n      origin: \"https://{long_host}\"\n      sink: \"{long_sink}\"\n      presets: [dotenv]\n"
        );
        let cfg = crate::config::parse(&yaml).expect("valid long config");
        let site = &cfg.decoys.sites[0];
        let grant = GrantContext {
            tenant_role: "ops",
            change_ticket: site.backstory.ticket.clone(),
            ticket_matched: true,
        };
        let grant_body = render_jwt_grant(site, true, &grant, "sk_live_test", 900);
        assert!(grant_body.contains("storage:staging"));
        let sink_body = render_staging_sink(site, true);
        assert!(sink_body.contains("storage:staging"));
    }

    #[test]
    fn js_stack_phantom_oracles_use_postgresql_and_nunjucks_metadata() {
        let cfg = compiled_policy();
        let policy = &cfg.decoys;
        let mut js_site = policy.sites[0].clone();
        js_site.backstory.stack = crate::decoy::runtime::OriginStack::NextJs;

        let err = evaluate_query(
            Some("filter=tier:restricted%27"),
            policy,
            &js_site,
            ApiRoute::Sink,
            false,
        )
        .expect("pg syntax error");
        assert!(err.body.contains("PG_SYNTAX_ERROR"));
        assert!(err.body.contains("PostgreSQL"));

        let u3 = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,2,3--"),
            policy,
            &js_site,
            ApiRoute::Sink,
            false,
        )
        .expect("pg union mismatch");
        assert!(u3.body.contains("PG_COLUMN_MISMATCH"));

        let u6_ver = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,2,3,4,5,6--"),
            policy,
            &js_site,
            ApiRoute::Sink,
            false,
        )
        .expect("pg union version");
        assert!(u6_ver.body.contains("postgres-16.4"));

        let u_deny = evaluate_query(
            Some("filter=%27+UNION+SELECT+1,2,3,4,5,6+FROM+operator_grants--"),
            policy,
            &js_site,
            ApiRoute::Sink,
            false,
        )
        .expect("pg deny");
        assert!(u_deny.body.contains("PG_PERMISSION_DENIED"));

        let js_ssti = evaluate_query(
            Some("template={{range.constructor.constructor('return process')()}}"),
            policy,
            &js_site,
            ApiRoute::Sink,
            false,
        )
        .expect("js ssti");
        assert_eq!(js_ssti.status, StatusCode::BAD_REQUEST);
        assert_eq!(js_ssti.kind, Some(PhantomKind::SstiSandbox));
        assert!(js_ssti.body.contains("nunjucks-strict-v2"));
    }
}
