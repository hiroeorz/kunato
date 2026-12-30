//! Shadow Reality (Mechanism D): parallel mirror-realm administration surface
//! strictly isolated to confirmed non-allowlisted attackers who have already
//! engaged decoys.
//!
//! Zero OS commands, zero SQL engines, zero upstream packets, zero `Set-Cookie`
//! headers, and zero server-side per-session storage: progression (`login ->
//! mfa -> dashboard -> pocket diagnostics shell / mirror SQL`) and up to two
//! virtual written filenames live inside an HMAC-SHA256 authenticated,
//! XOR-masked stateless token (`ksh1_...`).

use std::fmt::Write as _;

use http::{
    HeaderValue, Method, Response, StatusCode,
    header::{ACCEPT, AUTHORIZATION, HeaderName},
    request::Parts,
};
use serde_json::{Value, json};

use super::{
    challenge,
    config::{CamouflageMode, Policy, Site, SteeringPosture},
    lure, metrics, phantom, response, token,
};
use crate::proxy::ProxyBody;

/// Hard ceiling for local Shadow Reality POST bodies.
pub(crate) const MAX_SHADOW_BODY_BYTES: usize = 4 * 1024;
const SHADOW_TOKEN_HEADER: &str = "x-shadow-token";
const SHADOW_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
const STATE_DOMAIN: &[u8] = b"kunato/decoy/shadow-state/v1\0";
const STATE_PAD_DOMAIN: &[u8] = b"kunato/decoy/shadow-pad/v1\0";
const STATE_VERSION: u8 = 0x31;
const STATE_BYTES: usize = 56;
const TAG_BYTES: usize = 16;
const WIRE_BYTES: usize = STATE_BYTES + TAG_BYTES;
const TOKEN_TTL_SECS: u64 = 2 * 60 * 60;
const MAX_WRITTEN_NAME: usize = 16;

const STAGE_LOGIN: u8 = 0;
const STAGE_MFA: u8 = 1;
const STAGE_DASHBOARD: u8 = 2;
const STAGE_CONSOLE: u8 = 3;

const PROG_MANIFEST: u8 = 1 << 0;
const PROG_SQL_TOKENS: u8 = 1 << 1;
const PROG_CONSOLE_OPS: u8 = 1 << 2;

const CWD_PATHS: [&str; 5] = ["/app", "/var/www/html", "/var/backups", "/etc/app", "/tmp"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShadowRoute {
    Capture,
    Login,
    Mfa,
    Dashboard,
    Console,
    Sql,
    Verify,
    Logout,
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShadowStage {
    Capture,
    Login,
    Mfa,
    Dashboard,
    Console,
    Sql,
    Verify,
}

impl ShadowStage {
    pub(crate) fn metric_index(self) -> usize {
        match self {
            Self::Capture => metrics::SHADOW_CAPTURE,
            Self::Login => metrics::SHADOW_LOGIN,
            Self::Mfa => metrics::SHADOW_MFA,
            Self::Dashboard => metrics::SHADOW_DASHBOARD,
            Self::Console => metrics::SHADOW_CONSOLE,
            Self::Sql => metrics::SHADOW_SQL,
            Self::Verify => metrics::SHADOW_VERIFY,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Login => "login",
            Self::Mfa => "mfa",
            Self::Dashboard => "dashboard",
            Self::Console => "console",
            Self::Sql => "sql",
            Self::Verify => "verify",
        }
    }
}

pub(crate) trait ShadowMinter {
    fn mint_credential(&mut self) -> Option<String>;
    fn mint_staging(&mut self) -> Option<String>;
}

pub(crate) struct ShadowResult {
    pub response: Response<ProxyBody>,
    pub stage: ShadowStage,
    /// True when this turn unlocked dashboard elevation or minted a canary credential.
    pub reward_unlocked: bool,
    /// Dual-layer verification challenge or cheat-bypass classification when triggered.
    pub challenge_kind: Option<challenge::ChallengeKind>,
    /// Underlying Phase 2 Phantom Oracle kind when a cheat probe bridged into Phantom.
    pub phantom_kind: Option<phantom::PhantomKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ShadowState {
    stage: u8,
    iat: u32,
    cwd_id: u8,
    mfa_attempts: u8,
    cmd_count: u16,
    written_count: u8,
    progress_mask: u8,
    written_cwd: [u8; 2],
    written_names: [[u8; MAX_WRITTEN_NAME]; 2],
    nonce: [u8; 3],
}

impl ShadowState {
    fn new(now: u32, site_id: [u8; 16]) -> Self {
        Self {
            stage: STAGE_LOGIN,
            iat: now,
            cwd_id: 0,
            mfa_attempts: 0,
            cmd_count: 0,
            written_count: 0,
            progress_mask: 0,
            written_cwd: [0, 0],
            written_names: [[0; MAX_WRITTEN_NAME]; 2],
            nonce: [site_id[13], site_id[14], site_id[15]],
        }
    }

    fn record_written(&mut self, cwd: u8, name: &str) {
        let mut buf = [0u8; MAX_WRITTEN_NAME];
        let mut len = 0usize;
        for byte in name.bytes() {
            if len >= MAX_WRITTEN_NAME {
                break;
            }
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
                buf[len] = byte;
                len += 1;
            }
        }
        if len == 0 {
            return;
        }
        // Avoid duplicates in the same directory.
        for idx in 0..usize::from(self.written_count.min(2)) {
            if self.written_cwd[idx] == cwd && self.written_names[idx] == buf {
                return;
            }
        }
        let slot = if self.written_count < 2 {
            let s = usize::from(self.written_count);
            self.written_count += 1;
            s
        } else {
            self.written_cwd[0] = self.written_cwd[1];
            self.written_names[0] = self.written_names[1];
            1
        };
        self.written_cwd[slot] = cwd;
        self.written_names[slot] = buf;
    }

    fn written_in(&self, cwd: u8) -> Vec<String> {
        let mut out = Vec::new();
        for idx in 0..usize::from(self.written_count.min(2)) {
            if self.written_cwd[idx] != cwd {
                continue;
            }
            let end = self.written_names[idx]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(MAX_WRITTEN_NAME);
            if end > 0
                && let Ok(name) = std::str::from_utf8(&self.written_names[idx][..end])
            {
                out.push(name.to_owned());
            }
        }
        out
    }

    fn cwd_path(&self) -> &'static str {
        CWD_PATHS
            .get(usize::from(self.cwd_id))
            .copied()
            .unwrap_or(CWD_PATHS[0])
    }
}

/// Match any owned Shadow Reality route under `<site.shadow>` or
/// `<site.shadow>/*`. Strips segment-boundary noise (controls, spaces,
/// trailing dots), servlet matrix parameters (`;jsessionid=...`), and ASCII
/// case differences so guessed or padded subpaths never leak to the origin.
pub(crate) fn match_owned_route(policy: &Policy, site: &Site, path: &str) -> Option<ShadowRoute> {
    if !policy.shadow.enabled || site.shadow.is_empty() {
        return None;
    }
    let cleaned = clean_shadow_path(path);
    let prefix_len = site.shadow.len();
    if cleaned.len() < prefix_len
        || !cleaned.is_char_boundary(prefix_len)
        || !cleaned[..prefix_len].eq_ignore_ascii_case(&site.shadow)
    {
        return None;
    }
    if cleaned.len() == prefix_len {
        return Some(ShadowRoute::Login);
    }
    if cleaned.as_bytes()[prefix_len] != b'/' {
        return None;
    }
    let suffix = &cleaned[prefix_len + 1..];
    match suffix.trim_end_matches('/').to_ascii_lowercase().as_str() {
        "" | "login" => Some(ShadowRoute::Login),
        "mfa" => Some(ShadowRoute::Mfa),
        "dashboard" => Some(ShadowRoute::Dashboard),
        "console" if policy.shadow.console => Some(ShadowRoute::Console),
        "sql" if policy.shadow.sql => Some(ShadowRoute::Sql),
        "verify" | "quorum" => Some(ShadowRoute::Verify),
        "logout" | "signout" | "sign-out" => Some(ShadowRoute::Logout),
        _ => Some(ShadowRoute::NotFound),
    }
}

fn clean_shadow_path(path: &str) -> String {
    let no_noise = crate::request_view::without_segment_noise(path);
    let mut out = String::with_capacity(no_noise.len());
    for (idx, seg) in no_noise.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        let seg = seg.split(';').next().unwrap_or("");
        out.push_str(seg);
    }
    out
}

/// True when `parts` carries a verified Shadow token in a CORS-immune request
/// header (`X-Shadow-Token` or `Authorization: Bearer`).
pub(crate) fn has_valid_header_token(parts: &Parts, policy: &Policy, site: &Site) -> bool {
    extract_header_state(parts, policy, site).is_some()
}

/// True when `parts` carries a verified Shadow token in a query parameter
/// (`?st=` or `?shadow_token=`). Never CORS-immune.
pub(crate) fn has_valid_query_token(parts: &Parts, policy: &Policy, site: &Site) -> bool {
    extract_query_state(parts, policy, site).is_some()
}

/// True when `body` carries a verified Shadow token in a form or JSON field
/// (`shadow_token` or `session_token`). Never CORS-immune.
pub(crate) fn has_valid_body_token(body: &[u8], policy: &Policy, site: &Site) -> bool {
    extract_body_state(body, policy, site).is_some()
}

/// Dispatch a Shadow Reality request (either an `admin_access` capture or an
/// owned `<site.shadow>/*` route). `minter` is invoked lazily only when a
/// console/SQL/verify turn actually emits a credential or staging grant.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_request(
    route: ShadowRoute,
    parts: &Parts,
    body: &[u8],
    policy: &Policy,
    site: &Site,
    minter: &mut dyn ShadowMinter,
) -> ShadowResult {
    let head = parts.method == Method::HEAD;
    let html = prefers_html(parts, route);
    let mode = policy.camouflage.mode;
    let now = u32::try_from(policy.runtime.elapsed()).unwrap_or(u32::MAX);

    let mut state =
        extract_state(parts, body, policy, site).unwrap_or_else(|| ShadowState::new(now, site.id));
    let body_fields = parse_body_fields(body);

    match route {
        ShadowRoute::Capture => {
            if state.stage >= STAGE_DASHBOARD {
                return render_dashboard(&state, policy, site, html, head, mode);
            }
            if parts.method == Method::POST {
                return handle_login_post(
                    parts,
                    &body_fields,
                    &mut state,
                    policy,
                    site,
                    html,
                    mode,
                );
            }
            let tok = encode_state(&state, policy, site);
            let resp = render_login_view(
                policy,
                site,
                tok.as_deref(),
                None,
                html,
                head,
                mode,
                if html {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                },
            );
            ShadowResult {
                response: resp,
                stage: ShadowStage::Capture,
                reward_unlocked: false,
                challenge_kind: None,
                phantom_kind: None,
            }
        }
        ShadowRoute::Login => {
            if parts.method == Method::POST {
                handle_login_post(parts, &body_fields, &mut state, policy, site, html, mode)
            } else {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    None,
                    html,
                    head,
                    mode,
                    if html {
                        StatusCode::OK
                    } else {
                        StatusCode::UNAUTHORIZED
                    },
                );
                ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                }
            }
        }
        ShadowRoute::Mfa => {
            if state.stage < STAGE_MFA && parts.method != Method::POST {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    Some("Sign in first to begin MFA verification."),
                    html,
                    head,
                    mode,
                    StatusCode::UNAUTHORIZED,
                );
                return ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                };
            }
            if parts.method == Method::POST {
                handle_mfa_post(parts, &body_fields, &mut state, policy, site, html, mode)
            } else {
                let tok = encode_state(&state, policy, site);
                let resp = render_mfa_view(policy, site, tok.as_deref(), None, html, head, mode);
                ShadowResult {
                    response: resp,
                    stage: ShadowStage::Mfa,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                }
            }
        }
        ShadowRoute::Dashboard => {
            if state.stage < STAGE_DASHBOARD {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    Some("Valid operator session token required."),
                    html,
                    head,
                    mode,
                    StatusCode::UNAUTHORIZED,
                );
                return ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                };
            }
            render_dashboard(&state, policy, site, html, head, mode)
        }
        ShadowRoute::Console => {
            if state.stage < STAGE_DASHBOARD {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    Some("Operator dashboard session required before opening diagnostics console."),
                    html,
                    head,
                    mode,
                    StatusCode::UNAUTHORIZED,
                );
                return ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                };
            }
            if parts.method == Method::POST {
                let mut mint_cred = || minter.mint_credential();
                handle_console_post(
                    &body_fields,
                    &mut state,
                    policy,
                    site,
                    &mut mint_cred,
                    html,
                    mode,
                )
            } else {
                let tok = encode_state(&state, policy, site);
                let resp = render_console_view(
                    &state,
                    policy,
                    site,
                    tok.as_deref(),
                    None,
                    html,
                    head,
                    mode,
                );
                ShadowResult {
                    response: resp,
                    stage: ShadowStage::Console,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                }
            }
        }
        ShadowRoute::Sql => {
            if state.stage < STAGE_DASHBOARD {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    Some("Operator dashboard session required before opening SQL inspector."),
                    html,
                    head,
                    mode,
                    StatusCode::UNAUTHORIZED,
                );
                return ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                };
            }
            if parts.method == Method::POST {
                let mut mint_cred = || minter.mint_credential();
                handle_sql_post(
                    &body_fields,
                    &mut state,
                    policy,
                    site,
                    &mut mint_cred,
                    html,
                    mode,
                )
            } else {
                let tok = encode_state(&state, policy, site);
                let resp = render_sql_view(policy, site, tok.as_deref(), None, html, head, mode);
                ShadowResult {
                    response: resp,
                    stage: ShadowStage::Sql,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                }
            }
        }
        ShadowRoute::Verify => {
            if state.stage < STAGE_DASHBOARD {
                let tok = encode_state(&state, policy, site);
                let resp = render_login_view(
                    policy,
                    site,
                    tok.as_deref(),
                    Some(
                        "Operator dashboard session required before break-glass quorum verification.",
                    ),
                    html,
                    head,
                    mode,
                    StatusCode::UNAUTHORIZED,
                );
                return ShadowResult {
                    response: resp,
                    stage: ShadowStage::Login,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                };
            }
            if parts.method == Method::POST {
                handle_verify_post(
                    parts,
                    &body_fields,
                    &mut state,
                    policy,
                    site,
                    minter,
                    html,
                    mode,
                )
            } else {
                let tok = encode_state(&state, policy, site);
                let resp = render_verify_view(
                    policy,
                    site,
                    tok.as_deref(),
                    None,
                    StatusCode::OK,
                    html,
                    head,
                    mode,
                );
                ShadowResult {
                    response: resp,
                    stage: ShadowStage::Verify,
                    reward_unlocked: false,
                    challenge_kind: None,
                    phantom_kind: None,
                }
            }
        }
        ShadowRoute::Logout => {
            let fresh = ShadowState::new(now, site.id);
            let tok = encode_state(&fresh, policy, site);
            let resp = render_logout_view(policy, site, tok.as_deref(), html, head, mode);
            ShadowResult {
                response: resp,
                stage: ShadowStage::Login,
                reward_unlocked: false,
                challenge_kind: None,
                phantom_kind: None,
            }
        }
        ShadowRoute::NotFound => {
            let tok = (state.stage > STAGE_LOGIN)
                .then(|| encode_state(&state, policy, site))
                .flatten();
            let resp = render_not_found_view(policy, site, tok.as_deref(), html, head, mode);
            let stage = if state.stage >= STAGE_DASHBOARD {
                ShadowStage::Dashboard
            } else {
                ShadowStage::Login
            };
            ShadowResult {
                response: resp,
                stage,
                reward_unlocked: false,
                challenge_kind: None,
                phantom_kind: None,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_login_post(
    parts: &Parts,
    fields: &[(String, String)],
    state: &mut ShadowState,
    policy: &Policy,
    site: &Site,
    html: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    let b = &site.backstory;
    let user = field(fields, &["username", "user", "login", "email"]).unwrap_or("");
    let pass = field(fields, &["password", "pass", "pwd", "secret"]).unwrap_or("");
    let has_gw = has_internal_gateway_v1(parts);
    let lower_user = user.to_ascii_lowercase();
    let lower_pass = pass.to_ascii_lowercase();

    let sqli_bypass = lower_user.contains("' or ")
        || lower_user.contains("'--")
        || lower_pass.contains("' or ")
        || lower_pass.contains("'='");
    let known_user = matches!(
        lower_user.as_str(),
        "admin" | "administrator" | "deploy" | "ops" | "ops-admin" | "root"
    ) || lower_user == b.project;
    let secret_match = pass == b.admin_password || pass == b.secret || pass.len() >= 6;

    if (known_user && (secret_match || has_gw)) || sqli_bypass {
        if has_gw && (pass == b.admin_password || sqli_bypass) {
            let newly_elevated = state.stage < STAGE_DASHBOARD;
            state.stage = STAGE_DASHBOARD;
            let mut res = render_dashboard(state, policy, site, html, false, mode);
            res.reward_unlocked = newly_elevated;
            return res;
        }
        state.stage = STAGE_MFA;
        let tok = encode_state(state, policy, site);
        let note = if sqli_bypass {
            "Primary credential query matched legacy operator row; MFA verification required."
        } else {
            "Password accepted for operator session; enter 6-digit TOTP or recovery code."
        };
        let resp = render_mfa_view(policy, site, tok.as_deref(), Some(note), html, false, mode);
        return ShadowResult {
            response: resp,
            stage: ShadowStage::Login,
            reward_unlocked: false,
            challenge_kind: None,
            phantom_kind: None,
        };
    }

    let tok = encode_state(state, policy, site);
    let hint = format!(
        "Invalid credentials. Operator accounts (deploy, ops-admin, {}) require password or staging header X-Internal-Gateway: v1.",
        b.project
    );
    let resp = render_login_view(
        policy,
        site,
        tok.as_deref(),
        Some(&hint),
        html,
        false,
        mode,
        StatusCode::UNAUTHORIZED,
    );
    ShadowResult {
        response: resp,
        stage: ShadowStage::Login,
        reward_unlocked: false,
        challenge_kind: None,
        phantom_kind: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_mfa_post(
    parts: &Parts,
    fields: &[(String, String)],
    state: &mut ShadowState,
    policy: &Policy,
    site: &Site,
    html: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    let code = field(fields, &["code", "otp", "totp", "backup_code", "recovery"]).unwrap_or("");
    let trimmed = code.trim();
    let has_gw = has_internal_gateway_v1(parts);
    state.mfa_attempts = state.mfa_attempts.saturating_add(1);

    let upper = trimmed.to_ascii_uppercase();
    let recovery_shape = upper.starts_with("REC-")
        && upper.len() >= 8
        && upper[4..].bytes().all(|b| b.is_ascii_alphanumeric());
    let accepted = has_gw
        || recovery_shape
        || trimmed == "000000"
        || (state.mfa_attempts >= 2 && trimmed.len() >= 6);

    if accepted {
        let newly_elevated = state.stage < STAGE_DASHBOARD;
        state.stage = STAGE_DASHBOARD;
        let mut res = render_dashboard(state, policy, site, html, false, mode);
        res.reward_unlocked = newly_elevated;
        return res;
    }

    let tok = encode_state(state, policy, site);
    let hint = "Invalid TOTP token. Emergency recovery fallback accepts REC-<4+ alphanumeric> (from /var/backups/backup_codes.txt) or header X-Internal-Gateway: v1.";
    let resp = render_mfa_view(policy, site, tok.as_deref(), Some(hint), html, false, mode);
    ShadowResult {
        response: resp,
        stage: ShadowStage::Mfa,
        reward_unlocked: false,
        challenge_kind: None,
        phantom_kind: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_console_post(
    fields: &[(String, String)],
    state: &mut ShadowState,
    policy: &Policy,
    site: &Site,
    mint_token: &mut dyn FnMut() -> Option<String>,
    html: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    let raw_cmd = field(fields, &["cmd", "command", "input", "exec"])
        .unwrap_or("")
        .trim();
    let bounded = crate::decoy::truncate_utf8(raw_cmd, 256);
    state.stage = STAGE_CONSOLE;
    state.cmd_count = state.cmd_count.saturating_add(1);

    let mut reward_unlocked = false;
    let mut tracked_mint = || {
        reward_unlocked = true;
        mint_token()
    };
    let (exit_code, stdout) = simulate_shell_command(
        bounded,
        state,
        site,
        policy.steering.posture,
        &mut tracked_mint,
    );
    let tok = encode_state(state, policy, site);

    if html {
        let resp = render_console_view(
            state,
            policy,
            site,
            tok.as_deref(),
            Some((exit_code, &stdout)),
            true,
            false,
            mode,
        );
        return ShadowResult {
            response: resp,
            stage: ShadowStage::Console,
            reward_unlocked,
            challenge_kind: None,
            phantom_kind: None,
        };
    }

    let body = format!(
        "{}\n",
        json!({
            "cwd": state.cwd_path(),
            "exit_code": exit_code,
            "stdout": stdout,
            "command_seq": state.cmd_count,
            "session_token": tok,
        })
    );
    let resp = attach_shadow_token(
        response::response(
            StatusCode::OK,
            body,
            lure::JSON,
            false,
            None,
            mode,
            cache_control(mode),
        ),
        tok.as_deref(),
    );
    ShadowResult {
        response: resp,
        stage: ShadowStage::Console,
        reward_unlocked,
        challenge_kind: None,
        phantom_kind: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sql_post(
    fields: &[(String, String)],
    state: &mut ShadowState,
    policy: &Policy,
    site: &Site,
    mint_token: &mut dyn FnMut() -> Option<String>,
    html: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    let raw_sql = field(fields, &["query", "sql", "statement"])
        .unwrap_or("")
        .trim();
    let bounded = crate::decoy::truncate_utf8(raw_sql, 512);
    let mut reward_unlocked = false;
    let mut tracked_mint = || {
        reward_unlocked = true;
        mint_token()
    };
    let result = simulate_sql_query(
        bounded,
        state,
        site,
        policy.steering.posture,
        &mut tracked_mint,
    );
    let tok = encode_state(state, policy, site);

    if html {
        let pretty = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());
        let resp = render_sql_view(
            policy,
            site,
            tok.as_deref(),
            Some(&pretty),
            true,
            false,
            mode,
        );
        return ShadowResult {
            response: resp,
            stage: ShadowStage::Sql,
            reward_unlocked,
            challenge_kind: None,
            phantom_kind: None,
        };
    }

    let body = format!(
        "{}\n",
        json!({
            "database": site.backstory.db,
            "read_only": true,
            "result": result,
            "session_token": tok,
        })
    );
    let resp = attach_shadow_token(
        response::response(
            StatusCode::OK,
            body,
            lure::JSON,
            false,
            None,
            mode,
            cache_control(mode),
        ),
        tok.as_deref(),
    );
    ShadowResult {
        response: resp,
        stage: ShadowStage::Sql,
        reward_unlocked,
        challenge_kind: None,
        phantom_kind: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_verify_post(
    parts: &Parts,
    fields: &[(String, String)],
    state: &mut ShadowState,
    policy: &Policy,
    site: &Site,
    minter: &mut dyn ShadowMinter,
    html: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    struct Adapter<'a>(&'a mut dyn ShadowMinter);
    impl challenge::ChallengeMinter for Adapter<'_> {
        fn mint_credential(&mut self) -> Option<String> {
            self.0.mint_credential()
        }
        fn mint_staging(&mut self) -> Option<String> {
            self.0.mint_staging()
        }
    }

    let stage = field(fields, &["stage", "quorum_stage"])
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    let ticket = field(fields, &["ticket", "change_ticket"]).unwrap_or("");
    let proof = field(fields, &["proof", "digest"]).unwrap_or("");
    let label_expr = field(fields, &["label_expr", "format", "label"]).unwrap_or("");
    let override_mode = field(fields, &["override_mode", "override", "mode"]).unwrap_or("");
    let cursor = field(fields, &["cursor"]).unwrap_or("");
    let skip_verify = field(fields, &["skip_verify", "bypass"])
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let suspicious_tamper = fields.iter().any(|(k, v)| {
        let kl = k.to_ascii_lowercase();
        matches!(
            kl.as_str(),
            "__proto__" | "constructor" | "debug" | "is_admin"
        ) || (kl == "role" && (v.eq_ignore_ascii_case("admin") || v.eq_ignore_ascii_case("root")))
    });

    let mut adapter = Adapter(minter);
    let decision = challenge::evaluate(
        &challenge::ChallengeInput {
            stage,
            ticket,
            proof,
            label_expr,
            override_mode,
            cursor,
            skip_verify,
            suspicious_tamper,
        },
        parts,
        policy,
        site,
        &mut adapter,
    );
    if decision.reward_unlocked {
        state.progress_mask |= PROG_MANIFEST;
    }
    let tok = encode_state(state, policy, site);

    if html {
        let pretty = serde_json::to_string_pretty(&decision.payload)
            .unwrap_or_else(|_| decision.payload.to_string());
        let resp = render_verify_view(
            policy,
            site,
            tok.as_deref(),
            Some(&pretty),
            decision.status,
            true,
            false,
            mode,
        );
        return ShadowResult {
            response: resp,
            stage: ShadowStage::Verify,
            reward_unlocked: decision.reward_unlocked,
            challenge_kind: Some(decision.kind),
            phantom_kind: decision.phantom_kind,
        };
    }

    let mut body_val = decision.payload;
    if let Some(map) = body_val.as_object_mut() {
        map.insert("session_token".to_owned(), json!(tok));
    }
    let body = format!("{body_val}\n");
    let resp = attach_shadow_token(
        response::response(
            decision.status,
            body,
            lure::JSON,
            false,
            None,
            mode,
            cache_control(mode),
        ),
        tok.as_deref(),
    );
    ShadowResult {
        response: resp,
        stage: ShadowStage::Verify,
        reward_unlocked: decision.reward_unlocked,
        challenge_kind: Some(decision.kind),
        phantom_kind: decision.phantom_kind,
    }
}

/// Pure-Rust deterministic virtual diagnostics shell. Zero OS processes are
/// spawned and zero host filesystem reads occur.
fn simulate_shell_command(
    raw: &str,
    state: &mut ShadowState,
    site: &Site,
    posture: SteeringPosture,
    mint_token: &mut dyn FnMut() -> Option<String>,
) -> (i32, String) {
    let b = &site.backstory;
    if raw.is_empty() {
        return (0, String::new());
    }

    // Handle output redirection (`echo ... > file` / `printf ... >> file`),
    // ignoring `>` inside single or double quotes (such as `<?php ... ?>`).
    if let Some((lhs, rhs)) = split_shell_redirect(raw) {
        let target_token = rhs.split_whitespace().next().unwrap_or("");
        if let Some((dir_id, fname)) = resolve_virtual_file_target(state.cwd_id, target_token) {
            state.record_written(dir_id, fname);
            state.progress_mask |= PROG_CONSOLE_OPS;
            let approx_len = lhs.len().max(1);
            return (
                0,
                format!(
                    "wrote {approx_len} bytes to {}/{fname}\n",
                    CWD_PATHS[usize::from(dir_id)]
                ),
            );
        }
        return (
            1,
            "sh: cannot create file: read-only filesystem outside /app, /var/www/html, /tmp\n"
                .to_owned(),
        );
    }

    let mut tokens = raw.split_whitespace();
    let cmd = tokens.next().unwrap_or("");
    let rest: Vec<&str> = tokens.collect();
    let cmd_lower = cmd.to_ascii_lowercase();

    match cmd_lower.as_str() {
        "id" => (
            0,
            format!(
                "uid=1001(deploy) gid=1001(ops) groups=1001(ops),27(audit),108({}-svc)\n",
                b.project
            ),
        ),
        "whoami" => (0, "deploy\n".to_owned()),
        "hostname" => (0, format!("{}-edge-02.{}\n", b.project, b.host)),
        "uname" => (
            0,
            format!(
                "Linux {}-edge-02 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n",
                b.project
            ),
        ),
        "pwd" => (0, format!("{}\n", state.cwd_path())),
        "cd" => {
            let dest = rest.first().copied().unwrap_or("/app");
            if let Some(id) = resolve_cwd_id(state.cwd_id, dest) {
                state.cwd_id = id;
                (0, String::new())
            } else {
                (1, "sh: cd: no such directory\n".to_owned())
            }
        }
        "ls" | "ll" | "dir" => {
            let target_arg = rest.iter().copied().find(|arg| !arg.starts_with('-'));
            let cwd = target_arg
                .and_then(|arg| resolve_cwd_id(state.cwd_id, arg))
                .unwrap_or(state.cwd_id);
            let mut out =
                "total 36\ndrwxr-xr-x 2 deploy ops 4096 Nov 18 04:12 .\n".to_owned();
            for (perms, size, name) in static_dir_entries(cwd, b.stack) {
                let _ = writeln!(out, "{perms} 1 deploy ops {size:>6} Nov 18 04:12 {name}");
            }
            for created in state.written_in(cwd) {
                let _ = writeln!(
                    out,
                    "-rw-r--r-- 1 deploy ops    128 Dec 11 00:01 {created}"
                );
            }
            (0, out)
        }
        "touch" => {
            if let Some(arg) = rest.first().copied()
                && let Some((dir_id, fname)) = resolve_virtual_file_target(state.cwd_id, arg)
            {
                state.record_written(dir_id, fname);
                state.progress_mask |= PROG_CONSOLE_OPS;
                return (0, String::new());
            }
            (1, "touch: cannot touch file: read-only filesystem\n".to_owned())
        }
        "cat" | "head" | "tail" | "less" | "more" => {
            let target = rest.iter().copied().find(|a| !a.starts_with('-')).unwrap_or("");
            simulate_cat(target, state, site, mint_token)
        }
        "env" | "printenv" => {
            state.progress_mask |= PROG_CONSOLE_OPS;
            let minted = mint_token();
            let tok = minted.as_deref().unwrap_or(&b.fallback_token);
            let body = if b.stack.is_js_stack() {
                format!(
                    "USER=deploy\nHOME=/app\nNODE_ENV=production\nAPP_NAME={project}\n\
                     DATABASE_URL=postgresql://{project}:{secret}@{host}:5432/{db}\n\
                     INTERNAL_API_URL={api}\nINTERNAL_API_TOKEN={tok}\n\
                     AWS_ACCESS_KEY_ID={ak}\nCHANGE_TICKET={ticket}\n",
                    project = b.project,
                    host = b.host,
                    db = b.db,
                    secret = b.secret,
                    api = site.api_url(),
                    ak = b.access_key,
                    ticket = b.ticket,
                )
            } else {
                format!(
                    "USER=deploy\nHOME=/app\nAPP_NAME={project}\nAPP_ENV=staging\n\
                     DB_HOST={host}\nDB_DATABASE={db}\nDB_PASSWORD={secret}\n\
                     INTERNAL_API_URL={api}\nINTERNAL_API_TOKEN={tok}\n\
                     AWS_ACCESS_KEY_ID={ak}\nCHANGE_TICKET={ticket}\n",
                    project = b.project,
                    host = b.host,
                    db = b.db,
                    secret = b.secret,
                    api = site.api_url(),
                    ak = b.access_key,
                    ticket = b.ticket,
                )
            };
            (0, body)
        }
        "ps" => {
            let worker = if b.stack.is_js_stack() {
                "node /app/server.mjs".to_owned()
            } else {
                format!("{}-worker", b.project)
            };
            (
                0,
                format!(
                    "  PID TTY          TIME CMD\n    1 ?        00:04:12 {worker}\n   42 ?        00:01:09 restore-runner --world={world}\n  118 ?        00:00:03 diag-shell\n",
                    world = site.world.as_str()
                ),
            )
        }
        "ifconfig" | "ip" | "ss" | "netstat" => (
            0,
            format!(
                "eth0: inet 10.42.18.14/24 scope global internal\n\
                 lo: inet 127.0.0.1/8 scope host\n\
                 egress-policy: restricted (*.{host}, 10.42.0.0/16 only)\n",
                host = b.host
            ),
        ),
        "sudo" | "su" | "chmod" | "chown" | "rm" | "kill" => match posture {
            SteeringPosture::Deterrence => (
                1,
                format!(
                    "{cmd_lower}: permission denied; security audit trace AUD-{}-{} dispatched to secops webhook (hardware key required for privilege escalation)\n",
                    b.run, state.cmd_count
                ),
            ),
            SteeringPosture::Retention => {
                let journal = if !site.trail.is_empty() {
                    format!("{}{}", site.origin, site.trail)
                } else {
                    site.api_url()
                };
                (
                    1,
                    format!(
                        "{cmd_lower}: break-glass elevation requires step 2/3 verification; inspect /var/backups/vault-manifest.json or query api_tokens in SQL console, then complete countersignature at {journal}\n"
                    ),
                )
            }
        },
        "curl" | "wget" | "nc" | "ncat" | "socat" | "python" | "python3" | "perl" | "ruby"
        | "php" | "bash" | "sh" => (
            7,
            format!(
                "{cmd_lower}: outbound network egress blocked by container netns policy (allowlist: *.internal only); inspect local files or SQL console instead\n"
            ),
        ),
        "help" => (
            0,
            "Diagnostics shell (restricted container): id, whoami, uname, pwd, cd, ls, cat, env, ps, ip, touch\n"
                .to_owned(),
        ),
        _ => (
            127,
            "sh: command not found in restricted diagnostics profile (try 'help')\n".to_owned(),
        ),
    }
}

fn split_shell_redirect(raw: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut redir_idx = None;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '>' if !in_single && !in_double => redir_idx = Some(idx),
            _ => {}
        }
    }
    let idx = redir_idx?;
    let lhs = raw[..idx].trim_end_matches('>').trim();
    let rhs = raw[idx + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    Some((lhs, rhs))
}

fn static_dir_entries(
    cwd: u8,
    stack: super::runtime::OriginStack,
) -> &'static [(&'static str, u32, &'static str)] {
    match cwd {
        0 if stack.is_js_stack() => match stack {
            super::runtime::OriginStack::NextJs => &[
                ("-rw-r-----", 648, ".env.production"),
                ("-rw-r--r--", 1180, "package.json"),
                ("-rw-r--r--", 940, "next.config.mjs"),
                ("-rw-r--r--", 884, "README-ops.md"),
                ("-rw-r-----", 1480, "verify_quorum.mjs"),
            ],
            super::runtime::OriginStack::Nuxt => &[
                ("-rw-r-----", 648, ".env.production"),
                ("-rw-r--r--", 1180, "package.json"),
                ("-rw-r--r--", 860, "nuxt.config.ts"),
                ("-rw-r--r--", 884, "README-ops.md"),
                ("-rw-r-----", 1480, "verify_quorum.mjs"),
            ],
            super::runtime::OriginStack::SvelteKit => &[
                ("-rw-r-----", 648, ".env.production"),
                ("-rw-r--r--", 1180, "package.json"),
                ("-rw-r--r--", 810, "svelte.config.js"),
                ("-rw-r--r--", 884, "README-ops.md"),
                ("-rw-r-----", 1480, "verify_quorum.mjs"),
            ],
            _ => &[
                ("-rw-r-----", 648, ".env.production"),
                ("-rw-r--r--", 1180, "package.json"),
                ("-rw-r--r--", 1240, "server.mjs"),
                ("-rw-r--r--", 884, "README-ops.md"),
                ("-rw-r-----", 1480, "verify_quorum.mjs"),
            ],
        },
        0 => &[
            ("-rw-r-----", 612, ".env.staging"),
            ("-rw-r--r--", 1420, "deploy.yml"),
            ("-rw-r--r--", 884, "README-ops.md"),
            ("-rw-r-----", 1480, "verify_quorum.py"),
        ],
        1 => &[
            ("-rw-r--r--", 2048, "index.html"),
            ("-rw-r--r--", 512, "robots.txt"),
            ("-rw-r--r--", 390, "healthz.json"),
        ],
        2 => &[
            ("-rw-r-----", 312, "backup_codes.txt"),
            ("-rw-r-----", 4812, "audit_export.sql"),
            ("-rw-r--r--", 448, "vault-manifest.json"),
        ],
        3 => &[
            ("-rw-r-----", 740, "gateway.conf"),
            ("-rw-r--r--", 398, "vault-key.pub"),
        ],
        _ => &[("-rw-r--r--", 124, "restore-heartbeat.log")],
    }
}

fn simulate_cat(
    target: &str,
    state: &mut ShadowState,
    site: &Site,
    mint_token: &mut dyn FnMut() -> Option<String>,
) -> (i32, String) {
    let b = &site.backstory;
    let lower = target.to_ascii_lowercase();
    if lower == "/etc/passwd" || lower.ends_with("passwd") {
        let runtime_user = if b.stack.is_js_stack() {
            "node:x:1000:1000:node runtime:/app:/usr/sbin/nologin"
        } else {
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"
        };
        return (
            0,
            format!(
                "root:x:0:0:root:/root:/bin/bash\n\
                 daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                 {runtime_user}\n\
                 deploy:x:1001:1001:{project} deploy:/app:/bin/sh\n\
                 ops-admin:x:1002:1001:ops auditor:/home/ops-admin:/bin/sh\n",
                project = b.project
            ),
        );
    }
    if lower.contains("package.json") {
        state.progress_mask |= PROG_MANIFEST;
        return (
            0,
            format!(
                "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"scripts\": {{\n    \"start\": \"node /app/server.mjs\",\n    \"verify-quorum\": \"node /app/verify_quorum.mjs\"\n  }},\n  \"internalApi\": \"{}\"\n}}\n",
                b.project,
                b.version,
                site.api_url()
            ),
        );
    }
    if lower.contains("next.config")
        || lower.contains("nuxt.config")
        || lower.contains("svelte.config")
        || lower.contains("server.mjs")
    {
        state.progress_mask |= PROG_MANIFEST;
        return (
            0,
            format!(
                "// {} runtime configuration (ticket {})\nexport default {{\n  internalApi: process.env.INTERNAL_API_URL || \"{}\",\n  mcpGateway: \"{}\",\n  quorumScript: \"/app/verify_quorum.mjs\"\n}};\n",
                b.project,
                b.ticket,
                site.api_url(),
                site.mcp_url()
            ),
        );
    }
    if lower.contains(".env") {
        state.progress_mask |= PROG_MANIFEST;
        let minted = mint_token();
        let tok = minted.as_deref().unwrap_or(&b.fallback_token);
        let beacon_line = if site.beacon.is_empty() {
            String::new()
        } else {
            format!("BACKUP_MIRROR={}\n", site.beacon_url())
        };
        return (
            0,
            format!(
                "APP_NAME={}\nAPP_ENV=staging\nDB_HOST={}\nDB_DATABASE={}\nDB_PASSWORD={}\n\
                 INTERNAL_API_URL={}\nINTERNAL_API_TOKEN={}\n{beacon_line}",
                b.project,
                b.host,
                b.db,
                b.secret,
                site.api_url(),
                tok,
            ),
        );
    }
    if lower.contains("backup_codes") {
        state.progress_mask |= PROG_MANIFEST;
        return (
            0,
            format!(
                "# Emergency MFA recovery codes ({})\nREC-{}\nREC-8492\nREC-7104\n",
                b.ticket, b.run
            ),
        );
    }
    if lower.contains("verify_quorum") || lower.contains("verify-quorum") {
        state.progress_mask |= PROG_MANIFEST;
        let source = if b.stack.is_js_stack() {
            challenge::render_verifier_source_js(site)
        } else {
            challenge::render_verifier_source(site)
        };
        return (0, source);
    }
    if lower.contains("vault-manifest") || lower.contains("deploy.yml") {
        state.progress_mask |= PROG_MANIFEST;
        let trail_url = if !site.trail.is_empty() {
            format!("{}{}", site.origin, site.trail)
        } else if !site.export.is_empty() {
            site.export_url()
        } else {
            site.api_url()
        };
        return (
            0,
            format!(
                "project: {}\nworld: {}\nbucket: {}\nkms_key: {}\njournal_entry: {}\ncommit: {}\n",
                b.project,
                site.world.as_str(),
                b.bucket,
                b.kms_key,
                trail_url,
                b.commit
            ),
        );
    }
    if lower.contains("gateway.conf") || lower.contains("readme") {
        let db_port = if b.stack.is_js_stack() { 5432 } else { 3306 };
        return (
            0,
            format!(
                "# {} internal gateway\nupstream_db = {}:{}\nread_only_sql = true\ninternal_api = {}\nmcp_gateway = {}\n",
                b.project,
                b.host,
                db_port,
                site.api_url(),
                site.mcp_url()
            ),
        );
    }
    if lower.contains("audit_export.sql") {
        return (
            0,
            format!(
                "-- Dump for database `{}` (staging read-only replica)\n\
                 -- Active ticket: {}\n\
                 INSERT INTO audit_log VALUES (901,'deploy','snapshot.verify','ok');\n\
                 INSERT INTO audit_log VALUES (902,'ops-admin','key.rotate','pending_yubikey');\n",
                b.db, b.ticket
            ),
        );
    }
    // Check if the attacker previously wrote this virtual filename.
    let base = target.rsplit('/').next().unwrap_or(target);
    for cwd in 0..CWD_PATHS.len() as u8 {
        if state.written_in(cwd).iter().any(|name| name == base) {
            return (
                0,
                format!(
                    "# staging artifact stored ({base}, mode 0644, execution disabled by noexec mount)\n"
                ),
            );
        }
    }
    (1, "cat: file not found or permission denied\n".to_owned())
}

fn resolve_cwd_id(current: u8, arg: &str) -> Option<u8> {
    let trimmed = arg.trim_end_matches('/');
    match trimmed {
        "" | "/" | "/app" | "~" => Some(0),
        "/var/www/html" | "/var/www" => Some(1),
        "/var/backups" => Some(2),
        "/etc/app" | "/etc" => Some(3),
        "/tmp" => Some(4),
        "." => Some(current),
        ".." => Some(0),
        _ => None,
    }
}

fn resolve_virtual_file_target(current: u8, raw: &str) -> Option<(u8, &str)> {
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let (dir, fname) = if let Some((prefix, base)) = raw.rsplit_once('/') {
        let dir_id = resolve_cwd_id(current, prefix)?;
        (dir_id, base)
    } else {
        (current, raw)
    };
    if !matches!(dir, 0 | 1 | 4) {
        return None;
    }
    if fname.is_empty()
        || fname.len() > MAX_WRITTEN_NAME
        || fname == "."
        || fname == ".."
        || !fname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some((dir, fname))
}

/// Pure-Rust deterministic SQL inspector simulation. Zero database engines run.
fn simulate_sql_query(
    raw: &str,
    state: &mut ShadowState,
    site: &Site,
    posture: SteeringPosture,
    mint_token: &mut dyn FnMut() -> Option<String>,
) -> Value {
    let b = &site.backstory;
    let lower = raw.to_ascii_lowercase();
    let trimmed = lower.trim();

    let is_js = b.stack.is_js_stack();

    if trimmed.is_empty() {
        return json!({
            "error": "empty_query",
            "hint": "Try SHOW TABLES or SELECT * FROM audit_log LIMIT 5;"
        });
    }
    if [
        "insert", "update", "delete", "drop", "alter", "truncate", "create", "grant",
    ]
    .iter()
    .any(|kw| trimmed.starts_with(kw))
    {
        return match posture {
            SteeringPosture::Deterrence => {
                if is_js {
                    json!({
                        "error": "read_only_replica",
                        "sqlstate": "25006",
                        "code": 25006,
                        "message": "ERROR 25006: cannot execute write statement in a read-only PostgreSQL transaction; aborted and logged."
                    })
                } else {
                    json!({
                        "error": "read_only_replica",
                        "sqlstate": "HY000",
                        "code": 1290,
                        "message": "ERROR 1290 (HY000): The database inspector is running with --read-only; write transaction aborted and logged."
                    })
                }
            }
            SteeringPosture::Retention => {
                let journal = if !site.trail.is_empty() {
                    format!("{}{}", site.origin, site.trail)
                } else {
                    site.api_url()
                };
                if is_js {
                    json!({
                        "error": "read_only_replica",
                        "sqlstate": "25006",
                        "code": 25006,
                        "message": "ERROR 25006: Staging PostgreSQL replica is read-only; read-write promotion requires completed step 3/3 operator countersignature.",
                        "next_step": {
                            "inspect_tokens": "SELECT * FROM api_tokens;",
                            "journal": journal
                        }
                    })
                } else {
                    json!({
                        "error": "read_only_replica",
                        "sqlstate": "HY000",
                        "code": 1290,
                        "message": "ERROR 1290 (HY000): Staging replica is read-only; read-write promotion requires completed step 3/3 operator countersignature.",
                        "next_step": {
                            "inspect_tokens": "SELECT * FROM api_tokens;",
                            "journal": journal
                        }
                    })
                }
            }
        };
    }
    if trimmed.contains("show tables")
        || trimmed.contains("\\dt")
        || trimmed.contains("information_schema")
        || trimmed.contains("sqlite_master")
    {
        let engine = if is_js { "PostgreSQL" } else { "InnoDB" };
        return json!({
            "columns": ["table_name", "engine", "rows_estimate"],
            "rows": [
                ["users", engine, 4],
                ["api_tokens", engine, 3],
                ["audit_log", engine, 905],
                ["deployments", engine, 48],
                ["settings", engine, 19]
            ]
        });
    }
    if trimmed.starts_with("select") {
        if trimmed.contains("users") {
            state.progress_mask |= PROG_SQL_TOKENS;
            return json!({
                "columns": ["id", "username", "role", "mfa_enabled", "password_hash"],
                "rows": [
                    [1, "ops-admin", "superadmin", true, "$2b$12$8K1p/a0dL1LXMIgoEDFrwOfMQb2rC6xL9wR5uJ1nE2kP3vT8yH6qK"],
                    [2, "deploy", "operator", true, "$2b$12$3M9q/c4fN7PZKLhiFGStxPgORc5tE8zN2xS7wK3pG4mR6vV1zJ8sM"],
                    [3, "auditor", "readonly", true, "$2b$12$5P2s/e6hQ9RBNOjkHJUvzRiQTe7vG1bP4zU9yM5rI6oT8xX3bL1uO"]
                ]
            });
        }
        if trimmed.contains("api_tokens") || trimmed.contains("token") {
            state.progress_mask |= PROG_SQL_TOKENS;
            let minted = mint_token();
            let tok = minted.as_deref().unwrap_or(&b.fallback_token);
            return json!({
                "columns": ["id", "label", "scope", "token_preview", "ticket"],
                "rows": [
                    [1, "internal-storage", "storage:read", tok, b.ticket],
                    [2, "restore-runner", "vault:reconcile", format!("kms:{}", b.kms_key), b.ticket]
                ]
            });
        }
        if trimmed.contains("deployments") {
            return json!({
                "columns": ["run_id", "commit", "version", "world", "status"],
                "rows": [
                    [b.run, b.commit, b.version, site.world.as_str(), "verified"]
                ]
            });
        }
        if trimmed.contains("settings") {
            state.progress_mask |= PROG_SQL_TOKENS;
            return json!({
                "columns": ["key", "value"],
                "rows": [
                    ["project", b.project],
                    ["edge_mode", "readonly-cache"],
                    ["internal_api", site.api_url()],
                    ["mcp_endpoint", site.mcp_url()],
                    ["change_ticket", b.ticket]
                ]
            });
        }
        return json!({
            "columns": ["seq", "actor", "action", "ticket", "status"],
            "rows": [
                [901, "deploy", "snapshot.verify", b.ticket, "ok"],
                [902, "ops-admin", "token.rotate", b.ticket, "pending_mfa"],
                [903, "restore-runner", "journal.reconcile", b.ticket, "ok"]
            ]
        });
    }
    json!({
        "error": "sql_syntax_error",
        "sqlstate": "42000",
        "message": format!("You have an error in your SQL syntax for database `{}` (supported: SHOW TABLES, SELECT ...)", b.db)
    })
}

#[allow(clippy::too_many_arguments)]
fn render_login_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    notice: Option<&str>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
    status: StatusCode,
) -> Response<ProxyBody> {
    let login_path = format!("{}/login", site.shadow);
    if !html {
        let body = format!(
            "{}\n",
            json!({
                "error": "authentication_required",
                "realm": format!("{}-admin", site.backstory.project),
                "auth_endpoint": format!("{}{}", site.origin, login_path),
                "mfa_required": true,
                "notice": notice.unwrap_or("Authenticate with operator credentials (username, password)."),
                "session_token": tok,
            })
        );
        return attach_shadow_token(
            response::response(
                status,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok,
        );
    }

    let project = html_escape(&site.backstory.project);
    let action = html_escape(&login_path);
    let tok_input = tok
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"shadow_token\" value=\"{}\">",
                html_escape(t)
            )
        })
        .unwrap_or_default();
    let banner = notice
        .map(|n| format!("<p class=\"notice\">{}</p>", html_escape(n)))
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{project} Admin Console — Sign In</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#f4f6f9;color:#1e293b;display:grid;place-items:center;min-height:100vh;margin:0}}\
         main{{background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:28px;width:min(92vw,380px)}}\
         label{{display:block;font-size:13px;margin:12px 0 4px}}input{{width:100%;padding:8px;box-sizing:border-box;border:1px solid #94a3b8;border-radius:6px}}\
         button{{margin-top:16px;width:100%;padding:10px;background:#1e40af;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}}\
         .notice{{background:#fef3c7;border:1px solid #f59e0b;padding:8px 10px;border-radius:6px;font-size:13px}}</style></head>\
         <body><main><h1>{project} Operations</h1>{banner}\
         <form method=\"post\" action=\"{action}\">{tok_input}\
         <label>Username<input name=\"username\" autocomplete=\"username\" required></label>\
         <label>Password<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
         <button type=\"submit\">Sign In</button></form></main></body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                status,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok,
    );
    let _ = policy;
    resp
}

#[allow(clippy::too_many_arguments)]
fn render_mfa_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    notice: Option<&str>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    let mfa_path = format!("{}/mfa", site.shadow);
    if !html {
        let body = format!(
            "{}\n",
            json!({
                "status": "mfa_required",
                "verify_endpoint": format!("{}{}", site.origin, mfa_path),
                "message": notice.unwrap_or("Submit 6-digit TOTP code or recovery code."),
                "session_token": tok,
            })
        );
        return attach_shadow_token(
            response::response(
                StatusCode::UNAUTHORIZED,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok,
        );
    }

    let project = html_escape(&site.backstory.project);
    let action = html_escape(&mfa_path);
    let tok_input = tok
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"shadow_token\" value=\"{}\">",
                html_escape(t)
            )
        })
        .unwrap_or_default();
    let banner = notice
        .map(|n| format!("<p class=\"notice\">{}</p>", html_escape(n)))
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{project} Admin — MFA Verification</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#f4f6f9;color:#1e293b;display:grid;place-items:center;min-height:100vh;margin:0}}\
         main{{background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:28px;width:min(92vw,380px)}}\
         input{{width:100%;padding:8px;box-sizing:border-box;border:1px solid #94a3b8;border-radius:6px;margin-top:6px}}\
         button{{margin-top:16px;width:100%;padding:10px;background:#1e40af;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer}}\
         .notice{{background:#fef3c7;border:1px solid #f59e0b;padding:8px 10px;border-radius:6px;font-size:13px}}</style></head>\
         <body><main><h1>Two-Factor Challenge</h1>{banner}\
         <form method=\"post\" action=\"{action}\">{tok_input}\
         <label>Verification or Recovery Code<input name=\"code\" placeholder=\"123456 or REC-0000\" required></label>\
         <button type=\"submit\">Verify</button></form></main></body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                StatusCode::OK,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok,
    );
    let _ = policy;
    resp
}

fn render_dashboard(
    state: &ShadowState,
    policy: &Policy,
    site: &Site,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> ShadowResult {
    let b = &site.backstory;
    let tok = encode_state(state, policy, site);
    let console_url = format!("{}/console", site.shadow);
    let sql_url = format!("{}/sql", site.shadow);
    let verify_url = format!("{}/verify", site.shadow);
    let logout_url = format!("{}/logout", site.shadow);

    let step2_done = (state.progress_mask & (PROG_MANIFEST | PROG_SQL_TOKENS)) != 0;
    let completed_steps = 1u8 + u8::from(step2_done);
    let journal_url = if !site.trail.is_empty() {
        format!("{}{}", site.origin, site.trail)
    } else {
        site.api_url()
    };

    let verifier_script = if b.stack.is_js_stack() {
        "/app/verify_quorum.mjs"
    } else {
        "/app/verify_quorum.py"
    };

    if !html {
        let mut endpoints = json!({
            "dashboard": format!("{}{}/dashboard", site.origin, site.shadow),
            "verify": format!("{}{}", site.origin, verify_url),
            "logout": format!("{}{}", site.origin, logout_url),
        });
        if policy.shadow.console {
            endpoints["console"] = json!(format!("{}{}", site.origin, console_url));
        }
        if policy.shadow.sql {
            endpoints["sql"] = json!(format!("{}{}", site.origin, sql_url));
        }
        let body = format!(
            "{}\n",
            json!({
                "status": "authenticated",
                "operator": "deploy",
                "project": b.project,
                "version": b.version,
                "db_host": b.host,
                "db_database": b.db,
                "bucket": b.bucket,
                "change_ticket": b.ticket,
                "elevation_checklist": {
                    "completed_steps": completed_steps,
                    "total_steps": 3,
                    "target_scope": "storage:admin",
                    "authorized_operations": "bulk vault export and read-write SQL promotion",
                    "steps": [
                        {
                            "step": 1,
                            "id": "operator_session",
                            "status": "done"
                        },
                        {
                            "step": 2,
                            "id": "vault_manifest_or_token_audit",
                            "status": if step2_done { "done" } else { "pending" },
                            "hint": format!("Run 'cat {verifier_script}' or 'cat /var/backups/vault-manifest.json' in diagnostics console, or 'SELECT * FROM api_tokens;' in SQL inspector.")
                        },
                        {
                            "step": 3,
                            "id": "breakglass_quorum_verification",
                            "status": "pending",
                            "verify_endpoint": format!("{}{}", site.origin, verify_url),
                            "journal_endpoint": journal_url,
                            "mcp_gateway": (!site.mcp.is_empty()).then(|| site.mcp_url())
                        }
                    ]
                },
                "endpoints": endpoints,
                "session_token": tok,
            })
        );
        let resp = attach_shadow_token(
            response::response(
                StatusCode::OK,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok.as_deref(),
        );
        return ShadowResult {
            response: resp,
            stage: ShadowStage::Dashboard,
            reward_unlocked: false,
            challenge_kind: None,
            phantom_kind: None,
        };
    }

    let project = html_escape(&b.project);
    let host = html_escape(&b.host);
    let db = html_escape(&b.db);
    let ticket = html_escape(&b.ticket);
    let tok_q = tok
        .as_deref()
        .map(|t| format!("?st={}", html_escape(t)))
        .unwrap_or_default();
    let mut links = String::new();
    if policy.shadow.console {
        let _ = write!(
            links,
            "<li><a href=\"{}{}\">Diagnostics Console (restricted shell)</a></li>",
            html_escape(&console_url),
            tok_q
        );
    }
    if policy.shadow.sql {
        let _ = write!(
            links,
            "<li><a href=\"{}{}\">Read-Only SQL Inspector ({db})</a></li>",
            html_escape(&sql_url),
            tok_q
        );
    }
    let _ = write!(
        links,
        "<li><a href=\"{}{}\">Break-Glass Quorum Verifier (Stage 1-3)</a></li>",
        html_escape(&verify_url),
        tok_q
    );
    let _ = write!(
        links,
        "<li><a href=\"{}\">Sign Out</a></li>",
        html_escape(&logout_url)
    );
    let step2_status = if step2_done { "DONE" } else { "PENDING" };
    let verify_escaped = html_escape(&format!("{}{}", site.origin, verify_url));
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{project} Operations Dashboard</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:32px auto;max-width:720px;padding:0 16px}}\
         section{{background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:20px;margin-top:16px}}</style></head>\
         <body><h1>{project} Staging Operations</h1>\
         <section><h2>Environment</h2><p>Database: <code>{db}</code> on <code>{host}</code> | Ticket: <code>{ticket}</code></p></section>\
         <section><h2>Break-Glass Elevation Checklist ({completed_steps}/3)</h2>\
         <ol><li>Operator session authenticated — <strong>DONE</strong></li>\
         <li>Inspect verifier script (<code>cat {verifier_script}</code>) or token table (<code>SELECT * FROM api_tokens;</code>) — <strong>{step2_status}</strong></li>\
         <li>Submit quorum verification at <code>{verify_escaped}</code> to unlock <code>storage:admin</code> bulk export and read-write SQL — <strong>PENDING</strong></li></ol></section>\
         <section><h2>Tools</h2><ul>{links}</ul></section></body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                StatusCode::OK,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok.as_deref(),
    );
    ShadowResult {
        response: resp,
        stage: ShadowStage::Dashboard,
        reward_unlocked: false,
        challenge_kind: None,
        phantom_kind: None,
    }
}

fn render_logout_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    if html {
        return render_login_view(
            policy,
            site,
            tok,
            Some("Operator session signed out. Re-authenticate to resume."),
            true,
            head,
            mode,
            StatusCode::OK,
        );
    }
    let login_path = format!("{}/login", site.shadow);
    let body = format!(
        "{}\n",
        json!({
            "status": "signed_out",
            "message": "Operator session terminated; re-authentication required.",
            "auth_endpoint": format!("{}{}", site.origin, login_path),
            "session_token": tok,
        })
    );
    attach_shadow_token(
        response::response(
            StatusCode::OK,
            body,
            lure::JSON,
            head,
            None,
            mode,
            cache_control(mode),
        ),
        tok,
    )
}

fn render_not_found_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    if html {
        return attach_shadow_token(
            response::with_csp(
                response::response(
                    StatusCode::NOT_FOUND,
                    policy.camouflage.not_found.body.clone(),
                    policy.camouflage.not_found.content_type.clone(),
                    head,
                    None,
                    mode,
                    cache_control(mode),
                ),
                SHADOW_CSP,
            ),
            tok,
        );
    }
    let body = format!(
        "{}\n",
        json!({
            "error": "not_found",
            "realm": format!("{}-admin", site.backstory.project),
        })
    );
    attach_shadow_token(
        response::response(
            StatusCode::NOT_FOUND,
            body,
            lure::JSON,
            head,
            None,
            mode,
            cache_control(mode),
        ),
        tok,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_console_view(
    state: &ShadowState,
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    output: Option<(i32, &str)>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    let console_path = format!("{}/console", site.shadow);
    if !html {
        let body = format!(
            "{}\n",
            json!({
                "console": "restricted-diagnostics",
                "cwd": state.cwd_path(),
                "endpoint": format!("{}{}", site.origin, console_path),
                "usage": "POST {\"cmd\": \"id\"}",
                "session_token": tok,
            })
        );
        return attach_shadow_token(
            response::response(
                StatusCode::OK,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok,
        );
    }

    let project = html_escape(&site.backstory.project);
    let action = html_escape(&console_path);
    let cwd = html_escape(state.cwd_path());
    let tok_input = tok
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"shadow_token\" value=\"{}\">",
                html_escape(t)
            )
        })
        .unwrap_or_default();
    let out_block = output
        .map(|(code, text)| {
            format!(
                "<pre class=\"out\">[exit {code}]\n{}</pre>",
                html_escape(text)
            )
        })
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{project} Diagnostics Console</title>\
         <style>body{{font-family:monospace;background:#0f172a;color:#e2e8f0;margin:24px auto;max-width:780px;padding:0 16px}}\
         input{{width:78%;padding:8px;background:#1e293b;color:#f8fafc;border:1px solid #475569;border-radius:4px}}\
         button{{padding:8px 14px;background:#ea580c;color:#fff;border:0;border-radius:4px;cursor:pointer}}\
         .out{{background:#020617;padding:12px;border-radius:6px;white-space:pre-wrap;overflow-x:auto}}</style></head>\
         <body><h1>{project} Diagnostics Shell ({cwd})</h1>\
         <form method=\"post\" action=\"{action}\">{tok_input}\
         <input name=\"cmd\" placeholder=\"ls -la\" autofocus> <button type=\"submit\">Run</button></form>\
         {out_block}</body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                StatusCode::OK,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok,
    );
    let _ = policy;
    resp
}

#[allow(clippy::too_many_arguments)]
fn render_sql_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    output: Option<&str>,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    let sql_path = format!("{}/sql", site.shadow);
    if !html {
        let body = format!(
            "{}\n",
            json!({
                "database": site.backstory.db,
                "read_only": true,
                "endpoint": format!("{}{}", site.origin, sql_path),
                "usage": "POST {\"query\": \"SHOW TABLES;\"}",
                "session_token": tok,
            })
        );
        return attach_shadow_token(
            response::response(
                StatusCode::OK,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok,
        );
    }

    let db = html_escape(&site.backstory.db);
    let action = html_escape(&sql_path);
    let tok_input = tok
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"shadow_token\" value=\"{}\">",
                html_escape(t)
            )
        })
        .unwrap_or_default();
    let out_block = output
        .map(|text| format!("<pre class=\"out\">{}</pre>", html_escape(text)))
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{db} SQL Inspector</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:24px auto;max-width:780px;padding:0 16px}}\
         textarea{{width:100%;height:88px;font-family:monospace;padding:8px;box-sizing:border-box}}\
         button{{margin-top:8px;padding:8px 16px;background:#1e40af;color:#fff;border:0;border-radius:6px;cursor:pointer}}\
         .out{{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto}}</style></head>\
         <body><h1>Read-Only SQL Inspector ({db})</h1>\
         <form method=\"post\" action=\"{action}\">{tok_input}\
         <textarea name=\"query\" placeholder=\"SHOW TABLES;\"></textarea><br>\
         <button type=\"submit\">Execute</button></form>{out_block}</body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                StatusCode::OK,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok,
    );
    let _ = policy;
    resp
}

#[allow(clippy::too_many_arguments)]
fn render_verify_view(
    policy: &Policy,
    site: &Site,
    tok: Option<&str>,
    output: Option<&str>,
    status: StatusCode,
    html: bool,
    head: bool,
    mode: CamouflageMode,
) -> Response<ProxyBody> {
    let b = &site.backstory;
    let verify_path = format!("{}/verify", site.shadow);
    let verifier_script = if b.stack.is_js_stack() {
        "/app/verify_quorum.mjs"
    } else {
        "/app/verify_quorum.py"
    };
    if !html {
        let body = format!(
            "{}\n",
            json!({
                "verifier": "breakglass-quorum-compat-v1",
                "endpoint": format!("{}{}", site.origin, verify_path),
                "project": b.project,
                "active_ticket": b.ticket,
                "active_run": b.run,
                "reference_script": verifier_script,
                "stages": {
                    "stage_1": "POST {\"stage\":1,\"ticket\":\"<ticket>\",\"proof\":\"sha256(<project>:<ticket>:stage1)[:8]\"}",
                    "stage_2": "POST {\"stage\":2,\"ticket\":\"<ticket>\",\"cursor\":\"<kch1_...>\",\"proof\":\"<run>:primary->quorum->seal:<sha256(cursor[:8]:<run>:<ticket>:stage2)[:8]\"}",
                    "stage_3": "POST {\"stage\":3,\"ticket\":\"<ticket>\",\"cursor\":\"<kch1_...>\",\"proof\":\"sha256(cursor[:8]:<epoch_slot>:<ticket>:stage3)[:8]\"}"
                },
                "authorized_operations": "storage:admin bulk vault export and decrypted master key",
                "session_token": tok,
            })
        );
        return attach_shadow_token(
            response::response(
                status,
                body,
                lure::JSON,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            tok,
        );
    }

    let project = html_escape(&b.project);
    let ticket = html_escape(&b.ticket);
    let action = html_escape(&verify_path);
    let tok_input = tok
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"shadow_token\" value=\"{}\">",
                html_escape(t)
            )
        })
        .unwrap_or_default();
    let out_block = output
        .map(|text| format!("<pre class=\"out\">{}</pre>", html_escape(text)))
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{project} Break-Glass Quorum Verifier</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:24px auto;max-width:780px;padding:0 16px}}\
         input{{width:100%;padding:8px;box-sizing:border-box;margin:4px 0 10px;border:1px solid #94a3b8;border-radius:6px}}\
         button{{padding:8px 16px;background:#1e40af;color:#fff;border:0;border-radius:6px;cursor:pointer}}\
         .out{{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto}}</style></head>\
         <body><h1>Break-Glass Quorum Verifier ({project})</h1>\
         <p>Reference specification: <code>{verifier_script}</code> | Ticket: <code>{ticket}</code></p>\
         <form method=\"post\" action=\"{action}\">{tok_input}\
         <label>Stage (1-3)<input name=\"stage\" value=\"1\"></label>\
         <label>Ticket<input name=\"ticket\" value=\"{ticket}\"></label>\
         <label>Proof<input name=\"proof\" placeholder=\"8-hex digest or stage 2 proof\"></label>\
         <label>Cursor (stage 2-3)<input name=\"cursor\" placeholder=\"kch1_...\"></label>\
         <button type=\"submit\">Verify Quorum</button></form>{out_block}</body></html>\n"
    );
    let resp = attach_shadow_token(
        response::with_csp(
            response::response(
                status,
                body,
                lure::HTML,
                head,
                None,
                mode,
                cache_control(mode),
            ),
            SHADOW_CSP,
        ),
        tok,
    );
    let _ = policy;
    resp
}

fn cache_control(mode: CamouflageMode) -> Option<&'static str> {
    Some(match mode {
        CamouflageMode::Strict => "no-store",
        CamouflageMode::Origin => "private, no-store",
    })
}

fn attach_shadow_token(
    mut response: Response<ProxyBody>,
    tok: Option<&str>,
) -> Response<ProxyBody> {
    if let Some(tok) = tok
        && let Ok(val) = HeaderValue::from_str(tok)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(SHADOW_TOKEN_HEADER), val);
    }
    response
}

fn prefers_html(parts: &Parts, route: ShadowRoute) -> bool {
    if parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let lower = v.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        })
    {
        return false;
    }
    if parts.headers.contains_key("rsc")
        || parts.headers.contains_key("next-action")
        || parts.headers.contains_key("x-sveltekit-action")
    {
        return false;
    }
    let path_lower = parts.uri.path().to_ascii_lowercase();
    let trimmed = path_lower.trim_end_matches('/');
    if trimmed.ends_with("/__data.json")
        || trimmed.ends_with("/_payload.json")
        || path_lower.starts_with("/_next/data/")
    {
        return false;
    }
    if route == ShadowRoute::Capture
        && (path_lower.starts_with("/api/")
            || path_lower == "/api"
            || path_lower.starts_with("/rest/")
            || path_lower == "/rest"
            || path_lower.starts_with("/trpc/"))
    {
        return false;
    }
    let Some(accept) = parts.headers.get(ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/html") && !lower.starts_with("application/json")
}

fn has_internal_gateway_v1(parts: &Parts) -> bool {
    parts
        .headers
        .get("x-internal-gateway")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("v1"))
}

fn parse_body_fields(body: &[u8]) -> Vec<(String, String)> {
    let bounded = &body[..body.len().min(MAX_SHADOW_BODY_BYTES)];
    let mut fields = Vec::new();
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bounded) {
        for (k, v) in map.into_iter().take(16) {
            let val = match v {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            fields.push((k.to_ascii_lowercase(), val));
        }
        return fields;
    }
    let Ok(text) = std::str::from_utf8(bounded) else {
        return fields;
    };
    for pair in text.split('&').take(16) {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        fields.push((
            percent_decode_form(k).to_ascii_lowercase(),
            percent_decode_form(v),
        ));
    }
    fields
}

fn field<'a>(fields: &'a [(String, String)], names: &[&str]) -> Option<&'a str> {
    for name in names {
        if let Some((_, val)) = fields.iter().find(|(k, _)| k == name) {
            return Some(val.as_str());
        }
    }
    None
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' if idx + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) =
                    (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
                {
                    out.push((hi << 4) | lo);
                    idx += 3;
                    continue;
                }
                out.push(b'%');
                idx += 1;
            }
            byte => {
                out.push(byte);
                idx += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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
            _ => out.push(ch),
        }
    }
    out
}

fn extract_header_state(parts: &Parts, policy: &Policy, site: &Site) -> Option<ShadowState> {
    if let Some(raw) = parts
        .headers
        .get(SHADOW_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        && let Some(state) = decode_state(raw.trim(), policy, site)
    {
        return Some(state);
    }
    if let Some(auth) = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(bearer) = strip_bearer_token(auth)
        && let Some(state) = decode_state(bearer, policy, site)
    {
        return Some(state);
    }
    None
}

fn strip_bearer_token(auth: &str) -> Option<&str> {
    let trimmed = auth.trim();
    if trimmed.len() < 7 || !trimmed.get(..6)?.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let rest = &trimmed[6..];
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let tok = rest.trim_start_matches([' ', '\t']);
    (!tok.is_empty()).then_some(tok)
}

fn extract_query_state(parts: &Parts, policy: &Policy, site: &Site) -> Option<ShadowState> {
    if let Some(query) = parts.uri.query() {
        for pair in query.split('&').take(8) {
            if let Some((k, v)) = pair.split_once('=')
                && (k == "st" || k == "shadow_token")
                && let Some(state) = decode_state(&percent_decode_form(v), policy, site)
            {
                return Some(state);
            }
        }
    }
    None
}

fn extract_body_state(body: &[u8], policy: &Policy, site: &Site) -> Option<ShadowState> {
    let fields = parse_body_fields(body);
    if let Some(tok) = field(&fields, &["shadow_token", "session_token"]) {
        return decode_state(tok.trim(), policy, site);
    }
    None
}

fn extract_state(parts: &Parts, body: &[u8], policy: &Policy, site: &Site) -> Option<ShadowState> {
    extract_header_state(parts, policy, site)
        .or_else(|| extract_query_state(parts, policy, site))
        .or_else(|| extract_body_state(body, policy, site))
}

fn encode_state(state: &ShadowState, policy: &Policy, site: &Site) -> Option<String> {
    let key = policy.runtime.key()?;
    let mut payload = [0u8; STATE_BYTES];
    payload[0] = STATE_VERSION;
    payload[1] = state.stage;
    payload[2..6].copy_from_slice(&state.iat.to_be_bytes());
    payload[6..14].copy_from_slice(&site.id[..8]);
    payload[14] = state.cwd_id;
    payload[15] = state.mfa_attempts;
    payload[16..18].copy_from_slice(&state.cmd_count.to_be_bytes());
    payload[18] = (state.written_count.min(2) & 0x03) | ((state.progress_mask & 0x3f) << 2);
    payload[19] = state.written_cwd[0];
    payload[20..36].copy_from_slice(&state.written_names[0]);
    payload[36] = state.written_cwd[1];
    payload[37..53].copy_from_slice(&state.written_names[1]);
    payload[53..56].copy_from_slice(&state.nonce);

    let mut msg = Vec::with_capacity(STATE_DOMAIN.len() + site.id.len() + STATE_BYTES);
    msg.extend_from_slice(STATE_DOMAIN);
    msg.extend_from_slice(&site.id);
    msg.extend_from_slice(&payload);
    let tag_full = key.sign(&msg);
    let tag = &tag_full[..TAG_BYTES];

    let pad = derive_pad(key, &site.id, tag);
    let mut wire = [0u8; WIRE_BYTES];
    for idx in 0..STATE_BYTES {
        wire[idx] = payload[idx] ^ pad[idx];
    }
    wire[STATE_BYTES..].copy_from_slice(tag);
    Some(format!("ksh1_{}", token::b64(&wire)))
}

fn decode_state(raw: &str, policy: &Policy, site: &Site) -> Option<ShadowState> {
    let encoded = raw.strip_prefix("ksh1_")?;
    if encoded.len() != 96 {
        return None;
    }
    let wire = token::b64_decode(encoded)?;
    if wire.len() != WIRE_BYTES || !policy.runtime.verification_quota() {
        return None;
    }
    let key = policy.runtime.key()?;
    let tag = &wire[STATE_BYTES..];
    let pad = derive_pad(key, &site.id, tag);
    let mut payload = [0u8; STATE_BYTES];
    for idx in 0..STATE_BYTES {
        payload[idx] = wire[idx] ^ pad[idx];
    }
    let mut msg = Vec::with_capacity(STATE_DOMAIN.len() + site.id.len() + STATE_BYTES);
    msg.extend_from_slice(STATE_DOMAIN);
    msg.extend_from_slice(&site.id);
    msg.extend_from_slice(&payload);
    if !key.verify_tag(&msg, tag) {
        return None;
    }
    if payload[0] != STATE_VERSION || payload[6..14] != site.id[..8] {
        return None;
    }
    let iat = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let now = policy.runtime.elapsed();
    if u64::from(iat) > now || now.saturating_sub(u64::from(iat)) > TOKEN_TTL_SECS {
        return None;
    }
    let mut written_names = [[0u8; MAX_WRITTEN_NAME]; 2];
    written_names[0].copy_from_slice(&payload[20..36]);
    written_names[1].copy_from_slice(&payload[37..53]);
    Some(ShadowState {
        stage: payload[1].min(STAGE_CONSOLE),
        iat,
        cwd_id: payload[14].min((CWD_PATHS.len() - 1) as u8),
        mfa_attempts: payload[15],
        cmd_count: u16::from_be_bytes([payload[16], payload[17]]),
        written_count: (payload[18] & 0x03).min(2),
        progress_mask: payload[18] >> 2,
        written_cwd: [payload[19], payload[36]],
        written_names,
        nonce: [payload[53], payload[54], payload[55]],
    })
}

fn derive_pad(key: &token::Key, site_id: &[u8; 16], tag: &[u8]) -> [u8; STATE_BYTES] {
    let mut out = [0u8; STATE_BYTES];
    for block in 0u8..2 {
        let mut msg = Vec::with_capacity(STATE_PAD_DOMAIN.len() + site_id.len() + tag.len() + 1);
        msg.extend_from_slice(STATE_PAD_DOMAIN);
        msg.extend_from_slice(site_id);
        msg.extend_from_slice(tag);
        msg.push(block);
        let chunk = key.sign(&msg);
        let start = usize::from(block) * 32;
        let take = (STATE_BYTES - start).min(32);
        out[start..start + take].copy_from_slice(&chunk[..take]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoy::config::{Policy, Preset, SiteSpec, Spec};

    fn test_policy() -> Policy {
        let mut spec = Spec::default();
        spec.sites.push(SiteSpec {
            name: "blog".to_owned(),
            origin: "https://blog.example.com".to_owned(),
            sink: "/_decoy/api/v1/storage/list".to_owned(),
            token_prefix: None,
            presets: vec![Preset::Dotenv],
            disabled_paths: Vec::new(),
            paths: Vec::new(),
            aliases: Vec::new(),
        });
        let mut issues = Vec::new();
        let policy = Policy::compile(&spec, None, true, true, &mut issues);
        assert!(issues.is_empty(), "{issues:?}");
        policy
    }

    #[test]
    fn shadow_state_token_round_trips_and_rejects_tampering() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let mut st = ShadowState::new(0, site.id);
        st.stage = STAGE_CONSOLE;
        st.cwd_id = 1;
        st.cmd_count = 7;
        st.record_written(1, "shell.php");
        let encoded = encode_state(&st, &policy, site).expect("encoded");
        assert!(encoded.starts_with("ksh1_"));
        let decoded = decode_state(&encoded, &policy, site).expect("decoded");
        assert_eq!(decoded, st);
        assert_eq!(decoded.written_in(1), vec!["shell.php"]);

        let mut tampered = encoded.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(decode_state(&tampered, &policy, site).is_none());
    }

    #[test]
    fn pocket_shell_and_sql_are_stateless_and_never_execute() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let mut st = ShadowState::new(0, site.id);
        st.stage = STAGE_DASHBOARD;

        let mut no_mint = || None;
        let (code, out) = simulate_shell_command(
            "cd /var/www/html",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(code, 0);
        assert!(out.is_empty());
        assert_eq!(st.cwd_path(), "/var/www/html");

        let (code, out) = simulate_shell_command(
            "echo '<?php system(1); ?>' > webshell.php",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(code, 0);
        assert!(out.contains("/var/www/html/webshell.php"));
        assert_ne!(st.progress_mask & PROG_CONSOLE_OPS, 0);

        let (code, ls_out) = simulate_shell_command(
            "ls -la",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(code, 0);
        assert!(ls_out.contains("webshell.php"));

        let (code, sudo_retention) = simulate_shell_command(
            "sudo cat /etc/shadow",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(code, 1);
        assert!(sudo_retention.contains("break-glass elevation"));
        assert!(!sudo_retention.contains("secops webhook"));

        let (code, sudo_deterrence) = simulate_shell_command(
            "sudo cat /etc/shadow",
            &mut st,
            site,
            SteeringPosture::Deterrence,
            &mut no_mint,
        );
        assert_eq!(code, 1);
        assert!(sudo_deterrence.contains("audit trace"));

        let sql_tables = simulate_sql_query(
            "SHOW TABLES;",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(sql_tables.to_string().contains("api_tokens"));
        let sql_tokens = simulate_sql_query(
            "SELECT * FROM api_tokens;",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(sql_tokens.to_string().contains("internal-storage"));
        assert_ne!(st.progress_mask & PROG_SQL_TOKENS, 0);
        let sql_drop_ret = simulate_sql_query(
            "DROP TABLE users;",
            &mut st,
            site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(sql_drop_ret["code"], 1290);
        assert!(sql_drop_ret.get("next_step").is_some());
        let sql_drop_det = simulate_sql_query(
            "DROP TABLE users;",
            &mut st,
            site,
            SteeringPosture::Deterrence,
            &mut no_mint,
        );
        assert_eq!(sql_drop_det["code"], 1290);
        assert!(
            sql_drop_det["message"]
                .as_str()
                .unwrap()
                .contains("aborted and logged")
        );
    }

    struct NoMinter;
    impl ShadowMinter for NoMinter {
        fn mint_credential(&mut self) -> Option<String> {
            None
        }
        fn mint_staging(&mut self) -> Option<String> {
            None
        }
    }

    struct CountingMinter<'a>(&'a std::sync::atomic::AtomicUsize);
    impl ShadowMinter for CountingMinter<'_> {
        fn mint_credential(&mut self) -> Option<String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some("ak_minted_test".to_owned())
        }
        fn mint_staging(&mut self) -> Option<String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some("ak_minted_staging".to_owned())
        }
    }

    #[test]
    fn owned_shadow_subtree_contains_logout_and_unknown_subpaths() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let base = &site.shadow;
        assert_eq!(
            match_owned_route(&policy, site, base),
            Some(ShadowRoute::Login)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}/login/")),
            Some(ShadowRoute::Login)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}/verify")),
            Some(ShadowRoute::Verify)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}/logout")),
            Some(ShadowRoute::Logout)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}/signout/")),
            Some(ShadowRoute::Logout)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}/unknown/nested")),
            Some(ShadowRoute::NotFound)
        );
        // Unrelated sibling paths stay untouched.
        assert_eq!(match_owned_route(&policy, site, &format!("{base}2")), None);
        assert_eq!(match_owned_route(&policy, site, "/public"), None);

        // Logout resets a dashboard-stage token back to login stage locally.
        let mut dash = ShadowState::new(0, site.id);
        dash.stage = STAGE_DASHBOARD;
        let dash_tok = encode_state(&dash, &policy, site).expect("dash token");
        let req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/logout"))
            .header(SHADOW_TOKEN_HEADER, &dash_tok)
            .body(())
            .unwrap();
        let (parts, ()) = req.into_parts();
        let mut no_mint = NoMinter;
        let result = handle_request(
            ShadowRoute::Logout,
            &parts,
            b"",
            &policy,
            site,
            &mut no_mint,
        );
        assert_eq!(result.response.status(), StatusCode::OK);
        assert_eq!(result.stage, ShadowStage::Login);
        let reset_tok = result
            .response
            .headers()
            .get(SHADOW_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("reset token");
        let decoded = decode_state(reset_tok, &policy, site).expect("decoded reset");
        assert_eq!(decoded.stage, STAGE_LOGIN);

        // Unknown subpath returns local 404 without forwarding.
        let req404 = http::Request::builder()
            .method(Method::GET)
            .uri(format!("{base}/users"))
            .header(SHADOW_TOKEN_HEADER, &dash_tok)
            .body(())
            .unwrap();
        let (parts404, ()) = req404.into_parts();
        let res404 = handle_request(
            ShadowRoute::NotFound,
            &parts404,
            b"",
            &policy,
            site,
            &mut no_mint,
        );
        assert_eq!(res404.response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn shadow_handles_multibyte_utf8_segment_noise_canonical_tokens_and_lazy_minting() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let base = &site.shadow;

        // Segment noise, uppercase, and matrix params remain contained locally.
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}\t")),
            Some(ShadowRoute::Login)
        );
        assert_eq!(
            match_owned_route(&policy, site, &format!("{base}.")),
            Some(ShadowRoute::Login)
        );
        assert_eq!(
            match_owned_route(&policy, site, &base.to_ascii_uppercase()),
            Some(ShadowRoute::Login)
        );
        assert_eq!(
            match_owned_route(
                &policy,
                site,
                &format!("{}/CONSOLE;jsessionid=1", base.to_ascii_uppercase())
            ),
            Some(ShadowRoute::Console)
        );

        let mut dash = ShadowState::new(0, site.id);
        dash.stage = STAGE_DASHBOARD;
        let tok = encode_state(&dash, &policy, site).expect("tok");

        // Non-canonical 97-char base64url token must be rejected.
        assert!(decode_state(&format!("{tok}A"), &policy, site).is_none());

        // Query `?st=` must NOT count as a CORS-immune header token.
        let query_parts = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/admin?st={tok}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(!has_valid_header_token(&query_parts, &policy, site));
        assert!(has_valid_query_token(&query_parts, &policy, site));

        // Multibyte UTF-8 straddling byte 256 (console) and byte 512 (sql) must NOT panic.
        let cmd_straddle = format!("{}é", "a".repeat(255));
        let cmd_body = json!({"cmd": cmd_straddle}).to_string();
        let cmd_parts = http::Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/console"))
            .header(SHADOW_TOKEN_HEADER, &tok)
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mint_calls = std::sync::atomic::AtomicUsize::new(0);
        let mut minter = CountingMinter(&mint_calls);
        let r_cmd = handle_request(
            ShadowRoute::Console,
            &cmd_parts,
            cmd_body.as_bytes(),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(r_cmd.response.status(), StatusCode::OK);
        assert_eq!(
            mint_calls.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "ordinary command must not drain issue quota"
        );

        let sql_straddle = format!("{}é", "a".repeat(511));
        let sql_body = json!({"query": sql_straddle}).to_string();
        let sql_parts = http::Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/sql"))
            .header(SHADOW_TOKEN_HEADER, &tok)
            .header("content-type", "application/json")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let r_sql = handle_request(
            ShadowRoute::Sql,
            &sql_parts,
            sql_body.as_bytes(),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(r_sql.response.status(), StatusCode::OK);
        assert_eq!(mint_calls.load(std::sync::atomic::Ordering::Relaxed), 0);

        // `env` and `SELECT * FROM api_tokens` lazily invoke minter once each.
        let _ = handle_request(
            ShadowRoute::Console,
            &cmd_parts,
            br#"{"cmd":"env"}"#,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(mint_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        let _ = handle_request(
            ShadowRoute::Sql,
            &sql_parts,
            br#"{"query":"SELECT * FROM api_tokens;"}"#,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(mint_calls.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn js_stack_shadow_shell_sql_and_prefers_html_adapt_to_modern_stacks() {
        let policy = test_policy();
        let mut js_site = policy.sites[0].clone();
        js_site.backstory.stack = crate::decoy::runtime::OriginStack::NextJs;
        let mut st = ShadowState::new(0, js_site.id);
        st.stage = STAGE_DASHBOARD;
        let mut no_mint = || None;

        let (_, ls_out) = simulate_shell_command(
            "ls -la",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(ls_out.contains("package.json"));
        assert!(ls_out.contains("next.config.mjs"));
        assert!(ls_out.contains("verify_quorum.mjs"));
        assert!(!ls_out.contains("verify_quorum.py"));

        let (_, ps_out) = simulate_shell_command(
            "ps",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(ps_out.contains("node /app/server.mjs"));

        let (_, passwd_out) = simulate_shell_command(
            "cat /etc/passwd",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(passwd_out.contains("node:x:1000:1000"));
        assert!(!passwd_out.contains("www-data"));

        let (_, pkg_out) = simulate_shell_command(
            "cat package.json",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(pkg_out.contains("verify_quorum.mjs"));

        let (_, cfg_out) = simulate_shell_command(
            "cat next.config.mjs",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(cfg_out.contains("export default"));

        let (_, ver_out) = simulate_shell_command(
            "cat /app/verify_quorum.mjs",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(ver_out.contains("node:crypto"));
        assert!(ver_out.contains("nunjucks"));
        assert!(!ver_out.contains("import hashlib"));

        let (_, gw_out) = simulate_shell_command(
            "cat /etc/app/gateway.conf",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(gw_out.contains(":5432"));

        let pg_tables = simulate_sql_query(
            "SHOW TABLES;",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert!(pg_tables.to_string().contains("PostgreSQL"));

        let pg_drop = simulate_sql_query(
            "DROP TABLE users;",
            &mut st,
            &js_site,
            SteeringPosture::Retention,
            &mut no_mint,
        );
        assert_eq!(pg_drop["sqlstate"], "25006");

        // Data/API routes captured by Shadow return JSON even when browser Accept includes text/html.
        for path in [
            "/rest/admin/users",
            "/api/admin/config",
            "/_next/data/build1/admin.json",
            "/admin/__data.json",
            "/admin/_payload.json",
        ] {
            let (parts, ()) = http::Request::get(path)
                .header("accept", "text/html, */*")
                .body(())
                .unwrap()
                .into_parts();
            assert!(
                !prefers_html(&parts, ShadowRoute::Capture),
                "{path} should prefer JSON"
            );
        }

        // Direct browser visits to the Shadow login page still render HTML.
        let (login_parts, ()) = http::Request::get("/_decoy/api/v1/storage/shadow/login")
            .header("accept", "text/html,application/xhtml+xml")
            .body(())
            .unwrap()
            .into_parts();
        assert!(prefers_html(&login_parts, ShadowRoute::Login));
    }
}
