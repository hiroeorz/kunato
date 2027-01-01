//! Bounded local deception and recognition of returned fictional credentials.

mod challenge;
pub mod config;
pub mod lure;
mod mcp;
pub mod metrics;
mod not_found;
mod oracle;
mod phantom;
mod response;
mod runtime;
mod scan;
mod shadow;
mod steering;
pub mod telemetry;
#[cfg(test)]
mod tests;
mod token;
mod trail;

pub(crate) use config::RequestScheme;
pub(crate) use mcp::MAX_MCP_BODY_BYTES;
pub(crate) use not_found::{body_looks_route_not_found, semantic_not_found_candidate};
pub(crate) use response::finalize;
pub use runtime::Runtime;
pub(crate) use runtime::{Bucket, QuotaPolicy};
pub(crate) use scan::{Observation, Reclaim, SCAN_BYTES};

use crate::{
    client_ip::ClientSource,
    config::{CompiledConfig, Protection},
    metrics::Metrics,
    protection::ProtectionState,
    proxy::{ProxyBody, server::InspectionGuard},
};
use config::{CamouflageMode, ReuseAction, Template};
use http::{Method, Response, StatusCode, request::Parts};
use lure::LureContext;
use metrics::bump;
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Clone)]
pub(crate) struct HeadChecked;

/// Active attacker-driven decoy interactions eligible for Asymmetric Defense
/// Coupling. Passive token occurrences, initial trap/family/ghost fetches,
/// docs fetches, trail hops `< 2`, and `POST` webhooks are intentionally
/// excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngagementSignal {
    /// Unguessable site-derived beacon fetched (`Route::Beacon`).
    Beacon,
    /// Verified HMAC-signed restore-trail progression at `hop >= 2`.
    TrailProgression,
    /// Verified Kunato credential or standing JWT presented in
    /// `Authorization: Bearer` or `X-Api-Key` on `Route::Sink` or `Export`.
    CredentialReuse,
    /// Verified Kunato credential or standing JWT presented in a CORS-immune
    /// custom auth header (`Authorization` or `X-Api-Key`) on a real origin
    /// route (for example after IP rotation by a sibling worker).
    OriginCredentialReuse,
    /// Stateless Phantom Mirage Oracle triggered on `Route::Sink` or `Export`.
    PhantomOracle,
    /// Stateless Mirage MCP JSON-RPC call (`POST <site.mcp>` or ghost `/mcp`).
    MirageMcp,
    /// Interaction inside the Shadow Reality parallel admin world.
    ShadowReality,
}

impl EngagementSignal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::TrailProgression => "trail",
            Self::CredentialReuse => "credential",
            Self::OriginCredentialReuse => "origin-credential",
            Self::PhantomOracle => "phantom",
            Self::MirageMcp => "mcp",
            Self::ShadowReality => "shadow",
        }
    }

    /// True when the signal requires a custom auth header (`Authorization` or
    /// `X-Api-Key`), JSON-RPC `POST`, or Shadow token on a decoy-owned route
    /// and therefore cannot be induced cross-origin by an `<img>` or `<form>`.
    pub(crate) fn is_cors_immune(self) -> bool {
        matches!(
            self,
            Self::CredentialReuse
                | Self::OriginCredentialReuse
                | Self::PhantomOracle
                | Self::MirageMcp
                | Self::ShadowReality
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EngagementEvent {
    pub signal: EngagementSignal,
    pub site_index: usize,
}

pub(crate) struct DispatchOutcome {
    pub response: Response<ProxyBody>,
    pub engagement: Option<EngagementEvent>,
}

/// Owned or captured decoy target whose POST handler inspects a small bounded
/// local body (`<= 8 KiB` for Mirage MCP, `<= 4 KiB` for Shadow Reality)
/// without ever forwarding to the upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalBodyTarget {
    Mcp {
        site_index: usize,
    },
    Shadow {
        site_index: usize,
        route: shadow::ShadowRoute,
        /// When true, `dispatch_local_body` must verify a valid Shadow token
        /// inside the bounded POST body before serving the Shadow form,
        /// otherwise returning a camouflaged local 404.
        require_body_token: bool,
        /// True only when the source already holds CORS-immune engagement or
        /// presented a CORS-immune header (`X-Shadow-Token`, `Authorization`,
        /// or `X-Api-Key`), preventing cross-origin `<img>`/`<form>` CSRF from
        /// escalating a benign IP into CORS-immune coupling or Shadow capture.
        cors_immune: bool,
    },
}

impl LocalBodyTarget {
    pub(crate) fn max_body_bytes(self) -> usize {
        match self {
            Self::Mcp { .. } => mcp::MAX_MCP_BODY_BYTES,
            Self::Shadow { .. } => shadow::MAX_SHADOW_BODY_BYTES,
        }
    }

    pub(crate) fn reads_body(self, method: &Method) -> bool {
        let _ = self;
        *method == Method::POST
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Sink,
    Trap(Template),
    Family(Template),
    Docs,
    Export,
    Webhook,
    Beacon,
    ShadowHidden,
}

impl Route {
    fn is_api(self) -> bool {
        matches!(
            self,
            Self::Sink | Self::Docs | Self::Export | Self::Webhook | Self::ShadowHidden
        )
    }
}

enum Issue {
    Limited(usize),
    Entropy,
}

fn issue_token(
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    protection: &ProtectionState,
    config: &Protection,
    head: bool,
) -> Result<String, Issue> {
    issue_token_purpose(
        policy,
        site,
        source,
        protection,
        config,
        head,
        token::TokenPurpose::Credential,
    )
}

fn issue_token_purpose(
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    protection: &ProtectionState,
    config: &Protection,
    head: bool,
    purpose: token::TokenPurpose,
) -> Result<String, Issue> {
    let Some(quota) = policy.runtime.issue_quota() else {
        return Err(Issue::Limited(0));
    };
    if let Err(reason) = protection.decoy_issue(source.client_ip, config, quota) {
        return Err(Issue::Limited(reason));
    }
    if head {
        return Ok("0".repeat(site.token_len()));
    }
    let minted = match purpose {
        token::TokenPurpose::Credential => {
            policy
                .runtime
                .mint_stable(&site.token_prefix, site.id, policy.token_ttl.as_secs())
        }
        token::TokenPurpose::Phantom => policy.runtime.mint_phantom_stable(
            &site.token_prefix,
            site.id,
            policy.token_ttl.as_secs(),
        ),
    };
    minted.map_err(|_| Issue::Entropy)
}

fn issue_jwt(policy: &config::Policy, site: &config::Site, metrics: &Metrics) -> Option<String> {
    match policy
        .runtime
        .mint_jwt_stable(site.id, token::JWT_WINDOW_SECONDS, &site.backstory.host)
    {
        Ok(jwt) => Some(jwt),
        Err(_) => {
            bump(&metrics.decoys.errors);
            None
        }
    }
}

fn record_telemetry(
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    metrics: &Metrics,
    event: telemetry::DecoyEventKind,
) {
    let world = if policy.steering.enabled {
        site.world.as_str()
    } else {
        "classic"
    };
    metrics.observations.record_decoy_activity(
        &site.name,
        world,
        source.client_ip,
        event,
        &metrics.decoys,
    );
}

struct IssueRecord<'a> {
    template: &'static str,
    path: &'a str,
    token: &'a str,
    jwt: Option<&'a str>,
}

fn record_issue(
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    metrics: &Metrics,
    record: &IssueRecord<'_>,
) {
    let IssueRecord {
        template,
        path,
        token,
        jwt,
    } = *record;
    bump(&metrics.decoys.issued);
    metrics
        .decoys
        .last_issued
        .store(metrics::now_unix(), Ordering::Relaxed);
    if let Some(minute) = crate::observations::request_minute() {
        metrics
            .observations
            .count(minute, crate::observations::Count::DecoyIssued);
    }
    let safe_path = log_path(path);
    metrics
        .observations
        .decoy_detail(crate::observations::DecoyDetail {
            site: &site.name,
            credential_id: &token::id(token.as_bytes()),
            context: crate::console::model::DecoyContext::Issued,
            age_seconds: None,
            lure: Some(safe_path.as_ref()),
            template: Some(template),
            source,
            blocked: false,
            incomplete: false,
        });
    let jwt_id = jwt.map_or_else(|| "-".to_owned(), |value| token::id(value.as_bytes()));
    if policy.runtime.log_quota(0) {
        tracing::info!(site=%site.name,template=template,path=%safe_path,client=%source.client_ip,peer=%source.peer,token_id=%token::id(token.as_bytes()),jwt_id=%jwt_id,lifetime_seconds=policy.token_ttl.as_secs(),"decoy credential issued");
    } else {
        bump(&metrics.decoys.suppressed[0]);
    }
}

/// Truncate `s` to at most `max` bytes on a valid UTF-8 character boundary
/// (MSRV Rust 1.89 compatible; avoids Rust 1.91's `str::floor_char_boundary`).
pub(crate) fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// True when browser Fetch Metadata headers indicate a cross-site subresource
/// request (for example `<img src=...>`), which must not activate passive GET
/// engagement signals (`Beacon`, `TrailProgression`) on a victim IP.
fn is_cross_site_subresource(parts: &Parts) -> bool {
    let cross_site = parts
        .headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"));
    let subresource_dest = parts
        .headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let d = v.trim();
            d.eq_ignore_ascii_case("image")
                || d.eq_ignore_ascii_case("style")
                || d.eq_ignore_ascii_case("script")
                || d.eq_ignore_ascii_case("font")
                || d.eq_ignore_ascii_case("media")
                || d.eq_ignore_ascii_case("audio")
                || d.eq_ignore_ascii_case("video")
        });
    cross_site || subresource_dest
}

/// Construct a finalized, neutral `403 Forbidden` response for enforced
/// `on_occurrence: BLOCK` rejections without disclosing decoy status or
/// leaking `Set-Cookie`/`Access-Control-*` headers.
pub(crate) fn occurrence_block_response(
    policy: &config::Policy,
    head: bool,
) -> Response<ProxyBody> {
    response::response(
        StatusCode::FORBIDDEN,
        "forbidden\n".to_owned(),
        lure::TEXT,
        head,
        None,
        policy.camouflage.mode,
        Some("no-store"),
    )
}

fn api_cache_control(mode: CamouflageMode, status: StatusCode) -> Option<&'static str> {
    Some(match mode {
        CamouflageMode::Strict => "no-store",
        CamouflageMode::Origin if status.is_success() => "private, no-cache",
        CamouflageMode::Origin => "private, no-store",
    })
}

fn fallback_cache_control(mode: CamouflageMode, status: StatusCode) -> Option<&'static str> {
    match mode {
        CamouflageMode::Strict => Some("no-store"),
        CamouflageMode::Origin if status == StatusCode::SERVICE_UNAVAILABLE => Some("no-store"),
        CamouflageMode::Origin => None,
    }
}

fn lure_response(
    policy: &config::Policy,
    site: &config::Site,
    template: Template,
    body: String,
    head: bool,
    discovery: bool,
) -> Response<ProxyBody> {
    let mode = policy.camouflage.mode;
    if mode == CamouflageMode::Strict {
        return response::response(
            StatusCode::OK,
            body,
            template.content_type(),
            head,
            None,
            mode,
            Some("no-store"),
        );
    }
    if template.is_dynamic() {
        return response::response(
            StatusCode::OK,
            body,
            template.content_type(),
            head,
            None,
            mode,
            Some("no-cache"),
        );
    }
    let modified = trail::http_date_seconds(token::lure_modified_seconds(
        site.id,
        template.name(),
        token::unix_now(),
        template.uses_jwt(),
    ));
    let (etag, cache_control) = if discovery {
        (trail::etag(&body), "no-cache")
    } else {
        let window_start =
            token::stable_iat(policy.runtime.elapsed(), policy.token_ttl.as_secs()).unwrap_or(0);
        (
            token::lure_etag(site.id, template.name(), window_start),
            "private, no-cache",
        )
    };
    response::response_validated(
        StatusCode::OK,
        body,
        template.content_type(),
        head,
        (etag, modified),
        mode,
        Some(cache_control),
    )
}

fn fallback_response(
    policy: &config::Policy,
    metrics: &Metrics,
    status: StatusCode,
    head: bool,
    api_route: bool,
) -> Response<ProxyBody> {
    bump(&metrics.decoys.responses[2]);
    let mode = policy.camouflage.mode;
    let cache = fallback_cache_control(mode, status);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        return response::response(
            status,
            "service unavailable\n".to_owned(),
            lure::TEXT,
            head,
            None,
            mode,
            cache,
        );
    }
    if api_route && mode == CamouflageMode::Origin {
        return response::response(
            status,
            "{\"error\":\"not_found\"}\n".to_owned(),
            lure::JSON,
            head,
            None,
            mode,
            cache,
        );
    }
    response::response(
        status,
        policy.camouflage.not_found.body.clone(),
        policy.camouflage.not_found.content_type.clone(),
        head,
        None,
        mode,
        cache,
    )
}

/// Build a degraded WAF block response for a confirmed attacker (Tier-2
/// CORS-immune decoy engagement, or — when `on_probing` is enabled — a source
/// confirmed by `behavior.probing` / `behavior.under_fire`) who has reached
/// `oracle_degradation.min_blocks` on real origin routes. Returns `None` when
/// oracle degradation is inactive, under `mode: detection`, for allowlisted
/// sources, or when no decoy site matches.
pub(crate) fn degraded_block_response(
    parts: &Parts,
    config: &CompiledConfig,
    source: ClientSource,
    decoy_origin_blocks: u32,
    probing_origin_blocks: u32,
) -> Option<Response<ProxyBody>> {
    let policy = &config.decoys;
    if !active(config)
        || !config.mode().is_blocking()
        || !policy.coupling.enabled
        || !policy.coupling.oracle_degradation.enabled
        || exempt(source.client_ip, &config.protection)
    {
        return None;
    }
    let effective_blocks = if policy.coupling.oracle_degradation.on_probing {
        decoy_origin_blocks.max(probing_origin_blocks)
    } else {
        decoy_origin_blocks
    };
    if effective_blocks < policy.coupling.oracle_degradation.min_blocks {
        return None;
    }
    let site_index = policy.site_index(&parts.headers)?;
    let site = policy.effective_site_for_request(site_index, parts);
    Some(oracle::degraded_block_response(
        parts,
        policy,
        site.as_ref(),
        effective_blocks,
        parts.method == Method::HEAD,
    ))
}

pub(crate) fn dispatch(
    parts: &mut Parts,
    config: &CompiledConfig,
    source: ClientSource,
    metrics: Arc<Metrics>,
    protection: Arc<ProtectionState>,
    inspection: Option<InspectionGuard>,
) -> Option<DispatchOutcome> {
    if !config.decoys.enabled || !config.protection.enabled {
        return None;
    }
    parts.extensions.insert(HeadChecked);
    let policy = &config.decoys;
    let site_index = policy.site_index(&parts.headers)?;
    let site_cow = policy.effective_site_for_request(site_index, parts);
    let site = site_cow.as_ref();
    let head = parts.method == Method::HEAD;
    let mode = policy.camouflage.mode;
    let cross_site = is_cross_site_subresource(parts);
    let plain = |response| DispatchOutcome {
        response,
        engagement: None,
    };
    let engaged = |response, signal: Option<EngagementSignal>| DispatchOutcome {
        response,
        engagement: signal.map(|signal| EngagementEvent { signal, site_index }),
    };
    let forms = crate::request_view::path_forms(parts.uri.path());
    if policy.trail.enabled
        && let Some(matched) = trail::classify(&forms, &site.trail)
    {
        if crate::protection::is_allowlisted(
            crate::protection::normalize_ip(source.client_ip),
            &config.protection.allowlist,
        ) {
            return Some(plain(fallback_response(
                policy,
                &metrics,
                StatusCode::NOT_FOUND,
                head,
                true,
            )));
        }
        if inspection.is_none() {
            bump(&metrics.decoys.incomplete[6]);
            bump(&metrics.decoys.limited[4]);
            return Some(plain(fallback_response(
                policy,
                &metrics,
                StatusCode::NOT_FOUND,
                head,
                true,
            )));
        }
        if parts.headers.contains_key("upgrade")
            || !matches!(parts.method, Method::GET | Method::HEAD)
        {
            return Some(plain(fallback_response(
                policy,
                &metrics,
                StatusCode::NOT_FOUND,
                head,
                true,
            )));
        }
        let (response, signal) = trail_response(
            matched,
            site,
            policy,
            source,
            &metrics,
            &protection,
            &config.protection,
            head,
            !cross_site,
        );
        let signal = (!cross_site).then_some(signal).flatten();
        return Some(engaged(response, signal));
    }
    let path_disabled = forms
        .iter()
        .any(|form| site.disabled_paths.contains(form.as_ref()));
    let mut route = None;
    let mut trap_path = None;
    let mut ambiguous = false;
    for form in &forms {
        let found: Option<(Route, Option<&str>)> = if form.as_ref() == site.sink {
            Some((Route::Sink, None))
        } else if policy.ladder && !site.docs.is_empty() && form.as_ref() == site.docs {
            Some((Route::Docs, None))
        } else if policy.ladder && !site.export.is_empty() && form.as_ref() == site.export {
            Some((Route::Export, None))
        } else if policy.ladder && !site.webhook.is_empty() && form.as_ref() == site.webhook {
            Some((Route::Webhook, None))
        } else if policy.ladder && !site.beacon.is_empty() && form.as_ref() == site.beacon {
            Some((Route::Beacon, None))
        } else if (policy.shadow.enabled
            && shadow::match_owned_route(policy, site, form.as_ref()).is_some())
            || mcp::is_owned_path(policy, site, form.as_ref())
        {
            Some((Route::ShadowHidden, None))
        } else if let Some((path, template)) = site.traps.get_key_value(form.as_ref()) {
            Some((Route::Trap(*template), Some(path.as_str())))
        } else if path_disabled {
            None
        } else {
            lure::classify(form.as_ref(), &policy.families)
                .filter(|classified| classified.confident)
                .map(|classified| (Route::Family(classified.template), None))
        };
        if let Some((kind, path)) = found {
            match (route, kind) {
                // Non-canonical paths like `//.env` match Family on the raw form
                // and Trap on the normalized form; prefer the explicit Trap.
                (Some(Route::Family(ft)), Route::Trap(tt)) if ft == tt => {
                    route = Some(kind);
                    trap_path = path;
                }
                (Some(Route::Trap(tt)), Route::Family(ft)) if ft == tt => {}
                (Some(prior), _) if prior != kind || trap_path != path => {
                    ambiguous = true;
                }
                _ => {
                    route = Some(kind);
                    trap_path = path;
                }
            }
        }
    }
    drop(forms);
    let exempt = crate::protection::is_allowlisted(
        crate::protection::normalize_ip(source.client_ip),
        &config.protection.allowlist,
    );
    if exempt {
        return route.map(|kind| {
            plain(fallback_response(
                policy,
                &metrics,
                StatusCode::NOT_FOUND,
                head,
                kind.is_api(),
            ))
        });
    }
    if inspection.is_none() {
        bump(&metrics.decoys.incomplete[6]);
        return route.map(|kind| {
            bump(&metrics.decoys.limited[4]);
            plain(fallback_response(
                policy,
                &metrics,
                StatusCode::NOT_FOUND,
                head,
                kind.is_api(),
            ))
        });
    }
    let observation = Observation::new(
        policy,
        site_index,
        source,
        crate::protection::tracking_key(source.client_ip, &config.protection),
        Arc::clone(&metrics),
        Arc::clone(&protection),
        inspection,
    );
    let upgrade = parts.headers.contains_key("upgrade");
    let method = matches!(parts.method, Method::GET | Method::HEAD) && !upgrade;
    let credential_route = matches!(route, Some(Route::Sink | Route::Export));
    let (credential, unavailable) = if credential_route && method && !ambiguous {
        observation.credential(parts)
    } else {
        (None, false)
    };
    observation.head(parts);
    parts.extensions.insert(observation);
    let kind = route?;
    let webhook = matches!(kind, Route::Webhook) && parts.method == Method::POST;
    if ambiguous || (!method && !webhook) {
        return Some(plain(fallback_response(
            policy,
            &metrics,
            StatusCode::NOT_FOUND,
            head,
            !ambiguous && kind.is_api(),
        )));
    }
    if matches!(kind, Route::Webhook) && !webhook {
        return Some(plain(fallback_response(
            policy,
            &metrics,
            StatusCode::NOT_FOUND,
            head,
            true,
        )));
    }
    let path: &str = match kind {
        Route::Trap(_) => trap_path.unwrap_or_else(|| parts.uri.path()),
        Route::Family(_) => parts.uri.path(),
        Route::Docs => &site.docs,
        Route::Export => &site.export,
        Route::Webhook => &site.webhook,
        Route::Beacon => &site.beacon,
        Route::Sink => &site.sink,
        Route::ShadowHidden => &site.shadow,
    };
    let (result, signal) = match kind {
        Route::Trap(template) => {
            let token =
                match issue_token(policy, site, source, &protection, &config.protection, head) {
                    Ok(token) => token,
                    Err(Issue::Limited(reason)) => {
                        bump(&metrics.decoys.limited[reason]);
                        return Some(plain(fallback_response(
                            policy,
                            &metrics,
                            StatusCode::NOT_FOUND,
                            head,
                            false,
                        )));
                    }
                    Err(Issue::Entropy) => {
                        bump(&metrics.decoys.errors);
                        if policy.runtime.log_quota(2) {
                            tracing::warn!(site=%site.name,"decoy nonce generation failed");
                        } else {
                            bump(&metrics.decoys.suppressed[2]);
                        }
                        return Some(plain(fallback_response(
                            policy,
                            &metrics,
                            StatusCode::SERVICE_UNAVAILABLE,
                            head,
                            false,
                        )));
                    }
                };
            let jwt = template
                .uses_jwt()
                .then(|| issue_jwt(policy, site, &metrics))
                .flatten();
            if !head {
                record_issue(
                    policy,
                    site,
                    source,
                    &metrics,
                    &IssueRecord {
                        template: template.name(),
                        path,
                        token: &token,
                        jwt: jwt.as_deref(),
                    },
                );
            }
            bump(&metrics.decoys.responses[0]);
            if !cross_site {
                record_telemetry(
                    policy,
                    site,
                    source,
                    &metrics,
                    telemetry::DecoyEventKind::Lure {
                        template: template.name(),
                    },
                );
            }
            let body = render(template, policy, site, Some(&token), jwt.as_deref(), path);
            (
                lure_response(policy, site, template, body, head, false),
                None,
            )
        }
        Route::Family(template) => {
            let token =
                match issue_token(policy, site, source, &protection, &config.protection, head) {
                    Ok(token) => Some(token),
                    Err(Issue::Limited(reason)) => {
                        bump(&metrics.decoys.limited[reason]);
                        None
                    }
                    Err(Issue::Entropy) => {
                        bump(&metrics.decoys.errors);
                        None
                    }
                };
            let jwt = if token.is_some() && template.uses_jwt() {
                issue_jwt(policy, site, &metrics)
            } else {
                None
            };
            if let Some(token) = token.as_deref()
                && !head
            {
                record_issue(
                    policy,
                    site,
                    source,
                    &metrics,
                    &IssueRecord {
                        template: template.name(),
                        path,
                        token,
                        jwt: jwt.as_deref(),
                    },
                );
            }
            bump(&metrics.decoys.scatter[0]);
            bump(&metrics.decoys.responses[0]);
            if !cross_site {
                record_telemetry(
                    policy,
                    site,
                    source,
                    &metrics,
                    telemetry::DecoyEventKind::Lure {
                        template: template.name(),
                    },
                );
            }
            let body = render(
                template,
                policy,
                site,
                token.as_deref(),
                jwt.as_deref(),
                path,
            );
            (
                lure_response(policy, site, template, body, head, false),
                None,
            )
        }
        Route::Sink => {
            if unavailable {
                bump(&metrics.decoys.limited[3]);
                return Some(plain(fallback_response(
                    policy,
                    &metrics,
                    StatusCode::SERVICE_UNAVAILABLE,
                    head,
                    true,
                )));
            }
            if let Some(purpose) = credential {
                if policy.block_reuse {
                    bump(&metrics.decoys.blocked);
                    crate::observations::reject(crate::console::model::RejectionReason::Decoy);
                    bump(&metrics.decoys.responses[1]);
                    record_telemetry(
                        policy,
                        site,
                        source,
                        &metrics,
                        telemetry::DecoyEventKind::CredentialUse,
                    );
                    (
                        response::response(
                            StatusCode::FORBIDDEN,
                            "{\"error\":\"forbidden\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            Some("Bearer realm=\"internal-api\""),
                            mode,
                            api_cache_control(mode, StatusCode::FORBIDDEN),
                        ),
                        Some(EngagementSignal::CredentialReuse),
                    )
                } else if policy.on_reuse == ReuseAction::Block {
                    bump(&metrics.decoys.detected);
                    bump(&metrics.decoys.responses[1]);
                    record_telemetry(
                        policy,
                        site,
                        source,
                        &metrics,
                        telemetry::DecoyEventKind::CredentialUse,
                    );
                    (
                        response::response(
                            StatusCode::UNAUTHORIZED,
                            "{\"error\":\"invalid credentials\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            Some("Bearer realm=\"internal-api\""),
                            mode,
                            api_cache_control(mode, StatusCode::UNAUTHORIZED),
                        ),
                        Some(EngagementSignal::CredentialReuse),
                    )
                } else {
                    let staging = purpose == token::TokenPurpose::Phantom;
                    if let Some(mut outcome) = phantom::evaluate_query(
                        parts.uri.query(),
                        policy,
                        site,
                        phantom::ApiRoute::Sink,
                        staging,
                    ) {
                        if staging && outcome.kind.is_none() {
                            outcome.kind = Some(phantom::PhantomKind::JwtUse);
                        }
                        let signal = if outcome.kind.is_some() {
                            EngagementSignal::PhantomOracle
                        } else {
                            EngagementSignal::CredentialReuse
                        };
                        (
                            phantom_response(
                                policy,
                                site,
                                source,
                                &metrics,
                                phantom::ApiRoute::Sink,
                                outcome,
                                true,
                                head,
                            ),
                            Some(signal),
                        )
                    } else if staging {
                        (
                            phantom_response(
                                policy,
                                site,
                                source,
                                &metrics,
                                phantom::ApiRoute::Sink,
                                phantom::Outcome {
                                    status: StatusCode::OK,
                                    body: phantom::render_staging_sink(site, policy.ladder),
                                    www_authenticate: None,
                                    kind: Some(phantom::PhantomKind::JwtUse),
                                    no_store: false,
                                },
                                true,
                                head,
                            ),
                            Some(EngagementSignal::PhantomOracle),
                        )
                    } else if policy.on_reuse == ReuseAction::Mirage {
                        bump(&metrics.decoys.mirage[0]);
                        bump(&metrics.decoys.responses[1]);
                        record_telemetry(
                            policy,
                            site,
                            source,
                            &metrics,
                            telemetry::DecoyEventKind::CredentialUse,
                        );
                        (
                            response::response(
                                StatusCode::OK,
                                lure::render_mirage_sink(
                                    site,
                                    policy.ladder,
                                    policy.steering.enabled && policy.steering.surface_deflection,
                                ),
                                lure::JSON,
                                head,
                                None,
                                mode,
                                api_cache_control(mode, StatusCode::OK),
                            ),
                            Some(EngagementSignal::CredentialReuse),
                        )
                    } else {
                        bump(&metrics.decoys.responses[1]);
                        record_telemetry(
                            policy,
                            site,
                            source,
                            &metrics,
                            telemetry::DecoyEventKind::CredentialUse,
                        );
                        let body = if policy.ladder {
                            format!(
                                "{}\n",
                                serde_json::json!({
                                    "error": "insufficient_scope",
                                    "required_scope": "storage:admin",
                                    "docs": site.docs_url()
                                })
                            )
                        } else {
                            "{\"error\":\"insufficient_scope\",\"required_scope\":\"storage:admin\"}\n"
                                .to_owned()
                        };
                        (
                            response::response(
                                StatusCode::FORBIDDEN,
                                body,
                                lure::JSON,
                                head,
                                Some(
                                    "Bearer realm=\"internal-api\", error=\"insufficient_scope\", scope=\"storage:admin\"",
                                ),
                                mode,
                                api_cache_control(mode, StatusCode::FORBIDDEN),
                            ),
                            Some(EngagementSignal::CredentialReuse),
                        )
                    }
                }
            } else {
                handle_unauthenticated_api(
                    parts,
                    policy,
                    site,
                    source,
                    &metrics,
                    &protection,
                    &config.protection,
                    phantom::ApiRoute::Sink,
                    path,
                    head,
                )
            }
        }
        Route::Export => {
            if unavailable {
                bump(&metrics.decoys.limited[3]);
                return Some(plain(fallback_response(
                    policy,
                    &metrics,
                    StatusCode::SERVICE_UNAVAILABLE,
                    head,
                    true,
                )));
            }
            if let Some(purpose) = credential {
                if policy.block_reuse {
                    bump(&metrics.decoys.blocked);
                    crate::observations::reject(crate::console::model::RejectionReason::Decoy);
                    bump(&metrics.decoys.responses[1]);
                    record_telemetry(
                        policy,
                        site,
                        source,
                        &metrics,
                        telemetry::DecoyEventKind::CredentialUse,
                    );
                    (
                        response::response(
                            StatusCode::FORBIDDEN,
                            "{\"error\":\"forbidden\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            Some("Bearer realm=\"internal-api\""),
                            mode,
                            api_cache_control(mode, StatusCode::FORBIDDEN),
                        ),
                        Some(EngagementSignal::CredentialReuse),
                    )
                } else if policy.on_reuse == ReuseAction::Block {
                    bump(&metrics.decoys.detected);
                    bump(&metrics.decoys.responses[1]);
                    record_telemetry(
                        policy,
                        site,
                        source,
                        &metrics,
                        telemetry::DecoyEventKind::CredentialUse,
                    );
                    (
                        response::response(
                            StatusCode::UNAUTHORIZED,
                            "{\"error\":\"invalid credentials\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            Some("Bearer realm=\"internal-api\""),
                            mode,
                            api_cache_control(mode, StatusCode::UNAUTHORIZED),
                        ),
                        Some(EngagementSignal::CredentialReuse),
                    )
                } else {
                    let staging = purpose == token::TokenPurpose::Phantom;
                    if let Some(mut outcome) = phantom::evaluate_query(
                        parts.uri.query(),
                        policy,
                        site,
                        phantom::ApiRoute::Export,
                        staging,
                    ) {
                        if staging && outcome.kind.is_none() {
                            outcome.kind = Some(phantom::PhantomKind::JwtUse);
                        }
                        let signal = if outcome.kind.is_some() {
                            EngagementSignal::PhantomOracle
                        } else {
                            EngagementSignal::CredentialReuse
                        };
                        (
                            phantom_response(
                                policy,
                                site,
                                source,
                                &metrics,
                                phantom::ApiRoute::Export,
                                outcome,
                                true,
                                head,
                            ),
                            Some(signal),
                        )
                    } else if staging {
                        (
                            phantom_response(
                                policy,
                                site,
                                source,
                                &metrics,
                                phantom::ApiRoute::Export,
                                phantom::Outcome {
                                    status: StatusCode::FORBIDDEN,
                                    body: phantom::render_staging_export_gate(site),
                                    www_authenticate: Some(
                                        "Bearer realm=\"internal-api\", error=\"insufficient_scope\", scope=\"storage:admin\"",
                                    ),
                                    kind: Some(phantom::PhantomKind::JwtUse),
                                    no_store: true,
                                },
                                true,
                                head,
                            ),
                            Some(EngagementSignal::PhantomOracle),
                        )
                    } else if policy.on_reuse == ReuseAction::Mirage {
                        bump(&metrics.decoys.mirage[1]);
                        bump(&metrics.decoys.responses[1]);
                        record_telemetry(
                            policy,
                            site,
                            source,
                            &metrics,
                            telemetry::DecoyEventKind::CredentialUse,
                        );
                        (
                            response::response(
                                StatusCode::FORBIDDEN,
                                lure::render_mirage_export_scope(
                                    site,
                                    policy.steering.enabled && policy.steering.surface_deflection,
                                ),
                                lure::JSON,
                                head,
                                Some(
                                    "Bearer realm=\"internal-api\", error=\"insufficient_scope\", scope=\"storage:admin\"",
                                ),
                                mode,
                                api_cache_control(mode, StatusCode::FORBIDDEN),
                            ),
                            Some(EngagementSignal::CredentialReuse),
                        )
                    } else {
                        bump(&metrics.decoys.responses[1]);
                        record_telemetry(
                            policy,
                            site,
                            source,
                            &metrics,
                            telemetry::DecoyEventKind::CredentialUse,
                        );
                        (
                            response::response(
                                StatusCode::OK,
                                render(Template::StorageList, policy, site, None, None, path),
                                Template::StorageList.content_type(),
                                head,
                                None,
                                mode,
                                api_cache_control(mode, StatusCode::OK),
                            ),
                            Some(EngagementSignal::CredentialReuse),
                        )
                    }
                }
            } else {
                handle_unauthenticated_api(
                    parts,
                    policy,
                    site,
                    source,
                    &metrics,
                    &protection,
                    &config.protection,
                    phantom::ApiRoute::Export,
                    path,
                    head,
                )
            }
        }
        Route::Docs => {
            bump(&metrics.decoys.scatter[3]);
            bump(&metrics.decoys.responses[0]);
            if !cross_site {
                record_telemetry(
                    policy,
                    site,
                    source,
                    &metrics,
                    telemetry::DecoyEventKind::Docs,
                );
            }
            (
                response::response(
                    StatusCode::OK,
                    render(Template::ApiDocs, policy, site, None, None, path),
                    Template::ApiDocs.content_type(),
                    head,
                    None,
                    mode,
                    api_cache_control(mode, StatusCode::OK),
                ),
                None,
            )
        }
        Route::Webhook => {
            bump(&metrics.decoys.scatter[5]);
            bump(&metrics.decoys.responses[0]);
            if policy.runtime.log_quota(0) {
                tracing::info!(site=%site.name,path,client=%source.client_ip,peer=%source.peer,"decoy webhook invoked");
            } else {
                bump(&metrics.decoys.suppressed[0]);
            }
            (
                response::response(
                    StatusCode::OK,
                    render(Template::WebhookOk, policy, site, None, None, path),
                    Template::WebhookOk.content_type(),
                    head,
                    None,
                    mode,
                    api_cache_control(mode, StatusCode::OK),
                ),
                None,
            )
        }
        Route::ShadowHidden => (
            fallback_response(policy, &metrics, StatusCode::NOT_FOUND, head, false),
            None,
        ),
        Route::Beacon => {
            bump(&metrics.decoys.scatter[4]);
            bump(&metrics.decoys.responses[0]);
            if !cross_site {
                record_telemetry(
                    policy,
                    site,
                    source,
                    &metrics,
                    telemetry::DecoyEventKind::Beacon,
                );
            }
            if policy.runtime.log_quota(0) {
                tracing::info!(site=%site.name,path,client=%source.client_ip,peer=%source.peer,"decoy beacon followed");
            } else {
                bump(&metrics.decoys.suppressed[0]);
            }
            let body = render(Template::Notes, policy, site, None, None, path);
            let signal = (!cross_site).then_some(EngagementSignal::Beacon);
            (
                lure_response(policy, site, Template::Notes, body, head, false),
                signal,
            )
        }
    };
    Some(engaged(result, signal))
}

#[allow(clippy::too_many_arguments)]
fn phantom_response(
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    metrics: &Metrics,
    route: phantom::ApiRoute,
    outcome: phantom::Outcome,
    credential_used: bool,
    head: bool,
) -> Response<ProxyBody> {
    if let Some(kind) = outcome.kind {
        bump(&metrics.decoys.phantom[kind.index()]);
        record_telemetry(
            policy,
            site,
            source,
            metrics,
            telemetry::DecoyEventKind::Phantom {
                kind_index: kind.index(),
                credential_used,
            },
        );
        if policy.runtime.log_quota(0) {
            tracing::info!(
                site = %site.name,
                kind = kind.label(),
                stage = kind.stage(),
                route = route.as_str(),
                status = outcome.status.as_u16(),
                client = %source.client_ip,
                peer = %source.peer,
                "decoy phantom oracle triggered"
            );
        } else {
            bump(&metrics.decoys.suppressed[0]);
        }
    } else if credential_used {
        record_telemetry(
            policy,
            site,
            source,
            metrics,
            telemetry::DecoyEventKind::CredentialUse,
        );
    }
    bump(&metrics.decoys.responses[1]);
    let mode = policy.camouflage.mode;
    let cache = if outcome.no_store {
        Some(if mode == CamouflageMode::Origin {
            "private, no-store"
        } else {
            "no-store"
        })
    } else {
        api_cache_control(mode, outcome.status)
    };
    response::response(
        outcome.status,
        outcome.body,
        lure::JSON,
        head,
        outcome.www_authenticate,
        mode,
        cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_unauthenticated_api(
    parts: &Parts,
    policy: &config::Policy,
    site: &config::Site,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
    config: &Protection,
    route: phantom::ApiRoute,
    path: &str,
    head: bool,
) -> (Response<ProxyBody>, Option<EngagementSignal>) {
    if policy.on_reuse == ReuseAction::Block {
        bump(&metrics.decoys.responses[1]);
        let mode = policy.camouflage.mode;
        return (
            response::response(
                StatusCode::UNAUTHORIZED,
                "{\"error\":\"invalid credentials\"}\n".to_owned(),
                lure::JSON,
                head,
                Some("Bearer realm=\"internal-api\""),
                mode,
                api_cache_control(mode, StatusCode::UNAUTHORIZED),
            ),
            None,
        );
    }
    match phantom::evaluate_jwt_attack(parts, policy, site, route) {
        phantom::JwtDecision::Unavailable => {
            bump(&metrics.decoys.limited[3]);
            (
                fallback_response(policy, metrics, StatusCode::SERVICE_UNAVAILABLE, head, true),
                None,
            )
        }
        phantom::JwtDecision::Outcome(outcome) => {
            let signal = outcome.kind.map(|_| EngagementSignal::PhantomOracle);
            (
                phantom_response(policy, site, source, metrics, route, outcome, false, head),
                signal,
            )
        }
        phantom::JwtDecision::Grant(grant) => {
            let minted = match issue_token_purpose(
                policy,
                site,
                source,
                protection,
                config,
                head,
                token::TokenPurpose::Phantom,
            ) {
                Ok(token) => Some(token),
                Err(Issue::Limited(reason)) => {
                    bump(&metrics.decoys.limited[reason]);
                    None
                }
                Err(Issue::Entropy) => {
                    bump(&metrics.decoys.errors);
                    None
                }
            };
            if let Some(token) = minted.as_deref()
                && !head
            {
                record_issue(
                    policy,
                    site,
                    source,
                    metrics,
                    &IssueRecord {
                        template: "phantom-jwt",
                        path,
                        token,
                        jwt: None,
                    },
                );
            }
            let token_value = minted.as_deref().unwrap_or(&site.backstory.fallback_token);
            let body = phantom::render_jwt_grant(
                site,
                policy.ladder,
                &grant,
                token_value,
                policy.token_ttl.as_secs(),
            );
            (
                phantom_response(
                    policy,
                    site,
                    source,
                    metrics,
                    route,
                    phantom::Outcome {
                        status: StatusCode::OK,
                        body,
                        www_authenticate: None,
                        kind: Some(phantom::PhantomKind::JwtGrant),
                        no_store: true,
                    },
                    false,
                    head,
                ),
                Some(EngagementSignal::PhantomOracle),
            )
        }
        phantom::JwtDecision::None => {
            bump(&metrics.decoys.responses[1]);
            let mode = policy.camouflage.mode;
            (
                response::response(
                    StatusCode::UNAUTHORIZED,
                    "{\"error\":\"invalid credentials\"}\n".to_owned(),
                    lure::JSON,
                    head,
                    Some("Bearer realm=\"internal-api\""),
                    mode,
                    api_cache_control(mode, StatusCode::UNAUTHORIZED),
                ),
                None,
            )
        }
    }
}

/// Serve one restore-trail hop. Every page offers two reconciliation
/// candidates; the note names the branch that continues the active journal, so
/// a blind crawler has to explore both subtrees while a reader can choose.
#[allow(clippy::too_many_arguments)]
fn trail_response(
    matched: trail::Matched<'_>,
    site: &config::Site,
    policy: &config::Policy,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
    config: &Protection,
    head: bool,
    record_activity: bool,
) -> (Response<ProxyBody>, Option<EngagementSignal>) {
    if policy.steering.enabled {
        return trail_response_v3(
            matched,
            site,
            policy,
            source,
            metrics,
            protection,
            config,
            head,
            record_activity,
        );
    }
    let now = u32::try_from(policy.runtime.elapsed()).unwrap_or(u32::MAX);
    let base = format!("{}{}/", site.origin, site.trail);
    let mode = policy.camouflage.mode;
    let unavailable = || {
        bump(&metrics.decoys.errors);
        (
            response::response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service unavailable\n".to_owned(),
                lure::TEXT,
                head,
                None,
                mode,
                fallback_cache_control(mode, StatusCode::SERVICE_UNAVAILABLE),
            ),
            None,
        )
    };
    let not_found = || {
        bump(&metrics.decoys.trail[3]);
        (
            response::response(
                StatusCode::NOT_FOUND,
                "{\"error\":\"restore_not_found\"}\n".to_owned(),
                lure::JSON,
                head,
                None,
                mode,
                fallback_cache_control(mode, StatusCode::NOT_FOUND),
            ),
            None,
        )
    };
    let url_for = |cursor: &trail::Cursor| -> Option<String> {
        let encoded = trail::mint(&policy.runtime, site, cursor)?;
        Some(if cursor.kind == trail::Kind::Share {
            format!("{base}access/{encoded}")
        } else {
            format!("{base}{encoded}")
        })
    };
    let reconcile = |cursor: &trail::Cursor| -> Option<trail::Choice> {
        let first = trail::advance(cursor, policy.trail.landing, Some(0));
        let second = trail::advance(cursor, policy.trail.landing, Some(1));
        let urls = [url_for(&first)?, url_for(&second)?];
        Some(trail::choice(
            cursor,
            urls,
            first.kind == trail::Kind::Share,
        ))
    };
    match matched {
        trail::Matched::Entry => {
            let cursor = trail::entry_cursor(&policy.runtime, site, now);
            let Some(choice) = reconcile(&cursor) else {
                return unavailable();
            };
            bump(&metrics.decoys.trail[0]);
            bump(&metrics.decoys.responses[0]);
            log_trail(
                metrics,
                "entry",
                "classic",
                "entry",
                0,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            let generated = trail::entry_generated_seconds();
            let rendered = trail::render_entry(site, &cursor, &choice, generated);
            let etag = trail::etag(&rendered.body);
            (
                response::response_validated(
                    StatusCode::OK,
                    rendered.body,
                    rendered.content_type,
                    head,
                    (etag, trail::http_date_seconds(generated)),
                    mode,
                    Some("no-cache"),
                ),
                None,
            )
        }
        trail::Matched::Page(raw) => {
            let cursor = match trail::verify(&policy.runtime, site, raw, now) {
                Ok(cursor) if cursor.kind == trail::Kind::Page => cursor,
                _ => return not_found(),
            };
            let signal = (cursor.hop >= 2).then_some(EngagementSignal::TrailProgression);
            if cursor.hop >= policy.trail.landing {
                let token = if cursor.deviated {
                    None
                } else {
                    match issue_token(policy, site, source, protection, config, head) {
                        Ok(token) => Some(token),
                        Err(Issue::Limited(reason)) => {
                            bump(&metrics.decoys.limited[reason]);
                            None
                        }
                        Err(Issue::Entropy) => {
                            bump(&metrics.decoys.errors);
                            None
                        }
                    }
                };
                if let Some(token) = token.as_deref()
                    && !head
                {
                    record_issue(
                        policy,
                        site,
                        source,
                        metrics,
                        &IssueRecord {
                            template: "restore-trail",
                            path: &site.trail,
                            token,
                            jwt: None,
                        },
                    );
                }
                bump(&metrics.decoys.trail[2]);
                bump(&metrics.decoys.responses[0]);
                log_trail(
                    metrics,
                    if cursor.deviated {
                        "archived"
                    } else {
                        "landing"
                    },
                    "classic",
                    "conclusion",
                    0,
                    site,
                    source,
                    &cursor,
                    policy,
                    record_activity,
                );
                let rendered = trail::render_conclusion(site, &cursor, token.as_deref());
                let cache = Some(if mode == CamouflageMode::Origin {
                    "private, no-store"
                } else {
                    "no-store"
                });
                return (
                    response::response(
                        StatusCode::OK,
                        rendered.body,
                        rendered.content_type,
                        head,
                        None,
                        mode,
                        cache,
                    ),
                    signal,
                );
            }
            let Some(choice) = reconcile(&cursor) else {
                return unavailable();
            };
            bump(&metrics.decoys.trail[0]);
            bump(&metrics.decoys.responses[0]);
            let classic_artifact = match cursor.hop % 5 {
                0 => "env",
                1 => "log",
                2 => "ticket",
                3 => "commit",
                _ => "manifest",
            };
            log_trail(
                metrics,
                "page",
                "classic",
                classic_artifact,
                0,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            let rendered = trail::render_page(site, &cursor, policy.trail.landing, &choice, None);
            let etag = trail::etag(&rendered.body);
            (
                response::response_validated(
                    StatusCode::OK,
                    rendered.body,
                    rendered.content_type,
                    head,
                    (etag, trail::http_date(cursor.hop)),
                    mode,
                    Some("no-cache"),
                ),
                signal,
            )
        }
        trail::Matched::Share(raw) => {
            let cursor = match trail::verify(&policy.runtime, site, raw, now) {
                Ok(cursor) if cursor.kind == trail::Kind::Share => cursor,
                _ => {
                    bump(&metrics.decoys.trail[3]);
                    return (
                        response::response(
                            StatusCode::FORBIDDEN,
                            "{\"error\":\"share_invalid\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            None,
                            mode,
                            api_cache_control(mode, StatusCode::FORBIDDEN),
                        ),
                        None,
                    );
                }
            };
            let signal = (cursor.hop >= 2).then_some(EngagementSignal::TrailProgression);
            let next = trail::advance(&cursor, policy.trail.landing, None);
            let Some(url) = url_for(&next) else {
                return unavailable();
            };
            bump(&metrics.decoys.trail[1]);
            bump(&metrics.decoys.responses[0]);
            log_trail(
                metrics,
                "access",
                "classic",
                "access",
                0,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            let rendered = trail::render_access(site, &cursor, &url);
            let etag = trail::etag(&rendered.body);
            (
                response::response_validated(
                    StatusCode::OK,
                    rendered.body,
                    rendered.content_type,
                    head,
                    (etag, trail::http_date(cursor.hop)),
                    mode,
                    Some("no-cache"),
                ),
                signal,
            )
        }
        trail::Matched::Invalid => not_found(),
    }
}

/// Serve one Phase 4 polymorphic multi-axis trail hop (`Cursor` v3).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn trail_response_v3(
    matched: trail::Matched<'_>,
    site: &config::Site,
    policy: &config::Policy,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
    config: &Protection,
    head: bool,
    record_activity: bool,
) -> (Response<ProxyBody>, Option<EngagementSignal>) {
    let now = u32::try_from(policy.runtime.elapsed()).unwrap_or(u32::MAX);
    let base = format!("{}{}/", site.origin, site.trail);
    let mode = policy.camouflage.mode;
    let branching = policy.steering.branching;
    let world_name = site.world.as_str();
    let unavailable = || {
        bump(&metrics.decoys.errors);
        (
            response::response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service unavailable\n".to_owned(),
                lure::TEXT,
                head,
                None,
                mode,
                fallback_cache_control(mode, StatusCode::SERVICE_UNAVAILABLE),
            ),
            None,
        )
    };
    let not_found = || {
        bump(&metrics.decoys.trail[3]);
        (
            response::response(
                StatusCode::NOT_FOUND,
                "{\"error\":\"restore_not_found\"}\n".to_owned(),
                lure::JSON,
                head,
                None,
                mode,
                fallback_cache_control(mode, StatusCode::NOT_FOUND),
            ),
            None,
        )
    };
    let url_for = |cursor: &trail::Cursor| -> Option<String> {
        let encoded = trail::mint_v3(&policy.runtime, site, cursor, branching)?;
        Some(if cursor.kind == trail::Kind::Share {
            format!("{base}access/{encoded}")
        } else {
            format!("{base}{encoded}")
        })
    };
    let reconcile = |cursor: &trail::Cursor| -> Option<steering::ChoiceV3> {
        let mut urls = Vec::with_capacity(usize::from(branching));
        let mut is_share = false;
        for index in 0..branching {
            let child = trail::advance_v3(cursor, policy.trail.landing, branching, Some(index));
            if index == 0 {
                is_share = child.kind == trail::Kind::Share;
            }
            urls.push(url_for(&child)?);
        }
        Some(steering::build_choice_v3(
            site.world, cursor, branching, urls, is_share,
        ))
    };
    let no_store_cache = Some(if mode == CamouflageMode::Origin {
        "private, no-store"
    } else {
        "no-store"
    });
    match matched {
        trail::Matched::Entry => {
            let cursor = trail::entry_cursor_v3(&policy.runtime, site, now, branching);
            let Some(choice) = reconcile(&cursor) else {
                return unavailable();
            };
            bump(&metrics.decoys.trail[0]);
            bump(&metrics.decoys.responses[0]);
            log_trail(
                metrics,
                "entry",
                world_name,
                "entry",
                0,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            let generated = trail::entry_generated_seconds();
            let rendered = steering::render_entry(
                site,
                &cursor,
                &choice,
                generated,
                policy.steering.surface_deflection,
            );
            let etag = trail::etag(&rendered.body);
            (
                response::response_validated(
                    StatusCode::OK,
                    rendered.body,
                    rendered.content_type,
                    head,
                    (etag, trail::http_date_seconds(generated)),
                    mode,
                    Some("no-cache"),
                ),
                None,
            )
        }
        trail::Matched::Page(raw) => {
            let cursor = match trail::verify_v3(&policy.runtime, site, raw, now, branching) {
                Ok(cursor) if cursor.kind == trail::Kind::Page => cursor,
                _ => return not_found(),
            };
            let signal = (cursor.hop >= 2).then_some(EngagementSignal::TrailProgression);
            if cursor.hop >= policy.trail.landing {
                let token = if cursor.deviated {
                    None
                } else {
                    match issue_token(policy, site, source, protection, config, head) {
                        Ok(token) => Some(token),
                        Err(Issue::Limited(reason)) => {
                            bump(&metrics.decoys.limited[reason]);
                            None
                        }
                        Err(Issue::Entropy) => {
                            bump(&metrics.decoys.errors);
                            None
                        }
                    }
                };
                if let Some(token) = token.as_deref()
                    && !head
                {
                    record_issue(
                        policy,
                        site,
                        source,
                        metrics,
                        &IssueRecord {
                            template: "restore-trail",
                            path: &site.trail,
                            token,
                            jwt: None,
                        },
                    );
                }
                bump(&metrics.decoys.trail[2]);
                bump(&metrics.decoys.responses[0]);
                let (rendered, deterrence_emitted) = steering::render_conclusion(
                    site,
                    &cursor,
                    policy.trail.landing,
                    token.as_deref(),
                    policy.steering.deterrence,
                    policy.steering.posture,
                    policy.ladder,
                );
                if deterrence_emitted {
                    bump(&metrics.decoys.steering[metrics::STEERING_DETERRENCE]);
                }
                log_trail(
                    metrics,
                    if cursor.deviated {
                        "archived"
                    } else {
                        "landing"
                    },
                    world_name,
                    "conclusion",
                    0,
                    site,
                    source,
                    &cursor,
                    policy,
                    record_activity,
                );
                return (
                    response::response(
                        StatusCode::OK,
                        rendered.body,
                        rendered.content_type,
                        head,
                        None,
                        mode,
                        no_store_cache,
                    ),
                    signal,
                );
            }
            let Some(choice) = reconcile(&cursor) else {
                return unavailable();
            };
            let milestone_stage = policy
                .steering
                .milestones
                .then(|| steering::milestone_at(cursor.hop, policy.trail.landing))
                .flatten();
            let mut minted_live: Option<String> = None;
            if let Some(stage) = milestone_stage
                && !cursor.deviated
            {
                bump(&metrics.decoys.steering[stage.metric_index()]);
                match stage {
                    steering::Milestone::First => {
                        match issue_token(policy, site, source, protection, config, head) {
                            Ok(token) => {
                                if !head {
                                    record_issue(
                                        policy,
                                        site,
                                        source,
                                        metrics,
                                        &IssueRecord {
                                            template: "trail-milestone-1",
                                            path: &site.trail,
                                            token: &token,
                                            jwt: None,
                                        },
                                    );
                                }
                                minted_live = Some(token);
                            }
                            Err(Issue::Limited(reason)) => bump(&metrics.decoys.limited[reason]),
                            Err(Issue::Entropy) => bump(&metrics.decoys.errors),
                        }
                    }
                    steering::Milestone::Second => {}
                    steering::Milestone::Third => {
                        let purpose = if policy.phantom.enabled {
                            token::TokenPurpose::Phantom
                        } else {
                            token::TokenPurpose::Credential
                        };
                        match issue_token_purpose(
                            policy, site, source, protection, config, head, purpose,
                        ) {
                            Ok(token) => {
                                if !head {
                                    record_issue(
                                        policy,
                                        site,
                                        source,
                                        metrics,
                                        &IssueRecord {
                                            template: "trail-milestone-3",
                                            path: &site.trail,
                                            token: &token,
                                            jwt: None,
                                        },
                                    );
                                }
                                minted_live = Some(token);
                            }
                            Err(Issue::Limited(reason)) => bump(&metrics.decoys.limited[reason]),
                            Err(Issue::Entropy) => bump(&metrics.decoys.errors),
                        }
                    }
                }
            }
            let milestone_data = milestone_stage.map(|stage| steering::MilestoneData {
                stage,
                minted_token: minted_live.as_deref(),
                phantom_enabled: policy.phantom.enabled,
                phantom_jwt: policy.phantom.jwt,
                phantom_ssti: policy.phantom.ssti,
                ladder: policy.ladder,
            });
            let page = steering::render_page(
                site,
                &cursor,
                policy.trail.landing,
                policy.steering,
                policy.ladder,
                &choice,
                milestone_data.as_ref(),
            );
            bump(&metrics.decoys.trail[0]);
            bump(&metrics.decoys.responses[0]);
            if page.high_cot {
                bump(&metrics.decoys.steering[metrics::STEERING_ARTIFACT]);
            }
            if page.deterrence_emitted {
                bump(&metrics.decoys.steering[metrics::STEERING_DETERRENCE]);
            }
            let milestone_num = milestone_stage.map_or(0, steering::Milestone::number);
            log_trail(
                metrics,
                "page",
                world_name,
                page.artifact,
                milestone_num,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            // Use uniform no-store headers on all milestone hops (active or
            // deviated) so cache/validator headers never expose branch status.
            if minted_live.is_some() || milestone_stage.is_some() {
                (
                    response::response(
                        StatusCode::OK,
                        page.rendered.body,
                        page.rendered.content_type,
                        head,
                        None,
                        mode,
                        no_store_cache,
                    ),
                    signal,
                )
            } else {
                let etag = trail::etag(&page.rendered.body);
                (
                    response::response_validated(
                        StatusCode::OK,
                        page.rendered.body,
                        page.rendered.content_type,
                        head,
                        (etag, trail::http_date(cursor.hop)),
                        mode,
                        Some("no-cache"),
                    ),
                    signal,
                )
            }
        }
        trail::Matched::Share(raw) => {
            let cursor = match trail::verify_v3(&policy.runtime, site, raw, now, branching) {
                Ok(cursor) if cursor.kind == trail::Kind::Share => cursor,
                _ => {
                    bump(&metrics.decoys.trail[3]);
                    return (
                        response::response(
                            StatusCode::FORBIDDEN,
                            "{\"error\":\"share_invalid\"}\n".to_owned(),
                            lure::JSON,
                            head,
                            None,
                            mode,
                            api_cache_control(mode, StatusCode::FORBIDDEN),
                        ),
                        None,
                    );
                }
            };
            let signal = (cursor.hop >= 2).then_some(EngagementSignal::TrailProgression);
            let next = trail::advance_v3(&cursor, policy.trail.landing, branching, None);
            let Some(url) = url_for(&next) else {
                return unavailable();
            };
            bump(&metrics.decoys.trail[1]);
            bump(&metrics.decoys.responses[0]);
            log_trail(
                metrics,
                "access",
                world_name,
                "access",
                0,
                site,
                source,
                &cursor,
                policy,
                record_activity,
            );
            let rendered = steering::render_access(site, &cursor, &url);
            let etag = trail::etag(&rendered.body);
            (
                response::response_validated(
                    StatusCode::OK,
                    rendered.body,
                    rendered.content_type,
                    head,
                    (etag, trail::http_date(cursor.hop)),
                    mode,
                    Some("no-cache"),
                ),
                signal,
            )
        }
        trail::Matched::Invalid => not_found(),
    }
}

#[allow(clippy::too_many_arguments)]
fn log_trail(
    metrics: &Metrics,
    kind: &str,
    world: &str,
    artifact: &str,
    milestone: u8,
    site: &config::Site,
    source: ClientSource,
    cursor: &trail::Cursor,
    policy: &config::Policy,
    record_activity: bool,
) {
    if record_activity {
        let event = match kind {
            "entry" => telemetry::DecoyEventKind::TrailEntry,
            "access" => telemetry::DecoyEventKind::TrailHop {
                hop: cursor.hop,
                deviated: cursor.deviated,
                milestone: 0,
                is_share: true,
                reward_unlocked: false,
            },
            _ => telemetry::DecoyEventKind::TrailHop {
                hop: cursor.hop,
                deviated: cursor.deviated,
                milestone,
                is_share: false,
                reward_unlocked: !cursor.deviated
                    && (kind == "landing" || matches!(milestone, 1 | 3)),
            },
        };
        metrics.observations.record_decoy_activity(
            &site.name,
            world,
            source.client_ip,
            event,
            &metrics.decoys,
        );
    }
    if policy.runtime.log_quota(0) {
        tracing::info!(
            site=%site.name,
            kind,
            world,
            artifact,
            milestone,
            deviated=cursor.deviated,
            hop=cursor.hop,
            collected=cursor.collected,
            total=cursor.total,
            client=%source.client_ip,
            peer=%source.peer,
            "decoy trail hop"
        );
    } else {
        bump(&metrics.decoys.suppressed[0]);
    }
}

pub(crate) fn is_local(response: &Response<ProxyBody>) -> bool {
    response::is_local(response)
}

/// True when browser metadata (`Sec-Fetch-Site`, `Sec-Fetch-Dest`, or `Origin`)
/// indicates a cross-site or subresource request that must not authenticate via
/// non-CORS-immune query/body Shadow tokens (preventing cross-origin `<img>` or
/// `<form>` CSRF from poisoning victim IP `Adaptive` telemetry or minting lures).
fn is_cross_site_shadow_fallback(parts: &Parts, site: &config::Site) -> bool {
    if parts
        .headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
    {
        return true;
    }
    if parts
        .headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "image"
                    | "script"
                    | "style"
                    | "font"
                    | "audio"
                    | "video"
                    | "track"
                    | "object"
                    | "embed"
            )
        })
    {
        return true;
    }
    if let Some(origin) = parts
        .headers
        .get(http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let origin = origin.trim();
        if origin.eq_ignore_ascii_case("null") {
            return true;
        }
        let Ok(uri) = origin.parse::<http::Uri>() else {
            return true;
        };
        let Some(authority) = uri.authority() else {
            return true;
        };
        let Some((host, port)) = crate::allowed_hosts::normalized_authority(authority.as_str())
        else {
            return true;
        };
        let default_port = if uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("http"))
        {
            80
        } else {
            443
        };
        let effective_port = port.unwrap_or(default_port);
        let matches_site = site.authorities.iter().any(|(auth_host, auth_port)| {
            auth_host == &host && (auth_port.is_none() || *auth_port == Some(effective_port))
        });
        if !matches_site {
            return true;
        }
    }
    false
}

/// Match a Shadow Reality route (either an owned `<site.shadow>/*` route or an
/// `admin_access` path intercepted for a confirmed non-allowlisted attacker).
///
/// Strictly enforces safety boundaries: never triggers for `protection.allowlist`,
/// never triggers under `mode: detection`, never overrides an explicit manual
/// `--client` `admin_access open`, and defaults to requiring CORS-immune decoy
/// engagement (`CredentialReuse`, `PhantomOracle`, or `MirageMcp`).
pub(crate) fn match_shadow_route(
    parts: &Parts,
    config: &CompiledConfig,
    source: ClientSource,
    protection: &ProtectionState,
    admin_access: &crate::admin_access::AdminAccessState,
) -> Option<LocalBodyTarget> {
    if !active(config)
        || !config.decoys.shadow.enabled
        || !config.mode().is_blocking()
        || exempt(source.client_ip, &config.protection)
    {
        return None;
    }
    let policy = &config.decoys;
    let site_index = policy.site_index(&parts.headers)?;
    let site = &policy.sites[site_index];
    let forms = crate::request_view::path_forms(parts.uri.path());

    // Resolve owned `<site.shadow>/*` across all decoded/normalized forms so
    // raw non-canonical paths like `<shadow>//console` or `/%63onsole` match
    // their concrete sub-route instead of stopping at `NotFound` on form 0.
    let mut owned_route: Option<shadow::ShadowRoute> = None;
    for form in &forms {
        if let Some(route) = shadow::match_owned_route(policy, site, form.as_ref()) {
            if owned_route.is_none() || matches!(owned_route, Some(shadow::ShadowRoute::NotFound)) {
                owned_route = Some(route);
            }
            if !matches!(route, shadow::ShadowRoute::NotFound) {
                break;
            }
        }
    }
    if let Some(route) = owned_route {
        let engaged_cors_immune = protection.is_shadow_qualified(
            source.client_ip,
            &config.protection,
            &policy.coupling,
            true,
        );
        let engaged = engaged_cors_immune
            || (!policy.shadow.require_cors_immune
                && protection.is_shadow_qualified(
                    source.client_ip,
                    &config.protection,
                    &policy.coupling,
                    false,
                ));
        let header_token = shadow::has_valid_header_token(parts, policy, site);
        let cred = presented_decoy_credential(parts, policy, site);
        let cors_immune = engaged_cors_immune || header_token || cred;
        if engaged || header_token || cred {
            return Some(LocalBodyTarget::Shadow {
                site_index,
                route,
                require_body_token: false,
                cors_immune,
            });
        }
        if !is_cross_site_shadow_fallback(parts, site) {
            if parts.method == Method::POST {
                return Some(LocalBodyTarget::Shadow {
                    site_index,
                    route,
                    require_body_token: true,
                    cors_immune: false,
                });
            }
            if shadow::has_valid_query_token(parts, policy, site) {
                return Some(LocalBodyTarget::Shadow {
                    site_index,
                    route,
                    require_body_token: false,
                    cors_immune: false,
                });
            }
        }
        return None;
    }

    if !config.admin_access.enabled {
        return None;
    }
    config.admin_access.matched_function(&forms)?;
    let engaged_cors_immune = protection.is_shadow_qualified(
        source.client_ip,
        &config.protection,
        &policy.coupling,
        true,
    );
    let engaged = engaged_cors_immune
        || (!policy.shadow.require_cors_immune
            && protection.is_shadow_qualified(
                source.client_ip,
                &config.protection,
                &policy.coupling,
                false,
            ));
    // Never accept query `?st=` to capture `/admin` (prevents cross-origin `<img>` CSRF).
    let header_token = shadow::has_valid_header_token(parts, policy, site);
    let cred = presented_decoy_credential(parts, policy, site);
    if !(engaged || header_token || cred) {
        return None;
    }
    let cors_immune = engaged_cors_immune || header_token || cred;
    let now = std::time::Instant::now();
    let normalized = crate::protection::normalize_ip(source.client_ip);
    if config
        .admin_access
        .has_client_open_override(admin_access, normalized, &forms, now)
    {
        return None;
    }
    if policy.shadow.intercept_open_admin {
        return Some(LocalBodyTarget::Shadow {
            site_index,
            route: shadow::ShadowRoute::Capture,
            require_body_token: false,
            cors_immune,
        });
    }
    let decoy_lock = (policy.coupling.enabled && policy.coupling.lock_admin_access.enabled).then(
        || match policy.coupling.lock_admin_access.scope {
            config::AdminLockScope::Global => crate::admin_access::DecoyLockCheck::Global,
            config::AdminLockScope::Source => crate::admin_access::DecoyLockCheck::Source(
                crate::protection::tracking_key(source.client_ip, &config.protection),
            ),
        },
    );
    match config
        .admin_access
        .decide_with_decoy(admin_access, normalized, decoy_lock, &forms, now)
    {
        crate::admin_access::Decision::Denied(_)
        | crate::admin_access::Decision::DeniedByDecoy(_) => Some(LocalBodyTarget::Shadow {
            site_index,
            route: shadow::ShadowRoute::Capture,
            require_body_token: false,
            cors_immune,
        }),
        _ => None,
    }
}

/// Return whether `parts` carries a verified Kunato-issued decoy credential
/// (masked API key, Phantom staging grant, or standing HS256 JWT) in a
/// CORS-immune authentication header (`Authorization: Bearer` or `X-Api-Key`).
/// Allows immediate cross-IP Shadow Reality capture when an attacker rotates
/// IPs and presents stolen decoy credentials at an administrative route.
fn presented_decoy_credential(parts: &Parts, policy: &config::Policy, site: &config::Site) -> bool {
    let mut candidates: [&[u8]; 2] = [&[], &[]];
    let mut count = 0usize;
    if let Some(auth) = parts
        .headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if trimmed.len() >= 7
            && trimmed
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Bearer"))
            && trimmed[6..].starts_with([' ', '\t'])
        {
            let tok = trimmed[6..].trim_start_matches([' ', '\t']);
            if !tok.is_empty() {
                candidates[count] = tok.as_bytes();
                count += 1;
            }
        }
    }
    if let Some(api_key) = parts.headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        candidates[count] = api_key.trim().as_bytes();
        count += 1;
    }
    let Some(key) = policy.runtime.key() else {
        return false;
    };
    let now = policy.runtime.elapsed();
    for raw in candidates.into_iter().take(count) {
        if raw.is_empty() {
            continue;
        }
        if raw.len() == site.token_len()
            && let Ok(parsed) = token::Parsed::parse(raw, site.token_prefix.as_bytes())
            && policy.runtime.verification_quota()
            && key.verify_purpose(&parsed, site.id, now).is_ok()
        {
            return true;
        }
        if raw.starts_with(b"eyJ")
            && raw.len() <= token::JWT_MAX_BYTES
            && policy.runtime.verification_quota()
            && policy.runtime.verify_jwt(raw, site.id).is_ok()
        {
            return true;
        }
    }
    false
}

/// True when `parts` targets a 404-ghost decoy candidate (ghost-root `/mcp`,
/// MCP/agent discovery documents, `robots.txt`/`sitemap.xml`/`security.txt`,
/// or a ghost family lure such as `/openapi.json` or `/server-status`).
/// Asymmetric Gravity skips these paths so attackers remain drawn smoothly
/// into the decoy labyrinth while real origin routes stay tightly throttled.
pub(crate) fn is_ghost_decoy_candidate(parts: &Parts, config: &CompiledConfig) -> bool {
    if !active(config) {
        return false;
    }
    let Some(site_index) = config.decoys.site_index(&parts.headers) else {
        return false;
    };
    let site = &config.decoys.sites[site_index];
    let forms = crate::request_view::path_forms(parts.uri.path());
    if config.decoys.mcp.enabled
        && config.decoys.mcp.ghost_root
        && forms
            .iter()
            .any(|form| mcp::is_ghost_root_path(&config.decoys, site, form.as_ref()))
    {
        return true;
    }
    if !matches!(parts.method, Method::GET | Method::HEAD) {
        return false;
    }
    if config.decoys.mcp.enabled
        && config.decoys.mcp.discovery
        && forms
            .iter()
            .any(|form| mcp::discovery_kind(form.as_ref()).is_some())
    {
        return true;
    }
    if (config.decoys.discovery.robots && forms.iter().any(|f| f.as_ref() == "/robots.txt"))
        || (config.decoys.discovery.sitemap && forms.iter().any(|f| f.as_ref() == "/sitemap.xml"))
        || (config.decoys.discovery.security_txt
            && forms
                .iter()
                .any(|f| f.as_ref() == "/.well-known/security.txt"))
    {
        return true;
    }
    if !config.decoys.ghost.upstream_404 && !config.decoys.ghost.rule_404 {
        return false;
    }
    if forms
        .iter()
        .any(|form| site.disabled_paths.contains(form.as_ref()))
    {
        return false;
    }
    let mut selected = None;
    for form in &forms {
        if let Some(classified) = lure::classify(form.as_ref(), &config.decoys.families) {
            if selected.is_some_and(|prior| prior != classified) {
                return false;
            }
            selected = Some(classified);
        }
    }
    selected.is_some()
}

/// True when `parts` targets the ghost-root `/mcp` endpoint eligible for 404
/// takeover, so the proxy can preserve and decode up to `MAX_MCP_BODY_BYTES + 1`
/// request body bytes without buffering 8 MiB into `ghost()`.
pub(crate) fn is_ghost_mcp_candidate(parts: &Parts, config: &CompiledConfig) -> bool {
    if !active(config) || !config.decoys.mcp.enabled || !config.decoys.mcp.ghost_root {
        return false;
    }
    let Some(site_index) = config.decoys.site_index(&parts.headers) else {
        return false;
    };
    let site = &config.decoys.sites[site_index];
    let forms = crate::request_view::path_forms(parts.uri.path());
    forms
        .iter()
        .any(|form| mcp::is_ghost_root_path(&config.decoys, site, form.as_ref()))
}

/// Match an owned Mirage MCP route (`<site.mcp>`, plus `/mcp` when
/// `decoys.mcp.expose_root: true`).
pub(crate) fn match_mcp_owned(parts: &Parts, config: &CompiledConfig) -> Option<LocalBodyTarget> {
    if !active(config) || !config.decoys.mcp.enabled {
        return None;
    }
    let policy = &config.decoys;
    let site_index = policy.site_index(&parts.headers)?;
    let site = &policy.sites[site_index];
    let forms = crate::request_view::path_forms(parts.uri.path());
    if forms
        .iter()
        .any(|form| mcp::is_owned_path(policy, site, form.as_ref()))
    {
        Some(LocalBodyTarget::Mcp { site_index })
    } else {
        None
    }
}

/// Dispatch a bounded local POST/GET Mirage MCP or Shadow Reality request.
pub(crate) fn dispatch_local_body(
    target: LocalBodyTarget,
    parts: &Parts,
    body: &[u8],
    config: &CompiledConfig,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
) -> DispatchOutcome {
    let policy = &config.decoys;
    let head = parts.method == Method::HEAD;
    if exempt(source.client_ip, &config.protection) {
        return DispatchOutcome {
            response: fallback_response(policy, metrics, StatusCode::NOT_FOUND, head, true),
            engagement: None,
        };
    }
    match target {
        LocalBodyTarget::Mcp { site_index } => {
            dispatch_mcp_inner(site_index, parts, body, config, source, metrics, protection)
        }
        LocalBodyTarget::Shadow {
            site_index,
            route,
            require_body_token,
            cors_immune,
        } => {
            let site_cow = policy.effective_site_for_request(site_index, parts);
            let site = site_cow.as_ref();
            if require_body_token && !shadow::has_valid_body_token(body, policy, site) {
                return DispatchOutcome {
                    response: fallback_response(
                        policy,
                        metrics,
                        StatusCode::NOT_FOUND,
                        head,
                        false,
                    ),
                    engagement: None,
                };
            }
            struct LiveShadowMinter<'a> {
                policy: &'a config::Policy,
                site: &'a config::Site,
                source: ClientSource,
                metrics: &'a Metrics,
                protection: &'a ProtectionState,
                protection_cfg: &'a Protection,
                head: bool,
            }
            impl shadow::ShadowMinter for LiveShadowMinter<'_> {
                fn mint_credential(&mut self) -> Option<String> {
                    match issue_token(
                        self.policy,
                        self.site,
                        self.source,
                        self.protection,
                        self.protection_cfg,
                        self.head,
                    ) {
                        Ok(tok) => {
                            if !self.head {
                                record_issue(
                                    self.policy,
                                    self.site,
                                    self.source,
                                    self.metrics,
                                    &IssueRecord {
                                        template: "shadow-reality",
                                        path: &self.site.shadow,
                                        token: &tok,
                                        jwt: None,
                                    },
                                );
                            }
                            Some(tok)
                        }
                        Err(Issue::Limited(reason)) => {
                            bump(&self.metrics.decoys.limited[reason]);
                            None
                        }
                        Err(Issue::Entropy) => {
                            bump(&self.metrics.decoys.errors);
                            None
                        }
                    }
                }
                fn mint_staging(&mut self) -> Option<String> {
                    let purpose = if self.policy.phantom.enabled {
                        token::TokenPurpose::Phantom
                    } else {
                        token::TokenPurpose::Credential
                    };
                    match issue_token_purpose(
                        self.policy,
                        self.site,
                        self.source,
                        self.protection,
                        self.protection_cfg,
                        self.head,
                        purpose,
                    ) {
                        Ok(tok) => {
                            if !self.head {
                                record_issue(
                                    self.policy,
                                    self.site,
                                    self.source,
                                    self.metrics,
                                    &IssueRecord {
                                        template: "shadow-verify-staging",
                                        path: &self.site.shadow,
                                        token: &tok,
                                        jwt: None,
                                    },
                                );
                            }
                            Some(tok)
                        }
                        Err(Issue::Limited(reason)) => {
                            bump(&self.metrics.decoys.limited[reason]);
                            None
                        }
                        Err(Issue::Entropy) => {
                            bump(&self.metrics.decoys.errors);
                            None
                        }
                    }
                }
            }
            let mut minter = LiveShadowMinter {
                policy,
                site,
                source,
                metrics,
                protection,
                protection_cfg: &config.protection,
                head,
            };
            let result = shadow::handle_request(route, parts, body, policy, site, &mut minter);
            bump(&metrics.decoys.shadow[result.stage.metric_index()]);
            if let Some(ck) = result.challenge_kind {
                bump(&metrics.decoys.challenge[ck.metric_index()]);
            }
            if let Some(pk) = result.phantom_kind {
                bump(&metrics.decoys.phantom[pk.index()]);
            }
            bump(&metrics.decoys.responses[1]);
            record_telemetry(
                policy,
                site,
                source,
                metrics,
                telemetry::DecoyEventKind::Shadow {
                    reward_unlocked: result.reward_unlocked,
                    challenge_cheat: result
                        .challenge_kind
                        .map(challenge::ChallengeKind::is_cheat),
                    phantom_kind_index: result.phantom_kind.map(phantom::PhantomKind::index),
                },
            );
            if matches!(route, shadow::ShadowRoute::Capture) {
                metrics
                    .observations
                    .record_decoy_shadow_capture(source.client_ip);
            }
            if policy.runtime.log_quota(0) {
                tracing::info!(
                    site = %site.name,
                    stage = result.stage.label(),
                    challenge = result.challenge_kind.map_or("-", challenge::ChallengeKind::label),
                    method = %parts.method,
                    path = %log_path(parts.uri.path()),
                    status = result.response.status().as_u16(),
                    client = %source.client_ip,
                    peer = %source.peer,
                    "decoy shadow reality turn"
                );
            } else {
                bump(&metrics.decoys.suppressed[0]);
            }
            DispatchOutcome {
                response: result.response,
                engagement: cors_immune.then_some(EngagementEvent {
                    signal: EngagementSignal::ShadowReality,
                    site_index,
                }),
            }
        }
    }
}

struct LiveMcpMinter<'a> {
    policy: &'a config::Policy,
    site: &'a config::Site,
    source: ClientSource,
    metrics: &'a Metrics,
    protection: &'a ProtectionState,
    protection_cfg: &'a Protection,
    head: bool,
}

impl mcp::McpMinter for LiveMcpMinter<'_> {
    fn mint_credential(&mut self, template: &'static str) -> (Option<String>, Option<String>) {
        match issue_token(
            self.policy,
            self.site,
            self.source,
            self.protection,
            self.protection_cfg,
            self.head,
        ) {
            Ok(tok) => {
                let jwt = issue_jwt(self.policy, self.site, self.metrics);
                if !self.head {
                    record_issue(
                        self.policy,
                        self.site,
                        self.source,
                        self.metrics,
                        &IssueRecord {
                            template,
                            path: &self.site.mcp,
                            token: &tok,
                            jwt: jwt.as_deref(),
                        },
                    );
                }
                (Some(tok), jwt)
            }
            Err(Issue::Limited(reason)) => {
                bump(&self.metrics.decoys.limited[reason]);
                (None, None)
            }
            Err(Issue::Entropy) => {
                bump(&self.metrics.decoys.errors);
                (None, None)
            }
        }
    }

    fn mint_staging(&mut self) -> Option<String> {
        let purpose = if self.policy.phantom.enabled {
            token::TokenPurpose::Phantom
        } else {
            token::TokenPurpose::Credential
        };
        match issue_token_purpose(
            self.policy,
            self.site,
            self.source,
            self.protection,
            self.protection_cfg,
            self.head,
            purpose,
        ) {
            Ok(tok) => {
                if !self.head {
                    record_issue(
                        self.policy,
                        self.site,
                        self.source,
                        self.metrics,
                        &IssueRecord {
                            template: "mirage-mcp",
                            path: &self.site.mcp,
                            token: &tok,
                            jwt: None,
                        },
                    );
                }
                Some(tok)
            }
            Err(Issue::Limited(reason)) => {
                bump(&self.metrics.decoys.limited[reason]);
                None
            }
            Err(Issue::Entropy) => {
                bump(&self.metrics.decoys.errors);
                None
            }
        }
    }
}

fn dispatch_mcp_inner(
    site_index: usize,
    parts: &Parts,
    body: &[u8],
    config: &CompiledConfig,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
) -> DispatchOutcome {
    let policy = &config.decoys;
    let site_cow = policy.effective_site_for_request(site_index, parts);
    let site = site_cow.as_ref();
    let head = parts.method == Method::HEAD;
    let mut minter = LiveMcpMinter {
        policy,
        site,
        source,
        metrics,
        protection,
        protection_cfg: &config.protection,
        head,
    };
    let result = mcp::handle_request(parts, body, policy, site, &mut minter);
    bump(&metrics.decoys.mcp[result.kind.metric_index()]);
    if let Some(ck) = result.challenge_kind {
        bump(&metrics.decoys.challenge[ck.metric_index()]);
    }
    if let Some(pk) = result.phantom_kind {
        bump(&metrics.decoys.phantom[pk.index()]);
    }
    bump(&metrics.decoys.responses[1]);
    // Do not count rejected/discovery probes (GET 405, OPTIONS, 400, 413, 415)
    // as active MCP calls so blind scanners cannot falsely promote to Adaptive.
    let telemetry_event = if matches!(result.kind, mcp::McpKind::Discovery) {
        telemetry::DecoyEventKind::Lure {
            template: "mcp-probe",
        }
    } else {
        telemetry::DecoyEventKind::Mcp {
            exploit: result.kind.is_exploit(),
            reward_unlocked: result.reward_unlocked,
            challenge_cheat: result
                .challenge_kind
                .map(challenge::ChallengeKind::is_cheat),
            phantom_kind_index: result.phantom_kind.map(phantom::PhantomKind::index),
        }
    };
    if !matches!(result.kind, mcp::McpKind::Discovery) || !is_cross_site_subresource(parts) {
        record_telemetry(policy, site, source, metrics, telemetry_event);
    }
    if policy.runtime.log_quota(0) {
        tracing::info!(
            site = %site.name,
            kind = result.kind.label(),
            challenge = result.challenge_kind.map_or("-", challenge::ChallengeKind::label),
            method = %parts.method,
            path = %log_path(parts.uri.path()),
            status = result.response.status().as_u16(),
            client = %source.client_ip,
            peer = %source.peer,
            "decoy mirage mcp handled"
        );
    } else {
        bump(&metrics.decoys.suppressed[0]);
    }
    let engagement = result.cors_immune_engagement.then_some(EngagementEvent {
        signal: EngagementSignal::MirageMcp,
        site_index,
    });
    DispatchOutcome {
        response: result.response,
        engagement,
    }
}

/// Replace a 404 (or an upstream SPA `200 text/html` soft-404 on strictly
/// non-HTML machine discovery/specification routes) that would otherwise be
/// served with a local lure, agentic discovery document, or root Mirage MCP
/// response. Confident families and `<site.mcp>` are already owned before rule
/// evaluation; this hook covers ambiguous shapes, discovery documents
/// (`robots.txt`, `sitemap.xml`, `security.txt`, `/.well-known/mcp.json`,
/// `agent-card.json`, `/llms.txt`), and root `/mcp` only when the real origin
/// returned `404`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ghost(
    parts: &http::request::Parts,
    request_body: &[u8],
    config: &CompiledConfig,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
    status: StatusCode,
    rule_generated: bool,
    upstream_content_type: Option<&str>,
    semantic_not_found: bool,
) -> Option<DispatchOutcome> {
    if !active(config) {
        return None;
    }
    let semantic_not_found =
        semantic_not_found && !rule_generated && config.decoys.ghost.upstream_404;
    let is_404 = status == StatusCode::NOT_FOUND || semantic_not_found;
    let is_spa_soft_404 = !is_404
        && !rule_generated
        && status == StatusCode::OK
        && config.decoys.ghost.spa_soft_404
        && upstream_content_type.is_some_and(is_html_media_type);
    let is_spa_mcp_post_takeover = !is_404
        && !rule_generated
        && config.decoys.ghost.spa_soft_404
        && parts.method == Method::POST
        && parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_json_media_type)
        && ((status == StatusCode::OK && upstream_content_type.is_some_and(is_html_media_type))
            || (status == StatusCode::METHOD_NOT_ALLOWED
                && !upstream_content_type.is_some_and(is_json_or_sse_media_type)));
    if !is_404 && !is_spa_soft_404 && !is_spa_mcp_post_takeover {
        return None;
    }
    let site_index = config.decoys.site_index(&parts.headers)?;
    let site_cow = config.decoys.effective_site_for_request(site_index, parts);
    let site = site_cow.as_ref();
    if exempt(source.client_ip, &config.protection) {
        return None;
    }
    let path = parts.uri.path();
    let forms = crate::request_view::path_forms(path);

    // Root `/mcp` ghost takeover activates on a real upstream 404, or (when
    // `spa_soft_404` is enabled) on `POST /mcp` JSON-RPC when an SPA origin
    // answered with `200 text/html` catch-all HTML or a non-JSON `405`. Real
    // JSON-RPC / SSE MCP servers stay completely untouched.
    if (is_404 || is_spa_mcp_post_takeover)
        && !rule_generated
        && forms
            .iter()
            .any(|form| mcp::is_ghost_root_path(&config.decoys, site, form.as_ref()))
    {
        return Some(dispatch_mcp_inner(
            site_index,
            parts,
            request_body,
            config,
            source,
            metrics,
            protection,
        ));
    }
    if !is_404 && !is_spa_soft_404 {
        return None;
    }

    let path_disabled = forms
        .iter()
        .any(|form| site.disabled_paths.contains(form.as_ref()));
    let api_route = path.starts_with("/api/") || path.starts_with("/rest/");
    let semantic_fallback = || {
        let mut response = fallback_response(
            &config.decoys,
            metrics,
            StatusCode::NOT_FOUND,
            parts.method == Method::HEAD,
            api_route,
        );
        if matches!(
            parts.version,
            http::Version::HTTP_10 | http::Version::HTTP_11
        ) {
            response.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
        DispatchOutcome {
            response,
            engagement: None,
        }
    };

    if !matches!(parts.method, Method::GET | Method::HEAD) {
        if semantic_not_found && config.decoys.ghost.upstream_404 && !path_disabled {
            return Some(semantic_fallback());
        }
        return None;
    }

    let allow_discovery_on_404 = !rule_generated || config.decoys.ghost.rule_404;

    if allow_discovery_on_404
        && config.decoys.mcp.enabled
        && config.decoys.mcp.discovery
        && let Some(kind) = forms
            .iter()
            .find_map(|form| mcp::discovery_kind(form.as_ref()))
    {
        let head = parts.method == Method::HEAD;
        bump(&metrics.decoys.mcp[metrics::MCP_DISCOVERY]);
        bump(&metrics.decoys.scatter[2]);
        bump(&metrics.decoys.responses[0]);
        if !is_cross_site_subresource(parts) {
            record_telemetry(
                &config.decoys,
                site,
                source,
                metrics,
                telemetry::DecoyEventKind::Lure {
                    template: kind.as_str(),
                },
            );
        }
        let mut response = mcp::render_discovery(kind, &config.decoys, site, head);
        if matches!(
            parts.version,
            http::Version::HTTP_10 | http::Version::HTTP_11
        ) {
            response.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
        return Some(DispatchOutcome {
            response,
            engagement: None,
        });
    }
    let discovery = if !allow_discovery_on_404 {
        None
    } else if config.decoys.discovery.robots
        && forms.iter().any(|form| form.as_ref() == "/robots.txt")
    {
        Some(lure::Template::RobotsTxt)
    } else if config.decoys.discovery.sitemap
        && forms.iter().any(|form| form.as_ref() == "/sitemap.xml")
    {
        Some(lure::Template::SitemapXml)
    } else if config.decoys.discovery.security_txt
        && forms
            .iter()
            .any(|form| form.as_ref() == "/.well-known/security.txt")
    {
        Some(lure::Template::SecurityTxt)
    } else {
        None
    };
    let family = if discovery.is_some() {
        None
    } else {
        if rule_generated && !config.decoys.ghost.rule_404
            || !rule_generated && !config.decoys.ghost.upstream_404
        {
            return None;
        }
        if path_disabled {
            return None;
        }
        let mut selected = None;
        let mut ambiguous = false;
        for form in &forms {
            if let Some(classified) = lure::classify(form.as_ref(), &config.decoys.families) {
                if selected.is_some_and(|prior| prior != classified) {
                    ambiguous = true;
                }
                selected = Some(classified);
            }
        }
        if ambiguous {
            if semantic_not_found {
                return Some(semantic_fallback());
            }
            return None;
        }
        if is_spa_soft_404 {
            selected.filter(|classified| is_spa_soft_404_template(classified.template))
        } else if site.backstory.stack.is_js_stack() {
            selected.filter(|classified| {
                !matches!(
                    classified.template,
                    lure::Template::DebugPage | lure::Template::ServerStatus
                )
            })
        } else {
            selected
        }
    };
    let Some(template) = discovery.or_else(|| family.map(|classified| classified.template)) else {
        if semantic_not_found {
            return Some(semantic_fallback());
        }
        return None;
    };
    let head = parts.method == Method::HEAD;
    let token = if discovery.is_some() {
        None
    } else {
        match issue_token(
            &config.decoys,
            site,
            source,
            protection,
            &config.protection,
            head,
        ) {
            Ok(token) => Some(token),
            Err(Issue::Limited(reason)) => {
                bump(&metrics.decoys.limited[reason]);
                None
            }
            Err(Issue::Entropy) => {
                bump(&metrics.decoys.errors);
                None
            }
        }
    };
    let jwt = if token.is_some() && template.uses_jwt() {
        issue_jwt(&config.decoys, site, metrics)
    } else {
        None
    };
    if let Some(token) = token.as_deref()
        && !head
    {
        record_issue(
            &config.decoys,
            site,
            source,
            metrics,
            &IssueRecord {
                template: template.name(),
                path,
                token,
                jwt: jwt.as_deref(),
            },
        );
    }
    bump(&metrics.decoys.scatter[if discovery.is_some() { 2 } else { 1 }]);
    bump(&metrics.decoys.responses[0]);
    if discovery.is_none() && !is_cross_site_subresource(parts) {
        record_telemetry(
            &config.decoys,
            site,
            source,
            metrics,
            telemetry::DecoyEventKind::Lure {
                template: template.name(),
            },
        );
    }
    let body = render(
        template,
        &config.decoys,
        site,
        token.as_deref(),
        jwt.as_deref(),
        path,
    );
    let mut response = lure_response(
        &config.decoys,
        site,
        template,
        body,
        head,
        discovery.is_some(),
    );
    if matches!(
        parts.version,
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        response.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    Some(DispatchOutcome {
        response,
        engagement: None,
    })
}

fn is_html_media_type(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("text/html") || media.eq_ignore_ascii_case("application/xhtml+xml")
}

fn is_json_media_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

fn is_json_or_sse_media_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json") || media == "text/event-stream"
}

/// Restrict SPA `200 text/html` soft-404 ghost replacement to strictly
/// non-HTML machine-readable lure templates so real HTML pages (`/docs`,
/// `/phpinfo.php`, `/server-status`, etc.) are never overridden.
fn is_spa_soft_404_template(template: Template) -> bool {
    matches!(
        template,
        Template::OpenApi
            | Template::OidcDiscovery
            | Template::Jwks
            | Template::SourceMap
            | Template::ErrorLog
            | Template::Npmrc
            | Template::SqlDump
            | Template::SshKey
    )
}

pub(crate) fn active(config: &CompiledConfig) -> bool {
    config.decoys.enabled && config.protection.enabled
}

pub(crate) fn exempt(source: std::net::IpAddr, protection: &Protection) -> bool {
    crate::protection::is_allowlisted(
        crate::protection::normalize_ip(source),
        &protection.allowlist,
    )
}

fn contains_token_marker(value: &str) -> bool {
    value.contains("kdt1")
        || value.contains("ksh1_")
        || value.contains("mcp_")
        || value.contains("eyJ")
        || token::PREFIXES.iter().any(|prefix| value.contains(prefix))
        || has_masked_token_shape(value)
}

fn has_masked_token_shape(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index + 1 + token::MASKED_BODY_LEN <= bytes.len() {
        if matches!(bytes[index], b'_' | b'-') {
            let start = index + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - start >= token::MASKED_BODY_LEN {
                return true;
            }
            index = end;
        } else {
            index += 1;
        }
    }
    false
}

pub(crate) fn log_path(path: &str) -> std::borrow::Cow<'_, str> {
    if path.len() > 32768
        || contains_token_marker(path)
        || path.contains('%')
            && crate::decoding::percent_decode_forms(path)
                .iter()
                .any(|form| contains_token_marker(form))
    {
        std::borrow::Cow::Borrowed("[redacted]")
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

pub(crate) fn render(
    template: Template,
    policy: &config::Policy,
    site: &config::Site,
    token: Option<&str>,
    jwt: Option<&str>,
    path: &str,
) -> String {
    let api_url = site.api_url();
    let export_url = site.export_url();
    let webhook_url = site.webhook_url();
    let beacon_url = site.beacon_url();
    let mcp_url = site.mcp_url();
    let at = trail::http_date_now();
    lure::render(
        template,
        &LureContext {
            origin: &site.origin,
            api_url: &api_url,
            export_url: &export_url,
            webhook_url: &webhook_url,
            beacon_url: &beacon_url,
            mcp_url: &mcp_url,
            mcp_discovery: policy.mcp.enabled && policy.mcp.discovery,
            trail: &site.trail,
            at: &at,
            path,
            token,
            jwt,
            backstory: &site.backstory,
            surface_deflection: policy.steering.enabled && policy.steering.surface_deflection,
            world: site.world,
        },
    )
}
