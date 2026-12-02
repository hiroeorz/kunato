//! Bounded local deception and recognition of returned fictional credentials.

pub mod config;
pub mod lure;
pub mod metrics;
mod phantom;
mod response;
mod runtime;
mod scan;
mod steering;
pub mod telemetry;
#[cfg(test)]
mod tests;
mod token;
mod trail;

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
    /// Stateless Phantom Mirage Oracle triggered on `Route::Sink` or `Export`.
    PhantomOracle,
}

impl EngagementSignal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::TrailProgression => "trail",
            Self::CredentialReuse => "credential",
            Self::PhantomOracle => "phantom",
        }
    }

    /// True when the signal requires a custom auth header (`Authorization` or
    /// `X-Api-Key`) on a decoy-owned API route and therefore cannot be induced
    /// cross-origin by an `<img>` or `<form>`.
    pub(crate) fn is_cors_immune(self) -> bool {
        matches!(self, Self::CredentialReuse | Self::PhantomOracle)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Sink,
    Trap(Template),
    Family(Template),
    Docs,
    Export,
    Webhook,
    Beacon,
}

impl Route {
    fn is_api(self) -> bool {
        matches!(self, Self::Sink | Self::Docs | Self::Export | Self::Webhook)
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
    metrics
        .observations
        .decoy_detail(crate::observations::DecoyDetail {
            site: &site.name,
            credential_id: &token::id(token.as_bytes()),
            context: crate::console::model::DecoyContext::Issued,
            age_seconds: None,
            lure: Some(path),
            template: Some(template),
            source,
            blocked: false,
            incomplete: false,
        });
    let jwt_id = jwt.map_or_else(|| "-".to_owned(), |value| token::id(value.as_bytes()));
    if policy.runtime.log_quota(0) {
        tracing::info!(site=%site.name,template=template,path,client=%source.client_ip,peer=%source.peer,token_id=%token::id(token.as_bytes()),jwt_id=%jwt_id,lifetime_seconds=policy.token_ttl.as_secs(),"decoy credential issued");
    } else {
        bump(&metrics.decoys.suppressed[0]);
    }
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
    let site = &policy.sites[site_index];
    let head = parts.method == Method::HEAD;
    let mode = policy.camouflage.mode;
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
        );
        return Some(engaged(response, signal));
    }
    let mut route = None;
    let mut trap_path = None;
    let mut ambiguous = false;
    for form in &forms {
        let found: Option<(Route, Option<&str>)> = if form.as_ref() == site.sink {
            Some((Route::Sink, None))
        } else if policy.ladder && form.as_ref() == site.docs {
            Some((Route::Docs, None))
        } else if policy.ladder && form.as_ref() == site.export {
            Some((Route::Export, None))
        } else if policy.ladder && form.as_ref() == site.webhook {
            Some((Route::Webhook, None))
        } else if policy.ladder && form.as_ref() == site.beacon {
            Some((Route::Beacon, None))
        } else if let Some((path, template)) = site.traps.get_key_value(form.as_ref()) {
            Some((Route::Trap(*template), Some(path.as_str())))
        } else if site.disabled_paths.contains(form.as_ref()) {
            None
        } else {
            lure::classify(form.as_ref(), &policy.families)
                .filter(|classified| classified.confident)
                .map(|classified| (Route::Family(classified.template), None))
        };
        if let Some((kind, path)) = found {
            if route.is_some_and(|prior| prior != kind || trap_path != path) {
                ambiguous = true;
            }
            route = Some(kind);
            trap_path = path;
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
        site,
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
            record_telemetry(
                policy,
                site,
                source,
                &metrics,
                telemetry::DecoyEventKind::Lure {
                    template: template.name(),
                },
            );
            let body = render(
                template,
                site,
                policy.steering.enabled && policy.steering.surface_deflection,
                Some(&token),
                jwt.as_deref(),
                path,
            );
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
            record_telemetry(
                policy,
                site,
                source,
                &metrics,
                telemetry::DecoyEventKind::Lure {
                    template: template.name(),
                },
            );
            let body = render(
                template,
                site,
                policy.steering.enabled && policy.steering.surface_deflection,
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
                            render(
                                Template::StorageList,
                                site,
                                policy.steering.enabled && policy.steering.surface_deflection,
                                None,
                                None,
                                path,
                            ),
                            Template::StorageList.content_type(),
                            head,
                            None,
                            mode,
                            api_cache_control(mode, StatusCode::OK),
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
                                render(
                                    Template::StorageList,
                                    site,
                                    policy.steering.enabled && policy.steering.surface_deflection,
                                    None,
                                    None,
                                    path,
                                ),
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
            record_telemetry(
                policy,
                site,
                source,
                &metrics,
                telemetry::DecoyEventKind::Docs,
            );
            (
                response::response(
                    StatusCode::OK,
                    render(
                        Template::ApiDocs,
                        site,
                        policy.steering.enabled && policy.steering.surface_deflection,
                        None,
                        None,
                        path,
                    ),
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
                    render(
                        Template::WebhookOk,
                        site,
                        policy.steering.enabled && policy.steering.surface_deflection,
                        None,
                        None,
                        path,
                    ),
                    Template::WebhookOk.content_type(),
                    head,
                    None,
                    mode,
                    api_cache_control(mode, StatusCode::OK),
                ),
                None,
            )
        }
        Route::Beacon => {
            bump(&metrics.decoys.scatter[4]);
            bump(&metrics.decoys.responses[0]);
            record_telemetry(
                policy,
                site,
                source,
                &metrics,
                telemetry::DecoyEventKind::Beacon,
            );
            if policy.runtime.log_quota(0) {
                tracing::info!(site=%site.name,path,client=%source.client_ip,peer=%source.peer,"decoy beacon followed");
            } else {
                bump(&metrics.decoys.suppressed[0]);
            }
            let body = render(
                Template::Notes,
                site,
                policy.steering.enabled && policy.steering.surface_deflection,
                None,
                None,
                path,
            );
            (
                lure_response(policy, site, Template::Notes, body, head, false),
                Some(EngagementSignal::Beacon),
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
) -> (Response<ProxyBody>, Option<EngagementSignal>) {
    if policy.steering.enabled {
        return trail_response_v3(
            matched, site, policy, source, metrics, protection, config, head,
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
                metrics, "entry", "classic", "entry", 0, site, source, &cursor, policy,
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
                metrics, "access", "classic", "access", 0, site, source, &cursor, policy,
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
                metrics, "entry", world_name, "entry", 0, site, source, &cursor, policy,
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
            );
            if minted_live.is_some() {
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
                metrics, "access", world_name, "access", 0, site, source, &cursor, policy,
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
) {
    let event = match kind {
        "entry" => telemetry::DecoyEventKind::TrailEntry,
        "access" => telemetry::DecoyEventKind::TrailHop {
            hop: cursor.hop,
            deviated: cursor.deviated,
            milestone: 0,
            is_share: true,
        },
        _ => telemetry::DecoyEventKind::TrailHop {
            hop: cursor.hop,
            deviated: cursor.deviated,
            milestone,
            is_share: false,
        },
    };
    metrics.observations.record_decoy_activity(
        &site.name,
        world,
        source.client_ip,
        event,
        &metrics.decoys,
    );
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

/// Replace a 404 that would otherwise be served with a local lure. Confident
/// families are already owned before rule evaluation; this hook covers
/// ambiguous shapes, discovery documents, and any family route that reached a
/// 404 anyway. The request body is never read here.
pub(crate) fn ghost(
    parts: &http::request::Parts,
    config: &CompiledConfig,
    source: ClientSource,
    metrics: &Metrics,
    protection: &ProtectionState,
    status: StatusCode,
    rule_generated: bool,
) -> Option<Response<ProxyBody>> {
    if !active(config) || status != StatusCode::NOT_FOUND {
        return None;
    }
    if !matches!(parts.method, Method::GET | Method::HEAD) || parts.headers.contains_key("upgrade")
    {
        return None;
    }
    let (site, _fallback) = config.decoys.resolve(&parts.headers)?;
    if exempt(source.client_ip, &config.protection) {
        return None;
    }
    let path = parts.uri.path();
    let forms = crate::request_view::path_forms(path);
    let discovery = if config.decoys.discovery.robots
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
        let mut selected = None;
        let mut ambiguous = false;
        for form in &forms {
            if site.disabled_paths.contains(form.as_ref()) {
                continue;
            }
            if let Some(classified) = lure::classify(form.as_ref(), &config.decoys.families) {
                if selected.is_some_and(|prior| prior != classified) {
                    ambiguous = true;
                }
                selected = Some(classified);
            }
        }
        if ambiguous {
            return None;
        }
        selected
    };
    let template = discovery.or_else(|| family.map(|classified| classified.template))?;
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
    if discovery.is_none() {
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
        site,
        config.decoys.steering.enabled && config.decoys.steering.surface_deflection,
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
    Some(response)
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
    site: &config::Site,
    surface_deflection: bool,
    token: Option<&str>,
    jwt: Option<&str>,
    path: &str,
) -> String {
    let api_url = site.api_url();
    let export_url = site.export_url();
    let webhook_url = site.webhook_url();
    let beacon_url = site.beacon_url();
    let at = trail::http_date_now();
    lure::render(
        template,
        &LureContext {
            origin: &site.origin,
            api_url: &api_url,
            export_url: &export_url,
            webhook_url: &webhook_url,
            beacon_url: &beacon_url,
            trail: &site.trail,
            at: &at,
            path,
            token,
            jwt,
            backstory: &site.backstory,
            surface_deflection,
            world: site.world,
        },
    )
}
