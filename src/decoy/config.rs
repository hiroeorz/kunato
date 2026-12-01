use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderValue, Uri, header::HOST};
use serde::Deserialize;

use super::{
    Runtime,
    lure::{self, Backstory, Family},
    token,
};
use crate::allowed_hosts::AllowedHosts;

pub use super::lure::Template;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum ReuseAction {
    #[default]
    #[serde(rename = "LOG")]
    Log,
    #[serde(rename = "BLOCK")]
    Block,
    #[serde(rename = "MIRAGE")]
    Mirage,
}

impl ReuseAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "LOG",
            Self::Block => "BLOCK",
            Self::Mirage => "MIRAGE",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum OccurrenceAction {
    #[default]
    #[serde(rename = "LOG")]
    Log,
    #[serde(rename = "BLOCK")]
    Block,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CamouflageMode {
    #[default]
    Strict,
    Origin,
}

impl CamouflageMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Origin => "origin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotFoundStyle {
    Plain,
    Html,
    Json,
    Custom,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotFoundSpec {
    pub style: Option<NotFoundStyle>,
    pub content_type: Option<String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CamouflageSpec {
    pub mode: CamouflageMode,
    pub not_found: NotFoundSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotFound {
    pub content_type: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Camouflage {
    pub mode: CamouflageMode,
    pub not_found: NotFound,
}

const DEFAULT_HTML_404: &str = "<!doctype html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested resource was not found on this server.</p></body></html>\n";
const DEFAULT_PLAIN_404: &str = "not found\n";
const DEFAULT_JSON_404: &str = "{\"error\":\"not_found\"}\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    Dotenv,
    GitConfig,
    WordpressBackup,
    SpringEnv,
}

impl Preset {
    fn paths(self) -> &'static [(&'static str, Template)] {
        match self {
            Self::Dotenv => &[("/.env", Template::Dotenv)],
            Self::GitConfig => &[("/.git/config", Template::GitConfig)],
            Self::WordpressBackup => &[
                ("/wp-config.php.bak", Template::WpConfig),
                ("/wp-config.php.old", Template::WpConfig),
            ],
            Self::SpringEnv => &[("/actuator/env", Template::SpringEnv)],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Issuance {
    pub per_minute: u32,
    pub burst: u32,
    pub per_source_per_minute: u32,
    pub per_source_burst: u32,
}

impl Default for Issuance {
    fn default() -> Self {
        Self {
            per_minute: 60,
            burst: 10,
            per_source_per_minute: 6,
            per_source_burst: 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Verification {
    pub per_second: u32,
    pub burst: u32,
}

impl Default for Verification {
    fn default() -> Self {
        Self {
            per_second: 256,
            burst: 256,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Observation {
    pub body: bool,
}

impl Default for Observation {
    fn default() -> Self {
        Self { body: true }
    }
}

/// Replace a response that would already be a local or upstream 404 with a
/// lure. Both switches default off so an existing `decoys` block keeps its
/// previous routing behavior until the owner opts in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ghost {
    pub upstream_404: bool,
    pub rule_404: bool,
}

/// Synthesize well-known discovery documents only when the upstream has no
/// real document at that path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub robots: bool,
    pub sitemap: bool,
    pub security_txt: bool,
}

/// A multi-hop restore trail. Every hop is a signed cursor, so the server keeps
/// no trail state; `landing` is the hop that serves the conclusion document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Trail {
    pub enabled: bool,
    pub landing: u16,
}

impl Default for Trail {
    fn default() -> Self {
        Self {
            enabled: false,
            landing: 40,
        }
    }
}

/// Stateless Mirage Oracles on decoy-owned API routes (JWT auth-bypass ladder,
/// SQLi differential, bounded SSTI arithmetic/sandbox, and IDOR metadata).
/// Omitting the block keeps Phantom Oracles disabled for backward compatibility;
/// enabling the block enables all four oracles unless individually toggled off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Phantom {
    pub enabled: bool,
    pub jwt: bool,
    pub sqli: bool,
    pub ssti: bool,
    pub idor: bool,
}

impl Default for Phantom {
    fn default() -> Self {
        Self {
            enabled: false,
            jwt: true,
            sqli: true,
            ssti: true,
            idor: true,
        }
    }
}

impl Phantom {
    pub fn summary(self) -> String {
        if !self.enabled {
            return "off".to_owned();
        }
        let mut active = Vec::with_capacity(4);
        if self.jwt {
            active.push("jwt");
        }
        if self.sqli {
            active.push("sqli");
        }
        if self.ssti {
            active.push("ssti");
        }
        if self.idor {
            active.push("idor");
        }
        active.join(",")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathSpec {
    pub path: String,
    pub template: Template,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteSpec {
    pub name: String,
    pub origin: String,
    pub sink: String,
    /// Optional per-site credential prefix overriding the deterministic
    /// catalog entry (`4..=16` lowercase ASCII/digits ending in `_` or `-`).
    #[serde(default)]
    pub token_prefix: Option<String>,
    #[serde(default)]
    pub presets: Vec<Preset>,
    #[serde(default)]
    pub disabled_paths: Vec<String>,
    #[serde(default)]
    pub paths: Vec<PathSpec>,
    /// Additional exact authorities (host or host:port) that route to this
    /// site. The site identity and every rendered URL stay on the configured
    /// origin.
    #[serde(default)]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Spec {
    pub enabled: bool,
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub token_ttl: Duration,
    pub on_reuse: ReuseAction,
    pub on_occurrence: OccurrenceAction,
    pub camouflage: CamouflageSpec,
    /// Site used for a well-formed Host that matches no configured origin or
    /// alias. Omitted keeps strict origin matching.
    pub default_site: Option<String>,
    pub families: Vec<Family>,
    pub ghost: Ghost,
    pub discovery: Discovery,
    /// Serve the fake API documentation, export route, and unguessable beacon.
    pub ladder: bool,
    pub trail: Trail,
    pub phantom: Phantom,
    pub issuance: Issuance,
    pub verification: Verification,
    pub observation: Observation,
    pub sites: Vec<SiteSpec>,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            enabled: false,
            token_ttl: Duration::from_secs(1800),
            on_reuse: ReuseAction::Log,
            on_occurrence: OccurrenceAction::Log,
            camouflage: CamouflageSpec::default(),
            default_site: None,
            families: Vec::new(),
            ghost: Ghost::default(),
            discovery: Discovery::default(),
            ladder: false,
            trail: Trail::default(),
            phantom: Phantom::default(),
            issuance: Issuance::default(),
            verification: Verification::default(),
            observation: Observation::default(),
            sites: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct Site {
    pub name: String,
    pub origin: String,
    pub authority: (String, Option<u16>),
    pub authorities: Vec<(String, Option<u16>)>,
    pub id: [u8; 16],
    pub token_prefix: String,
    pub sink: String,
    pub docs: String,
    pub export: String,
    pub webhook: String,
    pub beacon: String,
    /// Restore-trail prefix, or empty when the trail is disabled.
    pub trail: String,
    pub backstory: Backstory,
    pub traps: BTreeMap<String, Template>,
    /// Preset paths removed explicitly. A family must not silently re-own one.
    pub disabled_paths: BTreeSet<String>,
}

impl Site {
    pub fn token_len(&self) -> usize {
        self.token_prefix.len() + token::MASKED_BODY_LEN
    }

    pub fn api_url(&self) -> String {
        format!("{}{}", self.origin, self.sink)
    }

    pub fn docs_url(&self) -> String {
        format!("{}{}", self.origin, self.docs)
    }

    pub fn export_url(&self) -> String {
        format!("{}{}", self.origin, self.export)
    }

    pub fn webhook_url(&self) -> String {
        format!("{}{}", self.origin, self.webhook)
    }

    pub fn beacon_url(&self) -> String {
        format!("{}{}", self.origin, self.beacon)
    }
}

#[derive(Debug)]
pub struct Policy {
    pub enabled: bool,
    pub token_ttl: Duration,
    pub on_reuse: ReuseAction,
    /// Effective reuse rejection: `on_reuse: BLOCK` in blocking mode only.
    pub block_reuse: bool,
    pub on_occurrence: OccurrenceAction,
    /// Effective occurrence rejection: `on_occurrence: BLOCK` in blocking mode.
    pub block_occurrence: bool,
    pub camouflage: Camouflage,
    pub families: Vec<Family>,
    pub ghost: Ghost,
    pub discovery: Discovery,
    pub ladder: bool,
    pub trail: Trail,
    pub phantom: Phantom,
    pub issuance: Issuance,
    pub verification: Verification,
    pub observation: Observation,
    pub sites: Vec<Site>,
    /// Index into `sites` for a Host that matches no explicit authority.
    pub default_site: Option<usize>,
    pub runtime: Arc<Runtime>,
}

impl Policy {
    #[allow(clippy::too_many_lines)]
    pub fn compile(
        spec: &Spec,
        allowed: Option<&AllowedHosts>,
        protection: bool,
        enforce_blocks: bool,
        issues: &mut Vec<String>,
    ) -> Self {
        let mut error = |reason: &str| issues.push(format!("decoys: {reason}"));
        if spec.enabled && spec.sites.is_empty() {
            error("enabled decoys require sites");
        }
        if spec.sites.len() > 16 {
            error("at most 16 sites are allowed");
        }
        if !(60..=86400).contains(&spec.token_ttl.as_secs()) || spec.token_ttl.subsec_nanos() != 0 {
            error("token_ttl must be whole seconds in 1m..24h");
        }
        let i = spec.issuance;
        if !(1..=6000).contains(&i.per_minute)
            || !(1..=600).contains(&i.per_source_per_minute)
            || !(1..=100).contains(&i.burst)
            || !(1..=100).contains(&i.per_source_burst)
            || i.per_source_per_minute > i.per_minute
            || i.per_source_burst > i.burst
        {
            error(
                "invalid issuance rates or bursts (global 1..6000/min, source 1..600/min, bursts 1..100; source cannot exceed global)",
            );
        }
        if !(1..=4096).contains(&spec.verification.per_second)
            || !(1..=4096).contains(&spec.verification.burst)
        {
            error("verification rate and burst must be in 1..4096");
        }
        if spec.families.len() > 16 {
            error("at most 16 families are allowed");
        }
        if spec.trail.enabled && !(4..=120).contains(&spec.trail.landing) {
            error("trail.landing must be in 4..=120");
        }
        if spec.phantom.enabled
            && !(spec.phantom.jwt || spec.phantom.sqli || spec.phantom.ssti || spec.phantom.idor)
        {
            error("phantom.enabled requires at least one oracle (jwt, sqli, ssti, or idor)");
        }
        let camouflage = compile_camouflage(&spec.camouflage, &mut error);
        let mut families = Vec::new();
        for family in &spec.families {
            if !families.contains(family) {
                families.push(*family);
            }
        }
        let mut sites = Vec::new();
        let mut names = BTreeSet::new();
        let mut origins = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut authorities = BTreeSet::new();
        for site in spec.sites.iter().take(16) {
            let Some(origin) = canonical_origin(&site.origin) else {
                error("invalid HTTPS origin");
                continue;
            };
            if !valid_name(&site.name) || !names.insert(site.name.clone()) {
                error("site names must be unique 1..64 ASCII name tokens");
            }
            if !origins.insert(origin.clone()) {
                error("duplicate site origin");
            }
            let Some(authority) = origin
                .strip_prefix("https://")
                .and_then(crate::allowed_hosts::normalized_authority)
            else {
                error("invalid site authority");
                continue;
            };
            if spec.enabled
                && allowed.is_some_and(|a| {
                    let raw = origin.strip_prefix("https://").unwrap_or("");
                    !a.matches(raw) && !(authority.1.is_none() && a.matches(&format!("{raw}:443")))
                })
            {
                error("site origin must be accepted by allowed_hosts");
            }
            let mut compiled_authorities = vec![authority.clone()];
            if !authorities.insert(authority.clone()) {
                error("duplicate site authority");
            }
            for alias in site.aliases.iter().take(16) {
                let Some(alias_authority) = crate::allowed_hosts::normalized_authority(alias)
                else {
                    error("aliases must be exact host or host:port authorities");
                    continue;
                };
                if spec.enabled && allowed.is_some_and(|a| !a.matches(alias)) {
                    error("site alias must be accepted by allowed_hosts");
                }
                if !authorities.insert(alias_authority.clone()) {
                    error("duplicate site alias or authority");
                }
                compiled_authorities.push(alias_authority);
            }
            let id = token::site_id(&site.name, &origin);
            if !ids.insert(id) {
                error("site identity collision");
            }
            let token_prefix = match &site.token_prefix {
                Some(prefix) => {
                    if !valid_token_prefix(prefix) {
                        error(
                            "token_prefix must be 4..=16 lowercase ASCII/digit/_/- bytes, contain at least two letters, end with '_' or '-', and avoid 'eyj'/'kdt1'",
                        );
                    }
                    prefix.clone()
                }
                None => token::default_prefix(id).to_owned(),
            };
            if !valid_path(&site.sink) {
                error("sink must be a canonical literal path of at most 512 bytes");
            }
            let mut traps = BTreeMap::new();
            let mut presets = Vec::new();
            for preset in site.presets.iter().take(32) {
                if presets.contains(preset) {
                    error("duplicate preset");
                }
                presets.push(*preset);
                for (path, template) in preset.paths() {
                    traps.insert((*path).to_owned(), *template);
                }
            }
            if site.presets.len() > 4 || site.paths.len() > 32 || site.disabled_paths.len() > 32 {
                error("too many preset or path entries");
            }
            let mut removed: BTreeSet<String> = BTreeSet::new();
            for path in site.disabled_paths.iter().take(32) {
                if !removed.insert(path.clone()) || traps.remove(path).is_none() {
                    error("disabled_paths must uniquely name preset paths");
                }
            }
            let mut local = BTreeSet::new();
            for path in site.paths.iter().take(32) {
                if !valid_path(&path.path)
                    || !local.insert(&path.path)
                    || removed.contains(&path.path)
                {
                    error("invalid, duplicate, or simultaneously disabled local path");
                }
                traps.insert(path.path.clone(), path.template);
            }
            if traps.is_empty() || traps.len() > 32 || traps.contains_key(&site.sink) {
                error("each site needs 1..32 traps disjoint from its sink");
            }
            let docs = lure::sibling(&site.sink, "docs");
            let export = lure::sibling(&site.sink, "export");
            let webhook = lure::sibling(&site.sink, "hook");
            let beacon = lure::beacon_path(id);
            for path in [&docs, &export, &webhook, &beacon] {
                if !valid_path(path) || path == &site.sink || traps.contains_key(path) {
                    error("derived server route collides with a configured route");
                }
            }
            let trail_prefix = lure::sibling(&site.sink, "restore");
            if spec.trail.enabled {
                let nested = format!("{trail_prefix}/");
                if !valid_path(&trail_prefix)
                    || trail_prefix == site.sink
                    || traps.contains_key(&trail_prefix)
                    || traps.keys().any(|path| path.starts_with(&nested))
                    || [&docs, &export, &webhook, &beacon]
                        .iter()
                        .any(|route| route.as_str() == trail_prefix)
                {
                    error("restore trail prefix collides with a configured route");
                }
            }
            let backstory = Backstory::new(&site.name, id, &token_prefix);
            let compiled = Site {
                name: site.name.clone(),
                origin,
                authority,
                authorities: compiled_authorities,
                id,
                token_prefix,
                sink: site.sink.clone(),
                docs,
                export,
                webhook,
                beacon,
                trail: if spec.trail.enabled {
                    trail_prefix
                } else {
                    String::new()
                },
                backstory,
                traps,
                disabled_paths: removed,
            };
            let token = format!(
                "{}{}",
                compiled.token_prefix,
                "0".repeat(token::MASKED_BODY_LEN)
            );
            let jwt = "0".repeat(256);
            let api_url = compiled.api_url();
            let export_url = compiled.export_url();
            let webhook_url = compiled.webhook_url();
            let beacon_url = compiled.beacon_url();
            let context = lure::LureContext {
                origin: &compiled.origin,
                api_url: &api_url,
                export_url: &export_url,
                webhook_url: &webhook_url,
                beacon_url: &beacon_url,
                trail: &compiled.trail,
                at: "Wed, 18 Nov 2026 04:41:00 GMT",
                path: "/sample",
                token: Some(&token),
                jwt: Some(&jwt),
                backstory: &compiled.backstory,
            };
            for template in compiled.traps.values() {
                if lure::render(*template, &context).len() > 4096 {
                    error("rendered template exceeds 4096 bytes");
                }
            }
            for family in &families {
                for path in representative_paths(*family) {
                    if let Some(classified) = lure::classify(path, &[*family])
                        && lure::render(classified.template, &context).len() > 4096
                    {
                        error("rendered family template exceeds 4096 bytes");
                    }
                }
            }
            sites.push(compiled);
        }
        if sites.iter().map(|s| s.traps.len()).sum::<usize>() > 128 {
            error("at most 128 traps are allowed across sites");
        }
        let default_site = match &spec.default_site {
            None => None,
            Some(name) => match sites.iter().position(|site| &site.name == name) {
                Some(index) => Some(index),
                None => {
                    error("default_site must name an enabled site");
                    None
                }
            },
        };
        let runtime = Arc::new(Runtime::new(spec.issuance, spec.verification));
        if spec.enabled && protection && runtime.ensure_key().is_err() {
            error("cannot initialize token signing key");
        }
        Self {
            enabled: spec.enabled,
            token_ttl: spec.token_ttl,
            on_reuse: spec.on_reuse,
            block_reuse: enforce_blocks && spec.on_reuse == ReuseAction::Block,
            on_occurrence: spec.on_occurrence,
            block_occurrence: enforce_blocks && spec.on_occurrence == OccurrenceAction::Block,
            camouflage,
            families,
            ghost: spec.ghost,
            discovery: spec.discovery,
            ladder: spec.ladder,
            trail: spec.trail,
            phantom: spec.phantom,
            issuance: spec.issuance,
            verification: spec.verification,
            observation: spec.observation,
            sites,
            default_site,
            runtime,
        }
    }

    pub fn site(&self, headers: &http::HeaderMap) -> Option<&Site> {
        self.resolve(headers).map(|(site, _)| site)
    }

    /// Resolve the site for a request. The second value is true when the
    /// configured `default_site` was used instead of an exact authority.
    pub fn resolve(&self, headers: &http::HeaderMap) -> Option<(&Site, bool)> {
        let raw = headers.get(HOST)?.to_str().ok()?;
        let (host, port) = crate::allowed_hosts::normalized_authority(raw)?;
        for site in &self.sites {
            if site
                .authorities
                .iter()
                .any(|(authority_host, authority_port)| {
                    authority_host == &host && authority_port.unwrap_or(443) == port.unwrap_or(443)
                })
            {
                return Some((site, false));
            }
        }
        self.default_site.map(|index| (&self.sites[index], true))
    }

    pub fn adopt_runtime(&mut self, prior: &Self, protection: bool) -> Result<(), &'static str> {
        if self.enabled && protection {
            prior.runtime.ensure_key()?;
        }
        self.runtime = Arc::clone(&prior.runtime);
        self.runtime.install(self.issuance, self.verification);
        Ok(())
    }
}

fn compile_camouflage(spec: &CamouflageSpec, error: &mut impl FnMut(&str)) -> Camouflage {
    let style = spec.not_found.style.unwrap_or(match spec.mode {
        CamouflageMode::Strict => NotFoundStyle::Plain,
        CamouflageMode::Origin => NotFoundStyle::Html,
    });
    let not_found = match style {
        NotFoundStyle::Plain => {
            if spec.not_found.content_type.is_some() || spec.not_found.body.is_some() {
                error("camouflage.not_found content_type and body require style: custom");
            }
            NotFound {
                content_type: lure::TEXT.to_owned(),
                body: DEFAULT_PLAIN_404.to_owned(),
            }
        }
        NotFoundStyle::Html => {
            if spec.not_found.content_type.is_some() || spec.not_found.body.is_some() {
                error("camouflage.not_found content_type and body require style: custom");
            }
            NotFound {
                content_type: lure::HTML.to_owned(),
                body: DEFAULT_HTML_404.to_owned(),
            }
        }
        NotFoundStyle::Json => {
            if spec.not_found.content_type.is_some() || spec.not_found.body.is_some() {
                error("camouflage.not_found content_type and body require style: custom");
            }
            NotFound {
                content_type: lure::JSON.to_owned(),
                body: DEFAULT_JSON_404.to_owned(),
            }
        }
        NotFoundStyle::Custom => {
            let content_type = match &spec.not_found.content_type {
                Some(raw) if valid_not_found_content_type(raw) => raw.clone(),
                _ => {
                    error(
                        "camouflage.not_found.content_type must be a valid text/plain, text/html, application/json, or application/xml header value of at most 128 bytes",
                    );
                    lure::TEXT.to_owned()
                }
            };
            let body = match &spec.not_found.body {
                Some(raw) if !raw.is_empty() && raw.len() <= 4096 => raw.clone(),
                _ => {
                    error("camouflage.not_found.body must be non-empty and at most 4096 bytes");
                    DEFAULT_PLAIN_404.to_owned()
                }
            };
            NotFound { content_type, body }
        }
    };
    Camouflage {
        mode: spec.mode,
        not_found,
    }
}

fn valid_not_found_content_type(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 128 || raw.contains(['\r', '\n']) {
        return false;
    }
    if HeaderValue::from_str(raw).is_err() {
        return false;
    }
    let media = raw.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("text/plain")
        || media.eq_ignore_ascii_case("text/html")
        || media.eq_ignore_ascii_case("application/json")
        || media.eq_ignore_ascii_case("application/xml")
}

fn valid_token_prefix(prefix: &str) -> bool {
    (4..=token::MAX_PREFIX_BYTES).contains(&prefix.len())
        && (prefix.ends_with('_') || prefix.ends_with('-'))
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        && prefix.bytes().filter(|b| b.is_ascii_lowercase()).count() >= 2
        && !prefix.starts_with("eyj")
        && !prefix.contains("kdt1")
}

fn representative_paths(family: Family) -> &'static [&'static str] {
    match family {
        Family::Env => &["/.env.production.bak"],
        Family::Vcs => &["/.git/HEAD"],
        Family::Backup => &["/wp-config.php.bak", "/backup.sql"],
        Family::Cloud => &["/.aws/credentials", "/.docker/config.json"],
        Family::Ssh => &["/.ssh/id_ed25519"],
        Family::Ci => &["/.github/workflows/deploy.yml"],
        Family::History => &["/.bash_history"],
        Family::Debug => &["/phpinfo.php"],
        Family::ApiDocs => &["/openapi.json"],
    }
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 512
        && !path.contains("//")
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'-' | b'.' | b'_' | b'~'))
        && !path.split('/').any(|s| s == "." || s == "..")
        && crate::decoding::normalize_path(path).is_none_or(|normal| normal == path)
}

pub(crate) fn canonical_origin(raw: &str) -> Option<String> {
    if raw.contains('#') || raw.len() > 512 {
        return None;
    }
    let uri: Uri = raw.parse().ok()?;
    if uri.scheme_str()? != "https"
        || uri
            .path_and_query()
            .is_some_and(|p| p.as_str() != "/" && !p.as_str().is_empty())
    {
        return None;
    }
    let (host, port) = crate::allowed_hosts::normalized_authority(uri.authority()?.as_str())?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Some(match port {
        Some(p) if p != 443 => format!("https://{host}:{p}"),
        _ => format!("https://{host}"),
    })
}
