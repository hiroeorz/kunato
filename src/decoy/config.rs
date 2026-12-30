use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderValue, Uri, header::HOST};
use serde::Deserialize;

/// Transport scheme observed on the client-facing listener, attached to
/// `http::request::Parts::extensions` so `camouflage.mode: origin` renders
/// lure URLs with the exact scheme clients used when hitting `default_site`
/// or an alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestScheme {
    Http,
    Https,
}

impl RequestScheme {
    pub(crate) fn from_scheme(scheme: &str) -> Self {
        if scheme.eq_ignore_ascii_case("http") {
            Self::Http
        } else {
            Self::Https
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

use super::{
    Runtime,
    lure::{self, Backstory, Family},
    token,
};
use crate::allowed_hosts::AllowedHosts;

pub use super::lure::Template;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum ReuseAction {
    #[serde(rename = "LOG")]
    Log,
    #[serde(rename = "BLOCK")]
    Block,
    #[default]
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
    Strict,
    #[default]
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
    NodeEnv,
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
            Self::NodeEnv => &[
                ("/.env.local", Template::Dotenv),
                ("/.npmrc", Template::Npmrc),
            ],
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
            per_minute: 120,
            burst: 24,
            per_source_per_minute: 20,
            per_source_burst: 8,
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

/// Replace a response that would already be a local or upstream 404 (or an
/// upstream SPA `200 text/html` soft-404 on strictly non-HTML machine discovery
/// and specification paths) with a lure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ghost {
    pub upstream_404: bool,
    pub rule_404: bool,
    /// Treat upstream `200 OK` responses whose `Content-Type` is HTML as a
    /// soft-404 for strictly non-HTML machine-readable discovery and spec
    /// documents (`robots.txt`, `sitemap.xml`, `security.txt`,
    /// `/.well-known/mcp.json`, `/.well-known/agent-card.json`, `/llms.txt`,
    /// `openapi.json`/`swagger.json`, `*.sql`, well-known SSH private keys).
    pub spa_soft_404: bool,
}

impl Default for Ghost {
    fn default() -> Self {
        Self {
            upstream_404: true,
            rule_404: true,
            spa_soft_404: true,
        }
    }
}

/// Synthesize well-known discovery documents only when the upstream has no
/// real document at that path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub robots: bool,
    pub sitemap: bool,
    pub security_txt: bool,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            robots: true,
            sitemap: true,
            security_txt: true,
        }
    }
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
            enabled: true,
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
            enabled: true,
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

/// Origin-only soft rate throttling applied while a source is actively engaged
/// in decoys. Decoy-owned routes bypass this bucket completely, and rejections
/// never increment hard rate-limit ban violations.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gravity {
    pub enabled: bool,
    pub requests_per_second: f64,
    pub burst: f64,
    /// Tighter origin-only refill rate once a source crosses Tier-2
    /// CORS-immune engagement (verified credential reuse, Phantom Oracle, or
    /// Mirage MCP). Defaults to `min(0.2, requests_per_second)`.
    pub confirmed_requests_per_second: Option<f64>,
    /// Tighter origin-only burst cap once a source crosses Tier-2 CORS-immune
    /// engagement. Defaults to `min(2.0, burst)`.
    pub confirmed_burst: Option<f64>,
    /// Extra Gravity token cost for mutating HTTP methods (`POST`, `PUT`,
    /// `PATCH`, `DELETE`) on real origin routes.
    pub mutation_cost: f64,
    /// Extra Gravity tokens deducted when an engaged source triggers a
    /// real-origin WAF rule block or structural rejection.
    pub block_penalty: f64,
    pub exempt_static: bool,
    /// Minimum bounded stealth tarpit delay applied to over-budget origin
    /// requests from decoy-engaged sources (`0s` disables tarpit delays).
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub tarpit_min_delay: Duration,
    /// Maximum bounded stealth tarpit delay (jittered per request between
    /// `tarpit_min_delay` and `tarpit_max_delay`, up to `10s`).
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub tarpit_max_delay: Duration,
    /// Number of consecutive over-budget origin requests absorbed via the
    /// bounded stealth delay before falling back to `429 Too Many Requests`.
    /// Defaults to `0` (fail-closed: apply the bounded delay before returning
    /// `429` without forwarding extra requests to upstream).
    pub tarpit_grace_requests: u8,
    /// Global concurrency cap for active tarpit sleeps (per-source concurrency
    /// is also capped at 2). When saturated, over-budget requests fall back
    /// immediately to `429` so tarpit sleeps can never exhaust connections.
    pub tarpit_max_concurrent: usize,
}

impl Default for Gravity {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 2.0,
            burst: 4.0,
            confirmed_requests_per_second: None,
            confirmed_burst: None,
            mutation_cost: 2.0,
            block_penalty: 2.0,
            exempt_static: true,
            tarpit_min_delay: Duration::from_millis(250),
            tarpit_max_delay: Duration::from_millis(1200),
            tarpit_grace_requests: 0,
            tarpit_max_concurrent: 32,
        }
    }
}

impl Gravity {
    /// Effective Tier-2 origin refill rate for CORS-immune engaged sources.
    pub fn effective_confirmed_rps(&self) -> f64 {
        self.confirmed_requests_per_second
            .unwrap_or_else(|| 0.2_f64.min(self.requests_per_second))
    }

    /// Effective Tier-2 origin burst cap for CORS-immune engaged sources.
    pub fn effective_confirmed_burst(&self) -> f64 {
        self.confirmed_burst
            .unwrap_or_else(|| 2.0_f64.min(self.burst))
    }
}

/// Conditional `SequenceKind::DecoyEngagement` continuity dimension. Deduplicated
/// to at most one contribution per `sequence.short_window`, so decoy-only
/// exploration never crosses `min_dimensions: 2` on its own. When `fast_ban`
/// is enabled, a Tier-2 CORS-immune engaged source that also triggers
/// `fast_ban_blocks` real-origin WAF blocks or structural rejections bypasses
/// `sequence.min_windows`.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CouplingSequence {
    pub enabled: bool,
    pub weight: f64,
    pub fast_ban: bool,
    pub fast_ban_blocks: u32,
}

impl Default for CouplingSequence {
    fn default() -> Self {
        Self {
            enabled: true,
            weight: 4.0,
            fast_ban: true,
            fast_ban_blocks: 4,
        }
    }
}

/// Response strategy when degrading the WAF block oracle for confirmed
/// Tier-2 CORS-immune attackers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OracleDegradationMode {
    /// Replace crisp `403` rule blocks with neutral application-like `200`/`422`
    /// responses plus optional backstory-consistent decoy breadcrumbs.
    #[default]
    Camouflage,
    /// Present a seamless Shadow Reality / Mirage MCP handoff on repeated
    /// real-origin blocks for confirmed attackers.
    Shadow,
}

impl OracleDegradationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Camouflage => "camouflage",
            Self::Shadow => "shadow",
        }
    }
}

/// Stateless WAF-oracle degradation for confirmed Tier-2 CORS-immune
/// attackers. Activates strictly on requests that already matched a blocking
/// WAF rule, replacing the binary `403` signal with ambiguous application-like
/// responses. Custom operational breadcrumb headers (`X-Ops-Gateway`,
/// `X-Diagnostic-Console`, `X-Api-Schema`) default off so degraded responses
/// remain indistinguishable from real origin responses under
/// `camouflage.mode: origin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OracleDegradation {
    pub enabled: bool,
    pub min_blocks: u32,
    pub mode: OracleDegradationMode,
    pub breadcrumb_headers: bool,
    /// Also activate oracle degradation for sources confirmed as iterative
    /// evasion probers (`behavior.probing` or `behavior.under_fire`) even
    /// before they reuse a decoy credential.
    pub on_probing: bool,
}

impl Default for OracleDegradation {
    fn default() -> Self {
        Self {
            enabled: true,
            min_blocks: 2,
            mode: OracleDegradationMode::Camouflage,
            breadcrumb_headers: false,
            on_probing: true,
        }
    }
}

/// Scope of automatic `admin_access` lockdown when a CORS-immune active decoy
/// signal fires.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdminLockScope {
    /// Lock `admin_access` functions only for the engaged source IP / IPv6 `/64`.
    #[default]
    Source,
    /// Lock `admin_access` functions for all non-allowlisted clients without an
    /// explicit manual `--client` open override.
    Global,
}

impl AdminLockScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Global => "global",
        }
    }
}

/// Opt-in tripwire integration with `admin_access`. Fires only on CORS-immune
/// active decoy signals (`CredentialReuse` and `PhantomOracle`) and uses an
/// isolated bounded lock lane that never consumes manual `max_overrides` slots
/// or overrides `protection.allowlist` / manual `--client` open overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminLockdown {
    pub enabled: bool,
    pub scope: AdminLockScope,
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub ttl: Duration,
}

impl Default for AdminLockdown {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: AdminLockScope::Source,
            ttl: Duration::from_secs(30 * 60),
        }
    }
}

/// Asymmetric Defense Coupling between active decoy engagement and Kunato's
/// real-origin protection layers (origin-only Gravity throttling, `sequence`
/// continuity scoring, opt-in `admin_access` auto-lockdown, and confirmed-
/// attacker WAF oracle degradation). Omitting the block keeps coupling
/// disabled for backward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Coupling {
    pub enabled: bool,
    #[serde(deserialize_with = "crate::config::de_duration")]
    pub engagement_ttl: Duration,
    pub gravity: Gravity,
    pub sequence: CouplingSequence,
    pub lock_admin_access: AdminLockdown,
    pub oracle_degradation: OracleDegradation,
}

impl Default for Coupling {
    fn default() -> Self {
        Self {
            enabled: true,
            engagement_ttl: Duration::from_secs(15 * 60),
            gravity: Gravity::default(),
            sequence: CouplingSequence::default(),
            lock_admin_access: AdminLockdown::default(),
            oracle_degradation: OracleDegradation::default(),
        }
    }
}

impl Coupling {
    pub fn summary(self) -> String {
        if !self.enabled {
            return "off".to_owned();
        }
        let mut parts = Vec::with_capacity(4);
        if self.gravity.enabled {
            parts.push(format!(
                "gravity({}rps/{})",
                self.gravity.requests_per_second, self.gravity.burst
            ));
        }
        if self.sequence.enabled {
            parts.push(format!("sequence(w={})", self.sequence.weight));
        }
        if self.lock_admin_access.enabled {
            parts.push(format!(
                "admin-lock({},{}s)",
                self.lock_admin_access.scope.as_str(),
                self.lock_admin_access.ttl.as_secs()
            ));
        }
        if self.oracle_degradation.enabled {
            parts.push(format!(
                "oracle({},{})",
                self.oracle_degradation.mode.as_str(),
                self.oracle_degradation.min_blocks
            ));
        }
        parts.join(",")
    }
}

/// Scenario world selector for Phase 4 semantic steering. `auto` selects one
/// of the four compiled-in operational worlds deterministically from `site.id[1]`
/// (orthogonal to `token::default_prefix`, which uses `site.id[0]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SteeringWorld {
    #[default]
    Auto,
    RestoreDrill,
    CiRelease,
    CmsSync,
    BillingWebhook,
}

impl SteeringWorld {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::RestoreDrill => "restore-drill",
            Self::CiRelease => "ci-release",
            Self::CmsSync => "cms-sync",
            Self::BillingWebhook => "billing-webhook",
        }
    }
}

/// Concrete compiled-in operational scenario world resolved per site.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum World {
    #[default]
    RestoreDrill = 0,
    CiRelease = 1,
    CmsSync = 2,
    BillingWebhook = 3,
}

impl World {
    pub const ALL: [Self; 4] = [
        Self::RestoreDrill,
        Self::CiRelease,
        Self::CmsSync,
        Self::BillingWebhook,
    ];

    pub fn resolve(configured: SteeringWorld, site_id: [u8; 16]) -> Self {
        match configured {
            SteeringWorld::Auto => Self::ALL[usize::from(site_id[1]) % Self::ALL.len()],
            SteeringWorld::RestoreDrill => Self::RestoreDrill,
            SteeringWorld::CiRelease => Self::CiRelease,
            SteeringWorld::CmsSync => Self::CmsSync,
            SteeringWorld::BillingWebhook => Self::BillingWebhook,
        }
    }

    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RestoreDrill => "restore-drill",
            Self::CiRelease => "ci-release",
            Self::CmsSync => "cms-sync",
            Self::BillingWebhook => "billing-webhook",
        }
    }
}

/// Strategic posture for Phase 4 semantic steering and Shadow Reality.
/// `retention` (default) prioritizes attacker time and token budget drain by
/// deferring audit/SIEM alerts and keeping clear progression contracts visible.
/// `deterrence` emits earlier SIEM/audit discrepancy warnings to discourage
/// risk-aware actors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SteeringPosture {
    #[default]
    Retention,
    Deterrence,
}

impl SteeringPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retention => "retention",
            Self::Deterrence => "deterrence",
        }
    }
}

/// Semantic Steering, polymorphic multi-axis trail (`Cursor` v3), high-CoT
/// technical artifacts, Dopamine-Drip milestones, and configurable retention vs.
/// operational deterrence posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Steering {
    pub enabled: bool,
    pub world: SteeringWorld,
    pub posture: SteeringPosture,
    pub branching: u8,
    pub surface_deflection: bool,
    pub high_cot_artifacts: bool,
    pub milestones: bool,
    pub deterrence: bool,
}

impl Default for Steering {
    fn default() -> Self {
        Self {
            enabled: true,
            world: SteeringWorld::Auto,
            posture: SteeringPosture::Retention,
            branching: 3,
            surface_deflection: true,
            high_cot_artifacts: true,
            milestones: true,
            deterrence: true,
        }
    }
}

impl Steering {
    pub fn summary(self) -> String {
        if !self.enabled {
            return "off".to_owned();
        }
        let mut features = Vec::with_capacity(4);
        if self.surface_deflection {
            features.push("deflect");
        }
        if self.high_cot_artifacts {
            features.push("cot");
        }
        if self.milestones {
            features.push("milestones");
        }
        if self.deterrence {
            features.push("deter");
        }
        format!(
            "{}(b={},{},{})",
            self.world.as_str(),
            self.branching,
            self.posture.as_str(),
            features.join(",")
        )
    }
}

/// Stateless Mirage MCP server (Model Context Protocol JSON-RPC 2.0) and
/// agentic discovery lures (`/.well-known/mcp.json`, `agent-card.json`,
/// `/llms.txt`). Root `/mcp` and discovery documents activate only on `404`
/// unless `expose_root` is opted in, so real origin MCP services stay intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mcp {
    pub enabled: bool,
    pub discovery: bool,
    pub ghost_root: bool,
    pub expose_root: bool,
}

impl Default for Mcp {
    fn default() -> Self {
        Self {
            enabled: true,
            discovery: true,
            ghost_root: true,
            expose_root: false,
        }
    }
}

impl Mcp {
    pub fn summary(self) -> String {
        if !self.enabled {
            return "off".to_owned();
        }
        let mut features = Vec::with_capacity(3);
        if self.discovery {
            features.push("discovery");
        }
        if self.expose_root {
            features.push("root");
        } else if self.ghost_root {
            features.push("ghost-root");
        }
        if features.is_empty() {
            "owned".to_owned()
        } else {
            format!("owned({})", features.join(","))
        }
    }
}

/// Parallel mirror-realm administration surface (Mechanism D: Shadow Reality)
/// reserved strictly for confirmed non-allowlisted attackers who have already
/// engaged decoys. Never runs OS commands, SQL engines, or upstream requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Shadow {
    pub enabled: bool,
    pub require_cors_immune: bool,
    pub intercept_open_admin: bool,
    pub console: bool,
    pub sql: bool,
}

impl Default for Shadow {
    fn default() -> Self {
        Self {
            enabled: true,
            require_cors_immune: true,
            intercept_open_admin: true,
            console: true,
            sql: true,
        }
    }
}

impl Shadow {
    pub fn summary(self) -> String {
        if !self.enabled {
            return "off".to_owned();
        }
        let mut parts = Vec::with_capacity(4);
        if self.require_cors_immune {
            parts.push("cors-immune");
        } else {
            parts.push("engaged");
        }
        if self.intercept_open_admin {
            parts.push("intercept-open");
        }
        if self.console {
            parts.push("console");
        }
        if self.sql {
            parts.push("sql");
        }
        parts.join(",")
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
    pub coupling: Coupling,
    pub steering: Steering,
    pub mcp: Mcp,
    pub shadow: Shadow,
    pub issuance: Issuance,
    pub verification: Verification,
    pub observation: Observation,
    pub sites: Vec<SiteSpec>,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            enabled: true,
            token_ttl: Duration::from_secs(2 * 60 * 60),
            on_reuse: ReuseAction::Mirage,
            on_occurrence: OccurrenceAction::Log,
            camouflage: CamouflageSpec::default(),
            default_site: None,
            families: vec![
                Family::Env,
                Family::Vcs,
                Family::Backup,
                Family::Cloud,
                Family::Ssh,
                Family::Ci,
                Family::History,
                Family::Debug,
                Family::ApiDocs,
            ],
            ghost: Ghost::default(),
            discovery: Discovery::default(),
            ladder: true,
            trail: Trail::default(),
            phantom: Phantom::default(),
            coupling: Coupling::default(),
            steering: Steering::default(),
            mcp: Mcp::default(),
            shadow: Shadow::default(),
            issuance: Issuance::default(),
            verification: Verification::default(),
            observation: Observation::default(),
            sites: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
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
    /// Owned Mirage MCP endpoint (`<sink-parent>/mcp`), or empty when MCP is disabled.
    pub mcp: String,
    /// Owned Shadow Reality prefix (`<sink-parent>/shadow`), or empty when Shadow is disabled.
    pub shadow: String,
    /// Concrete scenario world resolved for Phase 4 semantic steering.
    pub world: World,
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
        if self.docs.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.docs)
        }
    }

    pub fn export_url(&self) -> String {
        if self.export.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.export)
        }
    }

    pub fn webhook_url(&self) -> String {
        if self.webhook.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.webhook)
        }
    }

    pub fn beacon_url(&self) -> String {
        if self.beacon.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.beacon)
        }
    }

    pub fn mcp_url(&self) -> String {
        if self.mcp.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.mcp)
        }
    }

    pub fn shadow_url(&self) -> String {
        if self.shadow.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.shadow)
        }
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
    pub coupling: Coupling,
    pub steering: Steering,
    pub mcp: Mcp,
    pub shadow: Shadow,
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
        let c = spec.coupling;
        if c.enabled
            && !(c.gravity.enabled
                || c.sequence.enabled
                || c.lock_admin_access.enabled
                || c.oracle_degradation.enabled)
        {
            error(
                "coupling.enabled requires at least one mechanism (gravity, sequence, lock_admin_access, or oracle_degradation)",
            );
        }
        if !(60..=86400).contains(&c.engagement_ttl.as_secs())
            || c.engagement_ttl.subsec_nanos() != 0
        {
            error("coupling.engagement_ttl must be whole seconds in 1m..24h");
        }
        if !c.gravity.requests_per_second.is_finite()
            || !(0.1..=100.0).contains(&c.gravity.requests_per_second)
        {
            error("coupling.gravity.requests_per_second must be finite in 0.1..=100.0");
        }
        if !c.gravity.burst.is_finite() || !(1.0..=100.0).contains(&c.gravity.burst) {
            error("coupling.gravity.burst must be finite in 1.0..=100.0");
        }
        if let Some(confirmed_rps) = c.gravity.confirmed_requests_per_second
            && (!confirmed_rps.is_finite()
                || !(0.05..=100.0).contains(&confirmed_rps)
                || confirmed_rps > c.gravity.requests_per_second)
        {
            error(
                "coupling.gravity.confirmed_requests_per_second must be finite in 0.05..=requests_per_second",
            );
        }
        if let Some(confirmed_burst) = c.gravity.confirmed_burst
            && (!confirmed_burst.is_finite()
                || !(1.0..=100.0).contains(&confirmed_burst)
                || confirmed_burst > c.gravity.burst)
        {
            error("coupling.gravity.confirmed_burst must be finite in 1.0..=burst");
        }
        if !c.gravity.mutation_cost.is_finite() || !(1.0..=10.0).contains(&c.gravity.mutation_cost)
        {
            error("coupling.gravity.mutation_cost must be finite in 1.0..=10.0");
        }
        if !c.gravity.block_penalty.is_finite() || !(0.0..=10.0).contains(&c.gravity.block_penalty)
        {
            error("coupling.gravity.block_penalty must be finite in 0.0..=10.0");
        }
        if c.gravity.tarpit_max_delay > Duration::from_secs(10) {
            error("coupling.gravity.tarpit_max_delay must be at most 10s");
        }
        if c.gravity.tarpit_min_delay > c.gravity.tarpit_max_delay {
            error("coupling.gravity.tarpit_min_delay must not exceed tarpit_max_delay");
        }
        if c.gravity.tarpit_grace_requests > 20 {
            error("coupling.gravity.tarpit_grace_requests must be at most 20");
        }
        if c.gravity.tarpit_max_concurrent > 1024 {
            error("coupling.gravity.tarpit_max_concurrent must be at most 1024");
        }
        if !c.sequence.weight.is_finite() || !(0.5..=12.0).contains(&c.sequence.weight) {
            error("coupling.sequence.weight must be finite in 0.5..=12.0");
        }
        if !(1..=100).contains(&c.sequence.fast_ban_blocks) {
            error("coupling.sequence.fast_ban_blocks must be in 1..=100");
        }
        if !(60..=14400).contains(&c.lock_admin_access.ttl.as_secs())
            || c.lock_admin_access.ttl.subsec_nanos() != 0
        {
            error("coupling.lock_admin_access.ttl must be whole seconds in 1m..4h");
        }
        if !(1..=100).contains(&c.oracle_degradation.min_blocks) {
            error("coupling.oracle_degradation.min_blocks must be in 1..=100");
        }
        let s = spec.steering;
        if !(2..=4).contains(&s.branching) {
            error("steering.branching must be in 2..=4");
        }
        if s.enabled
            && !(s.surface_deflection || s.high_cot_artifacts || s.milestones || s.deterrence)
        {
            error(
                "steering.enabled requires at least one feature (surface_deflection, high_cot_artifacts, milestones, or deterrence)",
            );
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
            let norm_authority = (authority.0.clone(), authority.1.filter(|&p| p != 443));
            if !authorities.insert(norm_authority) {
                error("duplicate site authority");
            }
            if site.aliases.len() > 16 {
                error("at most 16 site aliases are allowed");
            }
            for alias in site.aliases.iter().take(16) {
                let Some(alias_authority) = crate::allowed_hosts::normalized_authority(alias)
                else {
                    error("aliases must be exact host or host:port authorities");
                    continue;
                };
                if spec.enabled
                    && allowed.is_some_and(|a| {
                        !a.matches(alias)
                            && !(alias_authority.1.is_none() && a.matches(&format!("{alias}:443")))
                    })
                {
                    error("site alias must be accepted by allowed_hosts");
                }
                let norm_alias = (
                    alias_authority.0.clone(),
                    alias_authority.1.filter(|&p| p != 443),
                );
                if !authorities.insert(norm_alias) {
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
            if site.presets.len() > 8 || site.paths.len() > 32 || site.disabled_paths.len() > 32 {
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
            let docs = if spec.ladder {
                lure::sibling(&site.sink, "docs")
            } else {
                String::new()
            };
            let export = if spec.ladder {
                lure::sibling(&site.sink, "export")
            } else {
                String::new()
            };
            let webhook = if spec.ladder {
                lure::sibling(&site.sink, "hook")
            } else {
                String::new()
            };
            let beacon = if spec.ladder {
                lure::beacon_path(id)
            } else {
                String::new()
            };
            if spec.ladder {
                for path in [&docs, &export, &webhook, &beacon] {
                    if !valid_path(path) || path == &site.sink || traps.contains_key(path) {
                        error("derived server route collides with a configured route");
                    }
                }
            }
            let trail_prefix = if spec.trail.enabled {
                lure::sibling(&site.sink, "restore")
            } else {
                String::new()
            };
            if spec.trail.enabled {
                let nested = format!("{trail_prefix}/");
                if !valid_path(&trail_prefix)
                    || trail_prefix == site.sink
                    || traps.contains_key(&trail_prefix)
                    || traps.keys().any(|path| path.starts_with(&nested))
                    || [&docs, &export, &webhook, &beacon]
                        .iter()
                        .any(|route| !route.is_empty() && route.as_str() == trail_prefix)
                {
                    error("restore trail prefix collides with a configured route");
                }
            }
            let sibling_mcp = lure::sibling(&site.sink, "mcp");
            let mcp_path = if !spec.mcp.enabled {
                String::new()
            } else if sibling_mcp == "/mcp" && !spec.mcp.expose_root {
                // Never let a single-segment sink silently hijack root `/mcp`
                // when `expose_root` is false; nest under `<sink>/mcp` instead.
                format!("{}/mcp", site.sink)
            } else {
                sibling_mcp
            };
            if spec.mcp.enabled {
                let mcp_routes: &[&str] = if spec.mcp.expose_root && mcp_path != "/mcp" {
                    &[mcp_path.as_str(), "/mcp"]
                } else {
                    &[mcp_path.as_str()]
                };
                for route_path in mcp_routes {
                    if !valid_path(route_path)
                        || *route_path == site.sink
                        || traps.contains_key(*route_path)
                        || [&docs, &export, &webhook, &beacon, &trail_prefix]
                            .iter()
                            .any(|route| !route.is_empty() && route.as_str() == *route_path)
                    {
                        error("mcp endpoint collides with a configured route");
                    }
                }
            }
            let shadow_prefix = if spec.shadow.enabled {
                lure::sibling(&site.sink, "shadow")
            } else {
                String::new()
            };
            if spec.shadow.enabled {
                let nested = format!("{shadow_prefix}/");
                if !valid_path(&shadow_prefix)
                    || shadow_prefix == site.sink
                    || traps.contains_key(&shadow_prefix)
                    || traps.keys().any(|path| path.starts_with(&nested))
                    || [&docs, &export, &webhook, &beacon, &trail_prefix, &mcp_path]
                        .iter()
                        .any(|route| !route.is_empty() && route.as_str() == shadow_prefix)
                {
                    error("shadow reality prefix collides with a configured route");
                }
            }
            let backstory = Backstory::new(&site.name, id, &token_prefix);
            let world = World::resolve(spec.steering.world, id);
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
                trail: trail_prefix,
                mcp: mcp_path,
                shadow: shadow_prefix,
                world,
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
            let mcp_url = compiled.mcp_url();
            let context = lure::LureContext {
                origin: &compiled.origin,
                api_url: &api_url,
                export_url: &export_url,
                webhook_url: &webhook_url,
                beacon_url: &beacon_url,
                mcp_url: &mcp_url,
                mcp_discovery: spec.mcp.enabled && spec.mcp.discovery,
                trail: &compiled.trail,
                at: "Wed, 18 Nov 2026 04:41:00 GMT",
                path: "/sample",
                token: Some(&token),
                jwt: Some(&jwt),
                backstory: &compiled.backstory,
                surface_deflection: spec.steering.enabled && spec.steering.surface_deflection,
                world: compiled.world,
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
            coupling: spec.coupling,
            steering: spec.steering,
            mcp: spec.mcp,
            shadow: spec.shadow,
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

    pub(crate) fn site_index(&self, headers: &http::HeaderMap) -> Option<usize> {
        self.resolve_index(headers).map(|(index, _)| index)
    }

    /// Return a request-camouflaged view of `self.sites[index]`. Under
    /// `camouflage.mode: origin`, requests arriving on an alias or via
    /// `default_site` (for example an IP literal or custom port) adopt the
    /// strictly validated `Host` authority and real transport scheme instead of
    /// leaking a mismatched configured domain, use `/var/www/html` on fallback,
    /// and overlay passively observed upstream PHP/Apache/OS banners.
    pub(crate) fn effective_site_for_request<'a>(
        &'a self,
        index: usize,
        parts: &http::request::Parts,
    ) -> Cow<'a, Site> {
        let site = &self.sites[index];
        if self.camouflage.mode != CamouflageMode::Origin {
            return Cow::Borrowed(site);
        }
        let fingerprint = self.runtime.origin_fingerprint();
        let req_authority = parts
            .headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(crate::allowed_hosts::normalized_authority);

        let mut override_origin = None;
        let mut fallback_doc_root = false;
        if let Some((host, port)) = req_authority {
            let primary_port = site.authority.1.unwrap_or(443);
            let effective_req_port = port.unwrap_or(primary_port);
            let matches_primary = host == site.authority.0 && effective_req_port == primary_port;
            if !matches_primary {
                let scheme = parts
                    .extensions
                    .get::<RequestScheme>()
                    .copied()
                    .unwrap_or_else(|| {
                        if parts.uri.scheme_str() == Some("http") || port.is_some_and(|p| p != 443)
                        {
                            RequestScheme::Http
                        } else {
                            RequestScheme::Https
                        }
                    });
                let default_port = if scheme == RequestScheme::Http {
                    80
                } else {
                    443
                };
                let formatted_host = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.clone()
                };
                let origin = match port {
                    Some(p) if p != default_port => {
                        format!("{}://{formatted_host}:{p}", scheme.as_str())
                    }
                    _ => format!("{}://{formatted_host}", scheme.as_str()),
                };
                override_origin = Some(origin);
                let matches_any_configured = site
                    .authorities
                    .iter()
                    .any(|(h, p)| h == &host && (p.is_none() || *p == Some(port.unwrap_or(443))));
                fallback_doc_root = !matches_any_configured;
            }
        }

        let has_fp_changes = fingerprint.as_ref().is_some_and(|fp| {
            fp.stack != super::runtime::OriginStack::Unknown
                || fp.php_version.is_some()
                || fp.apache_version.is_some()
                || fp.server_os.is_some()
        });
        if override_origin.is_none() && !fallback_doc_root && !has_fp_changes {
            return Cow::Borrowed(site);
        }

        let mut adapted = site.clone();
        if let Some(origin) = override_origin {
            adapted.origin = origin;
        }
        if fallback_doc_root {
            adapted.backstory.doc_root = "/var/www/html".to_owned();
        }
        if let Some(fp) = fingerprint {
            adapted.backstory.stack = fp.stack;
            if fp.stack.is_js_stack() {
                adapted.backstory.doc_root = "/app".to_owned();
            }
            if let Some(php) = fp.php_version {
                adapted.backstory.php_version = php;
            }
            if let Some(apache) = fp.apache_version {
                adapted.backstory.apache_version = apache;
            }
            if let Some(os) = fp.server_os {
                adapted.backstory.server_os = os;
            }
        }
        Cow::Owned(adapted)
    }

    /// Resolve the site for a request. The second value is true when the
    /// configured `default_site` was used instead of an exact authority.
    pub fn resolve(&self, headers: &http::HeaderMap) -> Option<(&Site, bool)> {
        self.resolve_index(headers)
            .map(|(index, fallback)| (&self.sites[index], fallback))
    }

    fn resolve_index(&self, headers: &http::HeaderMap) -> Option<(usize, bool)> {
        let raw = headers.get(HOST)?.to_str().ok()?;
        let (host, port) = crate::allowed_hosts::normalized_authority(raw)?;
        let effective_port = port.unwrap_or(443);
        // Pass 1: exact explicit-port authority match.
        for (index, site) in self.sites.iter().enumerate() {
            if site
                .authorities
                .iter()
                .any(|(authority_host, authority_port)| {
                    authority_host == &host && *authority_port == Some(effective_port)
                })
            {
                return Some((index, false));
            }
        }
        // Pass 2: portless authority matches any request port (consistent with AllowedHosts).
        for (index, site) in self.sites.iter().enumerate() {
            if site
                .authorities
                .iter()
                .any(|(authority_host, authority_port)| {
                    authority_host == &host && authority_port.is_none()
                })
            {
                return Some((index, false));
            }
        }
        self.default_site.map(|index| (index, true))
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
        Family::Env => &["/.env.production.bak", "/.npmrc"],
        Family::Vcs => &["/.git/HEAD"],
        Family::Backup => &["/wp-config.php.bak", "/backup.sql"],
        Family::Cloud => &["/.aws/credentials", "/.docker/config.json"],
        Family::Ssh => &["/.ssh/id_ed25519"],
        Family::Ci => &["/.github/workflows/deploy.yml"],
        Family::History => &["/.bash_history"],
        Family::Debug => &["/phpinfo.php", "/error.log", "/app.js.map"],
        Family::ApiDocs => &[
            "/openapi.json",
            "/.well-known/openid-configuration",
            "/.well-known/jwks.json",
        ],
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
        && path.len() > 1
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
