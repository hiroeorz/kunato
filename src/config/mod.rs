use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use http::Method;
use http::Uri;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use regex::{Regex, RegexBuilder, RegexSet};
use regex_syntax::hir::{Hir, HirKind, Look};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer};

pub mod watcher;

use crate::admin_access::{AccessState, AdminAccess, AdminFunction};
use crate::allowed_hosts::AllowedHosts;
use crate::cidr::IpNet;
use crate::client_ip::ClientIp;
use crate::error::{Error, UNKNOWN_TARGET_ISSUE};
use crate::geoip::{
    CountryCode, CountryPolicy, CountryPolicyAction, CountryPolicyMode, UnknownCountryAction,
};
use crate::rules::matcher::{
    Matcher, PayloadMatcher, StatusRange, TARGET_BODY, TARGET_COOKIES, TARGET_HEADERS, TARGET_PATH,
    TARGET_QUERY, TARGET_RESPONSE_BODY,
};
use crate::yaml;

const REGEX_SIZE_LIMIT: usize = 1 << 20;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_PATTERNS_PER_RULE: usize = 64;
const MAX_CONTENT_ROUTES: usize = 64;
const MAX_ADMIN_ACCESS_FUNCTIONS: usize = 64;
const MAX_ADMIN_ACCESS_PATHS: usize = 32;
const MAX_ADMIN_ACCESS_NAME_BYTES: usize = 64;
const MAX_ADMIN_ACCESS_OVERRIDES: usize = 1024;
const MAX_ADMIN_ACCESS_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_PATH_BYTES_LIMIT: usize = 64 * 1024;
const MAX_HEADER_BYTES_LIMIT: usize = 1024 * 1024;
const MAX_HEADERS_LIMIT: usize = 1000;
const MAX_BODY_BYTES_LIMIT: usize = 8 * 1024 * 1024;
const MAX_UPLOAD_EXPANSION_BYTES: usize = 1024 * 1024 * 1024;
const MAX_UPLOAD_EXPANSION_ENTRIES: usize = 65_536;
const MAX_UPLOAD_IMAGE_DIMENSION: usize = 1_000_000;
const MAX_UPLOAD_IMAGE_PIXELS: u64 = 1_000_000_000_000;
const MAX_SAML_DECODED_BYTES: usize = 8 * 1024 * 1024;
const MAX_GRAPHQL_DEPTH_LIMIT: usize = 1000;
const MAX_GRAPHQL_FIELDS_LIMIT: usize = 10_000;
const MAX_GRAPHQL_PATHS: usize = 16;
const MAX_GRAPHQL_PATH_BYTES: usize = 1024;
const DEFAULT_GRAPHQL_MAX_DEPTH: usize = 20;
const DEFAULT_GRAPHQL_MAX_FIELDS: usize = 1000;
const DEFAULT_JSON_MAX_KEYS: usize = 1024;
const MAX_JSON_KEYS_LIMIT: usize = 1_000_000;
const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_HEADER_ENTRIES: usize = 64;
const MAX_RESPONSE_HEADER_VALUE_BYTES: usize = 1024;
const MAX_RULES_UPDATE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RULES_UPDATE_JITTER_PERCENT: u8 = 50;
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DURATION: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const MAX_BEHAVIOR_WINDOW: Duration = Duration::from_secs(60 * 60);
const MAX_BEHAVIOR_DISTINCT_PATHS: u32 = 256;
const MAX_SEQUENCE_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_SEQUENCE_DIMENSIONS: u32 = 6;
const MAX_SEQUENCE_WINDOWS: u32 = 32;
const MAX_SESSION_COOKIES: usize = 16;
const MAX_SESSION_TRACKED: usize = 100_000;
const MAX_AUTH_SUCCESS_ENDPOINTS: usize = 16;
const MAX_AUTH_SUCCESS_METHODS: usize = 8;
const MAX_AUTH_SUCCESS_STATUSES: usize = 16;
const MAX_HTTP_METHOD_BYTES: usize = 32;
const DEFAULT_AUTH_PATHS: &[&str] = &[
    r"(?i)^/(wp-login\.php|xmlrpc\.php|login|logon|signin|sign_in|sign-in|j_security_check|session)(\.(php|do|jsp|aspx|html))?/?$",
    r"(?i)^/(users/sign_in|admin/login|api(/v[0-9]+)?/(auth|login|token|session|oauth|mfa|otp)|rest(/v[0-9]+)?/(user|users|auth)/(login|signin|sign-in|token|session|mfa|otp|oauth)|v[0-9]+/auth|oauth|saml|auth|realms|openid-connect)(/|$)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Action {
    Block,
    Allow,
    Log,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Allow => "ALLOW",
            Self::Log => "LOG",
        }
    }
}

/// Global enforcement policy for decisions that can reject traffic.
///
/// `blocking` applies `BLOCK` actions, behavioral bans, and decoy reuse
/// rejection. `detection` records those decisions in the audit log and lets the
/// traffic continue, which lets a new installation tune exclusions before it
/// starts enforcing. Resource, protocol, and admission controls (rate limits,
/// connection caps, body/form/upload/SAML/GraphQL/PHP checks, hardening,
/// country policy, host policy, and the administrative gate) stay enforced in
/// both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    /// Record `BLOCK` decisions without enforcing them.
    Detection,
    /// Enforce `BLOCK` decisions (the default when `mode` is omitted).
    #[default]
    Blocking,
}

impl EnforcementMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detection => "detection",
            Self::Blocking => "blocking",
        }
    }

    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Blocking)
    }

    pub fn is_detection(self) -> bool {
        matches!(self, Self::Detection)
    }
}

/// In-process sandbox policy for a long-running Kunato process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    /// Apply each supported mechanism and warn when one is unavailable.
    #[default]
    Auto,
    /// Refuse to start unless both Landlock and seccomp are active.
    Require,
    /// Disable the in-process sandbox and log a warning.
    Off,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }
}

/// Landlock ABI 4+ TCP port restriction policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxNetworkMode {
    /// Enforce TCP bind/connect port rules when Landlock ABI 4+ is available.
    #[default]
    Auto,
    /// Require Landlock ABI 4+ TCP port rules and fail startup otherwise.
    Require,
    /// Disable Landlock TCP port rules while keeping filesystem and IPC scoping.
    Off,
}

impl SandboxNetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }
}

/// Seccomp syscall filtering strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxSeccompMode {
    /// Use the profile allowlist on static musl builds and the hardened deny-list on glibc.
    #[default]
    Auto,
    /// Always use the strict profile syscall allowlist.
    Allowlist,
    /// Always use the hardened syscall deny-list.
    Denylist,
}

impl SandboxSeccompMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Allowlist => "allowlist",
            Self::Denylist => "denylist",
        }
    }

    pub fn resolve(self) -> Self {
        match self {
            Self::Auto if cfg!(target_env = "musl") => Self::Allowlist,
            Self::Auto => Self::Denylist,
            other => other,
        }
    }
}

/// `sandbox` configuration block. The whole block is optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxSpec {
    pub mode: SandboxMode,
    pub network: SandboxNetworkMode,
    pub seccomp: SandboxSeccompMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Request,
    Response,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Policy for request bodies that exceed `limits.max_body_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyInspection {
    /// Reject the request with `413` when request-body rules (or a GraphQL
    /// endpoint) need to inspect a body that does not fit in the limit.
    #[default]
    Strict,
    /// Inspect the prefix and stream the remainder to the upstream.
    Stream,
}

/// Policy for inspecting `multipart/form-data` uploads against their declared
/// type and filename extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadInspection {
    /// Do not inspect upload contents.
    Off,
    /// Reject executable, script, or markup content behind an image, PDF,
    /// office, media, or font claim (or a safe filename extension).
    Mismatch,
    /// Also reject executable and script content behind an explicitly generic
    /// or explicitly executable claim, and markup behind a generic claim.
    #[default]
    Strict,
}

/// Policy for decoding and structurally checking SAML messages carried in
/// request bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SamlInspection {
    /// Do not inspect SAML messages.
    Off,
    /// Decode SAML messages and log structural findings without rejecting.
    Log,
    /// Decode SAML messages and reject malformed messages plus high-confidence
    /// structural findings.
    #[default]
    Strict,
}

/// Action for a SAML structural finding that is not universally malicious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SamlFindingAction {
    /// Record the finding and forward the request.
    #[default]
    Log,
    /// Reject the request with `403`.
    Block,
}

/// Limits for SAML message inspection.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamlLimits {
    pub mode: SamlInspection,
    /// Decoded bytes allowed for one SAML message after base64 and DEFLATE.
    pub max_decoded_bytes: usize,
    /// Multiple plaintext assertions with different subjects.
    pub multi_assertion: SamlFindingAction,
    /// A SAML response without any XML signature.
    pub unsigned: SamlFindingAction,
}

impl Default for SamlLimits {
    fn default() -> Self {
        Self {
            mode: SamlInspection::Strict,
            max_decoded_bytes: 1024 * 1024,
            multi_assertion: SamlFindingAction::Block,
            unsigned: SamlFindingAction::Log,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseSpec {
    #[serde(default = "default_block_status")]
    pub status: u16,
    #[serde(default)]
    pub body: Option<String>,
}

impl Default for ResponseSpec {
    fn default() -> Self {
        Self {
            status: default_block_status(),
            body: None,
        }
    }
}

fn default_block_status() -> u16 {
    403
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchSpec {
    #[serde(default, deserialize_with = "de_opt_string_or_seq")]
    pub path: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_or_seq")]
    pub method: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_or_seq")]
    pub source_ip: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_country_specs")]
    pub country: Option<Vec<CountrySpec>>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, StringOrSeq>>,
    #[serde(default)]
    pub cookies: Option<BTreeMap<String, StringOrSeq>>,
    #[serde(default, rename = "in", deserialize_with = "de_opt_string_or_seq")]
    pub targets: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_or_seq")]
    pub regex: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_statuses")]
    pub status: Option<Vec<StatusItem>>,
    #[serde(default)]
    pub response_headers: Option<BTreeMap<String, StringOrSeq>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StatusItem {
    Code(u16),
    Text(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StatusItems {
    One(StatusItem),
    Many(Vec<StatusItem>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringOrSeq {
    One(String),
    Many(Vec<String>),
}

/// A country value as written in YAML. Keeping booleans distinct from strings
/// lets the loader explain that an unquoted `NO` is a boolean rather than
/// reporting a generic type error.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum CountrySpec {
    Text(String),
    Boolean(bool),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum CountrySpecs {
    One(CountrySpec),
    Many(Vec<CountrySpec>),
}

impl StringOrSeq {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategorySpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub response: Option<ResponseSpec>,
    /// Scoring mode: each matching rule adds one point and the category action
    /// applies once the score reaches the threshold.
    #[serde(default)]
    pub threshold: Option<u32>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub response: Option<ResponseSpec>,
    #[serde(default)]
    pub limit: Option<LimitSpec>,
    #[serde(rename = "match")]
    pub matcher: MatchSpec,
}

/// Per-source rate limit attached to a rule: while the source stays within
/// `requests` per `window` the rule is transparent; beyond it the rule fires.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitSpec {
    pub requests: u32,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub window: Duration,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIpSpec {
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_client_ip_header")]
    pub header: String,
}

fn default_client_ip_header() -> String {
    "x-forwarded-for".to_owned()
}

/// Country lookup and admission policy. Official builds already embed a
/// verified DB-IP Lite database; `database` replaces it at runtime.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpSpec {
    #[serde(default)]
    pub database: Option<PathBuf>,
    /// Fail configuration loading when `database` cannot be used. Without it,
    /// Kunato warns and falls back to the embedded database.
    #[serde(default)]
    pub strict: bool,
    /// Optional country admission policy. It rejects before inspection and
    /// never short-circuits the rule engine.
    #[serde(default)]
    pub policy: Option<GeoIpPolicySpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpPolicySpec {
    #[serde(default, deserialize_with = "de_opt_country_specs")]
    pub only: Option<Vec<CountrySpec>>,
    #[serde(default, deserialize_with = "de_opt_country_specs")]
    pub block: Option<Vec<CountrySpec>>,
    #[serde(default)]
    pub unknown: Option<UnknownCountryAction>,
    #[serde(default)]
    pub action: Option<CountryPolicyAction>,
    #[serde(default)]
    pub exempt: Vec<String>,
}

/// A request route whose body is authored content (for example, a CMS article
/// editor) rather than request parameters. Body-targeting rules are skipped for
/// matching requests; every other target and every other protection stays
/// active.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRouteSpec {
    pub path: String,
    #[serde(default)]
    pub methods: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSpec {
    /// Primary public host name. It seeds `allowed_hosts`, ACME, decoys, the
    /// console host list, and the default managed rule set, so the common
    /// single-site deployment only needs to name it once.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_upstream")]
    pub upstream: String,
    /// Enforce or only record `BLOCK` decisions. Omitted means `blocking`.
    #[serde(default)]
    pub mode: EnforcementMode,
    /// Additional Host names and IP literals clients may use to reach this
    /// server. The primary `host` is always included. When both are absent,
    /// host checking is disabled; an empty list or null value is rejected.
    #[serde(default, deserialize_with = "de_allowed_hosts")]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub client_ip: Option<ClientIpSpec>,
    #[serde(default)]
    pub geoip: GeoIpSpec,
    #[serde(default)]
    pub content_routes: Vec<ContentRouteSpec>,
    /// Deception policy. Omitted enables the default policy when `host` is set.
    #[serde(default)]
    pub decoys: Option<crate::decoy::config::Spec>,
    #[serde(default)]
    pub categories: Vec<CategorySpec>,
    /// Managed rule set. Defaults to `DEFAULT_RULES_FILE` when `host` is set.
    #[serde(default)]
    pub rules_file: Option<PathBuf>,
    #[serde(default)]
    pub overrides_file: Option<PathBuf>,
    /// Daily rule update. Omitted uses `DEFAULT_RULES_URL` and is enabled when
    /// `host` is set.
    #[serde(default)]
    pub rules_update: Option<RulesUpdateSpec>,
    #[serde(default)]
    pub timeouts: TimeoutsSpec,
    #[serde(default)]
    pub limits: LimitsSpec,
    #[serde(default)]
    pub protection: ProtectionSpec,
    #[serde(default)]
    pub admin: AdminSpec,
    #[serde(default)]
    pub console: ConsoleSpec,
    #[serde(default)]
    pub admin_access: AdminAccessSpec,
    /// TLS policy. Omitted uses ACME for `host`.
    #[serde(default)]
    pub tls: Option<TlsSpec>,
    #[serde(default)]
    pub http3: Http3Spec,
    #[serde(default)]
    pub response_headers: ResponseHeadersSpec,
    #[serde(default)]
    pub error_page: ErrorPageSpec,
    #[serde(default)]
    pub php: PhpSpec,
    /// In-process Landlock/seccomp policy. Omitted means `mode: auto`.
    #[serde(default)]
    pub sandbox: SandboxSpec,
}

/// Presentation policy for Kunato's browser-facing HTML error pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorPageMode {
    /// Serve the embedded mascot page and `/__kunato/error.png`.
    #[default]
    Branded,
    /// Serve minimal brand-free HTML error pages and hide `/__kunato/error.png`.
    Stealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorPageSpec {
    pub mode: ErrorPageMode,
    /// Automatically serve stealth error pages (and hide `/__kunato/error.png`)
    /// to sources that are actively decoy-engaged or currently banned, even
    /// when `mode` is `branded`.
    pub stealth_for_engaged: bool,
}

impl Default for ErrorPageSpec {
    fn default() -> Self {
        Self {
            mode: ErrorPageMode::Branded,
            stealth_for_engaged: true,
        }
    }
}

pub type ErrorPageConfig = ErrorPageSpec;

pub const DEFAULT_RULES_URL: &str =
    "https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml";
pub const DEFAULT_RULES_CHECKSUM_URL: &str =
    "https://raw.githubusercontent.com/hiroeorz/kunato/main/dist/rules.yaml.sha256";
pub const DEFAULT_RULES_FILE: &str = "/var/lib/kunato/rules/rules.yaml";

pub(crate) fn default_listen() -> SocketAddr {
    // Dual-stack on systems with IPv6; the listener falls back to IPv4 when
    // the kernel cannot create or bind an IPv6 socket.
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443)
}

fn default_upstream() -> String {
    "http://127.0.0.1:8080".to_owned()
}

fn default_decoy_site(host: &str) -> crate::decoy::config::SiteSpec {
    use crate::decoy::config::{Preset, SiteSpec};
    SiteSpec {
        name: "default".to_owned(),
        origin: format!("https://{host}"),
        sink: "/_decoy/api/v1/storage/list".to_owned(),
        token_prefix: None,
        presets: vec![Preset::Dotenv, Preset::GitConfig, Preset::WordpressBackup],
        disabled_paths: Vec::new(),
        paths: Vec::new(),
        aliases: Vec::new(),
    }
}

/// Fill settings that are derived from the primary `host`, plus defaults that
/// depend on whether a public host was configured. This runs before rule files
/// are read so a defaulted `rules_file` is loaded as well.
fn apply_global_defaults(spec: &mut ConfigSpec) {
    let host = spec.host.clone();

    if let Some(host) = &host {
        let mut hosts = Vec::new();
        hosts.push(host.clone());
        if let Some(extra) = &spec.allowed_hosts {
            hosts.extend(extra.iter().cloned());
        }
        spec.allowed_hosts = Some(hosts);

        let tls = spec.tls.get_or_insert_with(TlsSpec::default);
        if tls.acme.is_none() && tls.cert_file.is_none() && tls.key_file.is_none() {
            tls.acme = Some(AcmeSpec::default());
        }
        if let Some(acme) = &mut tls.acme
            && acme.domains.is_empty()
        {
            acme.domains.push(host.clone());
        }
    }

    if spec.rules_update.is_none() {
        spec.rules_update = Some(RulesUpdateSpec {
            enabled: host.is_some(),
            ..RulesUpdateSpec::default()
        });
    }
    let update_enabled = spec
        .rules_update
        .as_ref()
        .is_some_and(|update| update.enabled);
    if spec.rules_file.is_none() && (host.is_some() || update_enabled) {
        spec.rules_file = Some(PathBuf::from(DEFAULT_RULES_FILE));
    }

    let mut generated_site = false;
    let mut decoys = match spec.decoys.take() {
        Some(decoys) => decoys,
        None => crate::decoy::config::Spec {
            enabled: host.is_some(),
            ..crate::decoy::config::Spec::default()
        },
    };
    if decoys.enabled
        && decoys.sites.is_empty()
        && let Some(host) = &host
    {
        decoys.sites.push(default_decoy_site(host));
        generated_site = true;
    }
    if generated_site && decoys.default_site.is_none() {
        decoys.default_site = decoys.sites.first().map(|site| site.name.clone());
    }
    spec.decoys = Some(decoys);

    if !spec.console.enabled {
        spec.console.edr.enabled = false;
        spec.console.ip_info.rdap.enabled = false;
    }
    if !spec.console.listen.ip().is_loopback() {
        if let Some(host) = &host {
            let mut hosts = Vec::with_capacity(spec.console.allowed_hosts.len() + 1);
            hosts.push(host.clone());
            hosts.append(&mut spec.console.allowed_hosts);
            spec.console.allowed_hosts = hosts;
        }
        if !spec.console.auth.enabled {
            spec.console.auth.enabled = true;
        }
        if spec.console.tls.is_none()
            && let Some(tls) = &spec.tls
        {
            if let Some(cert) = &tls.cert_file {
                spec.console.tls = Some(ConsoleTlsSpec {
                    cert_file: cert.clone(),
                    key_file: tls.key_file.clone(),
                });
            } else if let Some(acme) = tls.acme.as_ref()
                && acme.enabled
            {
                let cache_dir = acme
                    .cache_dir
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_ACME_CACHE_DIR));
                spec.console.tls = Some(ConsoleTlsSpec {
                    cert_file: cache_dir.join("certs").join("cert.pem"),
                    key_file: None,
                });
            }
        }
    }
}

/// A categories-only YAML document, used for `rules_file` and `overrides_file`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFileSpec {
    #[serde(default)]
    pub categories: Vec<CategorySpec>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesUpdateSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_rules_url")]
    pub url: Option<String>,
    #[serde(default = "default_rules_checksum_url")]
    pub checksum_url: Option<String>,
    #[serde(default)]
    pub allow_unsigned: bool,
    #[serde(default = "hours24", deserialize_with = "de_duration")]
    pub interval: Duration,
    #[serde(default = "default_jitter_percent")]
    pub jitter_percent: u8,
    #[serde(default = "default_max_rules_bytes")]
    pub max_bytes: usize,
}

impl Default for RulesUpdateSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            url: default_rules_url(),
            checksum_url: default_rules_checksum_url(),
            allow_unsigned: false,
            interval: hours24(),
            jitter_percent: default_jitter_percent(),
            max_bytes: default_max_rules_bytes(),
        }
    }
}

fn default_rules_url() -> Option<String> {
    Some(DEFAULT_RULES_URL.to_owned())
}

fn default_rules_checksum_url() -> Option<String> {
    Some(DEFAULT_RULES_CHECKSUM_URL.to_owned())
}

fn hours24() -> Duration {
    Duration::from_secs(24 * 3600)
}

fn default_jitter_percent() -> u8 {
    10
}

fn default_max_rules_bytes() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeoutsSpec {
    #[serde(default = "secs10", deserialize_with = "de_duration")]
    pub header_read: Duration,
    #[serde(default = "secs30", deserialize_with = "de_duration")]
    pub body_read: Duration,
    #[serde(default = "secs5", deserialize_with = "de_duration")]
    pub upstream_connect: Duration,
    #[serde(default = "secs30", deserialize_with = "de_duration")]
    pub upstream_response: Duration,
    #[serde(default = "minutes5", deserialize_with = "de_duration")]
    pub response_body: Duration,
    #[serde(default = "secs10", deserialize_with = "de_duration")]
    pub shutdown_grace: Duration,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub connection_idle: Duration,
    #[serde(default = "minutes10", deserialize_with = "de_duration")]
    pub websocket_idle: Duration,
}

impl Default for TimeoutsSpec {
    fn default() -> Self {
        Self {
            header_read: secs10(),
            body_read: secs30(),
            upstream_connect: secs5(),
            upstream_response: secs30(),
            response_body: minutes5(),
            shutdown_grace: secs10(),
            connection_idle: secs60(),
            websocket_idle: minutes10(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSpec {
    #[serde(default = "default_max_path_bytes")]
    pub max_path_bytes: usize,
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "default_max_headers")]
    pub max_headers: usize,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_websocket_message_bytes")]
    pub websocket_message_bytes: usize,
    #[serde(default = "default_max_response_body_bytes")]
    pub max_response_body_bytes: usize,
    #[serde(default)]
    pub body_inspection: BodyInspection,
    #[serde(default)]
    pub upload_inspection: UploadInspection,
    #[serde(default)]
    pub upload_expansion: UploadExpansion,
    #[serde(default)]
    pub upload_image: UploadImageLimits,
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,
    #[serde(default)]
    pub graphql: GraphqlSpec,
    #[serde(default)]
    pub jwt: JwtSpec,
    #[serde(default)]
    pub hardening: HardeningSpec,
    #[serde(default)]
    pub form: FormLimits,
    #[serde(default)]
    pub json: JsonLimits,
    #[serde(default)]
    pub saml: SamlLimits,
    #[serde(default)]
    pub response_dlp: ResponseDlpSpec,
}

impl Default for LimitsSpec {
    fn default() -> Self {
        Self {
            max_path_bytes: default_max_path_bytes(),
            max_header_bytes: default_max_header_bytes(),
            max_headers: default_max_headers(),
            max_body_bytes: default_max_body_bytes(),
            websocket_message_bytes: default_websocket_message_bytes(),
            max_response_body_bytes: default_max_response_body_bytes(),
            body_inspection: BodyInspection::default(),
            upload_inspection: UploadInspection::default(),
            upload_expansion: UploadExpansion::default(),
            upload_image: UploadImageLimits::default(),
            max_concurrent_streams: default_max_concurrent_streams(),
            graphql: GraphqlSpec::default(),
            jwt: JwtSpec::default(),
            hardening: HardeningSpec::default(),
            form: FormLimits::default(),
            json: JsonLimits::default(),
            saml: SamlLimits::default(),
            response_dlp: ResponseDlpSpec::default(),
        }
    }
}

/// Limits for decompressing uploaded gzip and ZIP archives during inspection.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UploadExpansion {
    pub enabled: bool,
    /// Expanded bytes allowed for one archive.
    pub max_bytes: usize,
    /// Expanded bytes allowed across every archive in one request.
    pub max_total_bytes: usize,
    /// ZIP entries inspected in one archive.
    pub max_entries: usize,
}

impl Default for UploadExpansion {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: 64 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_entries: 4096,
        }
    }
}

impl UploadExpansion {
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

/// Declared image dimensions accepted from multipart uploads.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UploadImageLimits {
    pub max_width: usize,
    pub max_height: usize,
    pub max_pixels: u64,
}

impl Default for UploadImageLimits {
    fn default() -> Self {
        Self {
            max_width: 16_384,
            max_height: 16_384,
            max_pixels: 64_000_000,
        }
    }
}

/// Origin-facing form resource limits, independent of rule actions.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FormLimits {
    pub enabled: bool,
    pub max_parts: usize,
    pub max_headers_per_part: usize,
    pub max_part_header_bytes: usize,
    pub max_field_name_bytes: usize,
    pub max_nesting_depth: usize,
    pub max_fields: usize,
    pub max_empty_files: usize,
    pub max_complexity: usize,
}

impl Default for FormLimits {
    fn default() -> Self {
        Self {
            enabled: true,
            max_parts: 64,
            max_headers_per_part: 16,
            max_part_header_bytes: 8192,
            max_field_name_bytes: 1024,
            max_nesting_depth: 16,
            max_fields: 1000,
            max_empty_files: 16,
            max_complexity: 4096,
        }
    }
}

/// Limits for JSON request bodies. A JSON object with more member keys than
/// `max_keys` is rejected before rule evaluation; `0` disables the limit.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsonLimits {
    pub max_keys: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_keys: DEFAULT_JSON_MAX_KEYS,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PhpSpec {
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "de_allowed_hosts")]
    pub hosts: Option<Vec<String>>,
    pub paths: Vec<String>,
    pub block_multipart: bool,
    pub block_upload_progress: bool,
    pub upload_progress_names: Vec<String>,
    pub session_cookies: Vec<String>,
    pub max_session_id_bytes: usize,
    pub session_id_pattern: String,
}

impl Default for PhpSpec {
    fn default() -> Self {
        Self {
            enabled: None,
            hosts: None,
            paths: Vec::new(),
            block_multipart: false,
            block_upload_progress: true,
            upload_progress_names: vec!["PHP_SESSION_UPLOAD_PROGRESS".to_owned()],
            session_cookies: vec!["PHPSESSID".to_owned()],
            max_session_id_bytes: 256,
            session_id_pattern: "^[A-Za-z0-9,-]+$".to_owned(),
        }
    }
}

#[derive(Debug)]
pub struct Php {
    pub enabled: bool,
    pub hosts: Option<AllowedHosts>,
    pub paths: Vec<String>,
    pub block_multipart: bool,
    pub block_upload_progress: bool,
    pub upload_progress_names: Vec<String>,
    pub session_cookies: Vec<String>,
    pub max_session_id_bytes: usize,
    pub session_id_pattern: Regex,
}

/// Limits for GraphQL documents. Requests routed to a GraphQL endpoint with a
/// query deeper than `max_depth` selection levels or with more than
/// `max_fields` expanded field selections are rejected before forwarding.
/// Fragment spreads are expanded for the count, so splitting a document across
/// fragments does not evade either limit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphqlSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Extra endpoint paths, matched exactly except for a trailing slash. The
    /// common `/graphql`, `/api/graphql`, and `/gql` shapes are recognized
    /// without configuration.
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_graphql_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_graphql_max_fields")]
    pub max_fields: usize,
    #[serde(default = "default_true")]
    pub block_introspection: bool,
}

impl Default for GraphqlSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: Vec::new(),
            max_depth: DEFAULT_GRAPHQL_MAX_DEPTH,
            max_fields: DEFAULT_GRAPHQL_MAX_FIELDS,
            block_introspection: true,
        }
    }
}

fn default_graphql_max_depth() -> usize {
    DEFAULT_GRAPHQL_MAX_DEPTH
}

fn default_graphql_max_fields() -> usize {
    DEFAULT_GRAPHQL_MAX_FIELDS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_admin_listen")]
    pub listen: SocketAddr,
}

impl Default for AdminSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_admin_listen(),
        }
    }
}

fn default_admin_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9090))
}

/// Optional monitoring console process.
///
/// The console collects the loopback statistics snapshot, persists UTC history,
/// and serves a read-only web interface. It is a separate process and never
/// changes protective verdicts. A non-loopback listener requires an explicit
/// source allowlist, host list, authentication, and TLS.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleSpec {
    pub enabled: bool,
    pub listen: SocketAddr,
    /// Loopback admin listener serving `GET /console/snapshot`; defaults to
    /// `admin.listen` when the admin listener is enabled.
    pub source: Option<SocketAddr>,
    /// History scope name retained across restarts.
    pub instance: String,
    pub storage_dir: PathBuf,
    /// Database plus rollback journal budget.
    pub max_bytes: u64,
    /// Selected event detail retention, independent of the 30-day statistics.
    #[serde(deserialize_with = "de_duration")]
    pub event_retention: Duration,
    /// Externally permitted client sources. Empty permits loopback peers only.
    pub allowed_clients: Vec<String>,
    /// Host names and IP literals accepted in the console `Host` header.
    pub allowed_hosts: Vec<String>,
    pub auth: ConsoleAuthSpec,
    pub tls: Option<ConsoleTlsSpec>,
    pub edr: ConsoleEdrSpec,
    pub ip_info: ConsoleIpInfoSpec,
}

impl Default for ConsoleSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 9091)),
            source: None,
            instance: "local-waf".to_owned(),
            storage_dir: PathBuf::from("/var/lib/kunato/console"),
            max_bytes: default_console_max_bytes(),
            event_retention: default_console_event_retention(),
            allowed_clients: Vec::new(),
            allowed_hosts: Vec::new(),
            auth: ConsoleAuthSpec::default(),
            tls: None,
            edr: ConsoleEdrSpec::default(),
            ip_info: ConsoleIpInfoSpec::default(),
        }
    }
}

/// Optional source-address enrichment for the console.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleIpInfoSpec {
    /// External DB-IP ASN Lite MMDB (raw or gzip). The embedded copy is used
    /// when this is absent or cannot be loaded.
    pub asn_database: Option<PathBuf>,
    /// Optional registry lookup for a source address. It sends the address to
    /// the authoritative RIR and is disabled unless explicitly enabled.
    pub rdap: ConsoleRdapSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleRdapSpec {
    pub enabled: bool,
    #[serde(deserialize_with = "de_duration")]
    pub timeout: Duration,
    #[serde(deserialize_with = "de_duration")]
    pub cache_ttl: Duration,
    pub cache_entries: usize,
}

impl Default for ConsoleRdapSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout: Duration::from_secs(4),
            cache_ttl: Duration::from_secs(24 * 60 * 60),
            cache_entries: 256,
        }
    }
}

/// Optional in-memory EDR analysis fed by the console's accepted snapshots.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleEdrSpec {
    pub enabled: bool,
    #[serde(deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(deserialize_with = "de_duration")]
    pub baseline: Duration,
}

impl Default for ConsoleEdrSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            window: Duration::from_secs(60 * 60),
            baseline: Duration::from_secs(168 * 60 * 60),
        }
    }
}

fn default_console_max_bytes() -> u64 {
    1024 * 1024 * 1024
}

fn default_console_event_retention() -> Duration {
    Duration::from_secs(7 * 24 * 60 * 60)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleAuthSpec {
    pub enabled: bool,
    /// Token file; defaults to `<storage_dir>/console-token` when enabled.
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleTlsSpec {
    /// PEM certificate chain, or a combined key-and-chain bundle such as the
    /// ACME cache `cert.pem`.
    pub cert_file: PathBuf,
    /// Optional separate PEM private key. When absent the key is read from
    /// `cert_file`.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

/// Time-limited open and close overrides for administrative application
/// functions.
///
/// Each function is a named set of path patterns. A request that matches a
/// function is allowed or denied from the configured default state and the most
/// recent matching override. Overrides are set through the loopback admin
/// listener and expire automatically; the table resets on restart.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminAccessSpec {
    pub enabled: bool,
    /// State applied when no active override matches.
    pub default: AccessState,
    /// Include the built-in functions for common administrative interfaces.
    /// A `functions` entry with the same name replaces a preset, and
    /// `presets: false` starts from only the declared functions.
    #[serde(default = "default_true")]
    pub presets: bool,
    #[serde(deserialize_with = "de_duration")]
    pub default_ttl: Duration,
    #[serde(deserialize_with = "de_duration")]
    pub max_ttl: Duration,
    pub max_overrides: usize,
    pub functions: Vec<AdminAccessFunctionSpec>,
}

impl Default for AdminAccessSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            default: AccessState::Open,
            presets: true,
            default_ttl: crate::admin_access::DEFAULT_TTL,
            max_ttl: crate::admin_access::MAX_TTL,
            max_overrides: crate::admin_access::DEFAULT_MAX_OVERRIDES,
            functions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAccessFunctionSpec {
    pub name: String,
    pub paths: Vec<String>,
    /// Path patterns that stay outside the gate even when they match `paths`
    /// (for example a public AJAX handler below an administrative prefix).
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSpec {
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub acme: Option<AcmeSpec>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeKeyType {
    /// ECDSA P-384 (`secp384r1`, default).
    #[default]
    P384,
    /// ECDSA P-256 (`prime256v1`).
    P256,
}

impl AcmeKeyType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P384 => "p384",
            Self::P256 => "p256",
        }
    }
}

/// Automatic certificate management through the ACME protocol (RFC 8555).
/// Challenges use TLS-ALPN-01 on the TLS listener, so the configured domains
/// must resolve to this server and TCP port 443 must be reachable.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub contact: Option<String>,
    #[serde(default)]
    pub staging: bool,
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub key_type: AcmeKeyType,
}

impl Default for AcmeSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            domains: Vec::new(),
            contact: None,
            staging: false,
            directory: None,
            cache_dir: None,
            allowed_origins: Vec::new(),
            profile: None,
            key_type: AcmeKeyType::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http3Spec {
    /// Omitted enables HTTP/3 whenever TLS is configured.
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub listen: Option<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseHeadersSpec {
    pub remove: Vec<String>,
    pub set: BTreeMap<String, String>,
}

impl Default for ResponseHeadersSpec {
    fn default() -> Self {
        Self {
            remove: DEFAULT_RESPONSE_HEADER_REMOVE
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            set: BTreeMap::new(),
        }
    }
}

const DEFAULT_RESPONSE_HEADER_REMOVE: &[&str] = &["server", "x-powered-by"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "de_opt_string_or_seq")]
    pub allowlist: Option<Vec<String>>,
    #[serde(default = "default_max_connections_per_ip")]
    pub max_connections_per_ip: u32,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default = "default_requests_per_second")]
    pub requests_per_second: f64,
    #[serde(default = "default_burst")]
    pub burst: f64,
    #[serde(default = "default_global_requests_per_second")]
    pub global_requests_per_second: f64,
    #[serde(default = "default_max_tracked_ips")]
    pub max_tracked_ips: usize,
    #[serde(default = "default_aggregate_ipv6_prefix")]
    pub aggregate_ipv6_prefix: u8,
    #[serde(default)]
    pub ban: BanSpec,
    #[serde(default)]
    pub behavior: BehaviorSpec,
}

impl Default for ProtectionSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlist: None,
            max_connections_per_ip: default_max_connections_per_ip(),
            max_connections: default_max_connections(),
            requests_per_second: default_requests_per_second(),
            burst: default_burst(),
            global_requests_per_second: default_global_requests_per_second(),
            max_tracked_ips: default_max_tracked_ips(),
            aggregate_ipv6_prefix: default_aggregate_ipv6_prefix(),
            ban: BanSpec::default(),
            behavior: BehaviorSpec::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanSpec {
    #[serde(default = "default_ban_violations")]
    pub violations: u32,
    #[serde(default = "secs10", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub duration: Duration,
    #[serde(default = "hours1", deserialize_with = "de_duration")]
    pub max_duration: Duration,
    /// Decouple the wire `Retry-After` header on banned `429` responses from
    /// the true remaining ban duration so automated Planners cannot schedule
    /// synchronized post-ban waves.
    #[serde(default = "default_true")]
    pub obfuscate_retry_after: bool,
    #[serde(default = "secs30", deserialize_with = "de_duration")]
    pub retry_after_min: Duration,
    #[serde(default = "secs90", deserialize_with = "de_duration")]
    pub retry_after_max: Duration,
    /// Sliding ban extension applied (at most once per 30s cooldown, capped at
    /// `max_duration`) when a banned source repeatedly polls during its ban.
    #[serde(default = "secs15", deserialize_with = "de_duration")]
    pub probe_extension: Duration,
}

impl Default for BanSpec {
    fn default() -> Self {
        Self {
            violations: default_ban_violations(),
            window: secs10(),
            duration: secs60(),
            max_duration: hours1(),
            obfuscate_retry_after: true,
            retry_after_min: secs30(),
            retry_after_max: secs90(),
            probe_extension: secs15(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BehaviorAction {
    Log,
    #[default]
    Block,
}

impl BehaviorAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "LOG",
            Self::Block => "BLOCK",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_behavior_min_requests")]
    pub min_requests: u32,
    #[serde(default)]
    pub enumeration: EnumerationSpec,
    #[serde(default)]
    pub auth: AuthSpec,
    #[serde(default)]
    pub global_auth: GlobalAuthSpec,
    #[serde(default)]
    pub scraping: ScrapingSpec,
    #[serde(default)]
    pub session: SessionSpec,
    #[serde(default)]
    pub sequence: SequenceSpec,
    #[serde(default)]
    pub probing: ProbingSpec,
    #[serde(default)]
    pub under_fire: UnderFireSpec,
}

impl Default for BehaviorSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            window: secs60(),
            min_requests: default_behavior_min_requests(),
            enumeration: EnumerationSpec::default(),
            auth: AuthSpec::default(),
            global_auth: GlobalAuthSpec::default(),
            scraping: ScrapingSpec::default(),
            session: SessionSpec::default(),
            sequence: SequenceSpec::default(),
            probing: ProbingSpec::default(),
            under_fire: UnderFireSpec::default(),
        }
    }
}

/// Iterative WAF evasion-probing detection: bans sources that systematically
/// fuzz distinct attack payloads or multiple rule signatures within a short
/// window, even when they never touch decoys or other continuity dimensions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbingSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "minutes2", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_probing_min_blocks")]
    pub min_blocks: u32,
    #[serde(default = "default_probing_min_rules")]
    pub min_rules: u32,
    #[serde(default = "minutes2", deserialize_with = "de_duration")]
    pub ban: Duration,
}

impl Default for ProbingSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Block,
            window: minutes2(),
            min_blocks: default_probing_min_blocks(),
            min_rules: default_probing_min_rules(),
            ban: minutes2(),
        }
    }
}

/// Route-scoped distributed fuzzing guard: when multiple distinct sources
/// trigger a burst of WAF rule blocks on the same canonical route, subsequent
/// rule blocks on that route immediately ban the offending source while
/// leaving clean visitors untouched.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnderFireSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "minutes5", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_under_fire_min_blocks")]
    pub min_blocks: u32,
    #[serde(default = "default_under_fire_min_sources")]
    pub min_sources: u32,
    #[serde(default = "minutes2", deserialize_with = "de_duration")]
    pub ban: Duration,
}

impl Default for UnderFireSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Block,
            window: minutes5(),
            min_blocks: default_under_fire_min_blocks(),
            min_sources: default_under_fire_min_sources(),
            ban: minutes2(),
        }
    }
}

/// Cross-request continuity: evidence accumulates across short windows, decays
/// with `half_life`, and only a source that returns in a later window can reach
/// the action.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "minutes10", deserialize_with = "de_duration")]
    pub short_window: Duration,
    #[serde(default = "hours24", deserialize_with = "de_duration")]
    pub long_window: Duration,
    #[serde(default = "hours6", deserialize_with = "de_duration")]
    pub half_life: Duration,
    #[serde(default = "default_sequence_threshold")]
    pub threshold: f64,
    #[serde(default = "default_sequence_min_windows")]
    pub min_windows: u32,
    #[serde(default = "default_sequence_min_dimensions")]
    pub min_dimensions: u32,
    #[serde(default = "minutes5", deserialize_with = "de_duration")]
    pub ban: Duration,
}

impl Default for SequenceSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Block,
            short_window: minutes10(),
            long_window: hours24(),
            half_life: hours6(),
            threshold: default_sequence_threshold(),
            min_windows: default_sequence_min_windows(),
            min_dimensions: default_sequence_min_dimensions(),
            ban: minutes5(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumerationSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "default_not_found_ratio")]
    pub not_found_ratio: f64,
    #[serde(default = "default_distinct_paths")]
    pub distinct_paths: u32,
    #[serde(default = "default_true")]
    pub detect_spa_soft_404: bool,
    #[serde(default = "default_true")]
    pub count_server_errors: bool,
}

impl Default for EnumerationSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Block,
            not_found_ratio: default_not_found_ratio(),
            distinct_paths: default_distinct_paths(),
            detect_spa_soft_404: true,
            count_server_errors: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "default_auth_min_failures")]
    pub min_failures: u32,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    #[serde(default)]
    pub success: Vec<AuthSuccessSpec>,
}

impl Default for AuthSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Block,
            min_failures: default_auth_min_failures(),
            paths: None,
            success: Vec::new(),
        }
    }
}

/// One authentication endpoint whose success outcome can be observed. The
/// operator must name the terminal success statuses because a `200` error page
/// and a `302` MFA challenge are indistinguishable from a successful login
/// without application knowledge.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSuccessSpec {
    pub path: String,
    #[serde(default = "default_auth_success_methods")]
    pub methods: Vec<String>,
    pub statuses: Vec<u16>,
}

fn default_auth_success_methods() -> Vec<String> {
    vec!["POST".to_owned()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalAuthSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub window: Duration,
    #[serde(default = "default_global_auth_min_failures")]
    pub min_failures: u32,
    #[serde(default)]
    pub action: BehaviorAction,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub ban: Duration,
}

impl Default for GlobalAuthSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            window: secs60(),
            min_failures: default_global_auth_min_failures(),
            action: BehaviorAction::Block,
            ban: secs60(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrapingSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_behavior_log")]
    pub action: BehaviorAction,
    #[serde(default = "default_scraping_min_requests")]
    pub min_requests: u32,
    #[serde(default = "default_scraping_distinct_paths")]
    pub distinct_paths: u32,
}

fn default_behavior_log() -> BehaviorAction {
    BehaviorAction::Log
}

impl Default for ScrapingSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            action: BehaviorAction::Log,
            min_requests: default_scraping_min_requests(),
            distinct_paths: default_scraping_distinct_paths(),
        }
    }
}

fn default_scraping_min_requests() -> u32 {
    40
}

fn default_scraping_distinct_paths() -> u32 {
    40
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSpec {
    /// Session country tracking stores a bounded hash table.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_session_cookies")]
    pub cookies: Vec<String>,
    /// A request-side baseline needs this many same-country observations when
    /// no Set-Cookie baseline was observed. Set-Cookie baselines are confirmed
    /// immediately from the issuing response.
    #[serde(default = "default_session_min_observations")]
    pub baseline_min_observations: u32,
    #[serde(default = "days30", deserialize_with = "de_duration")]
    pub baseline_ttl: Duration,
    #[serde(default = "default_max_tracked_sessions")]
    pub max_tracked: usize,
    /// How long a session remains tainted across IPs after one source using it
    /// triggers Tier-2 decoy engagement or a probing/sequence ban (`0s`
    /// disables cross-IP session taint propagation).
    #[serde(default = "minutes15", deserialize_with = "de_duration")]
    pub taint_ttl: Duration,
    /// Total WAF rule blocks across all IPs carrying an already-tainted
    /// session cookie or bearer token before the offending IP is immediately
    /// fast-banned inside window 1 (`0` disables session-taint fast-ban while
    /// keeping `SequenceKind::SessionTaint` scoring).
    #[serde(default = "default_session_taint_fast_ban_blocks")]
    pub taint_fast_ban_blocks: u32,
    /// Also hash `Authorization: Bearer <token>` headers for cross-IP taint
    /// tracking and fast-banning on token-authenticated APIs. Raw tokens are
    /// never retained or logged.
    #[serde(default = "default_true")]
    pub track_bearer: bool,
    /// Inherit Tier-2 CORS-immune decoy coupling (Gravity, Oracle Degradation,
    /// and Shadow eligibility) on a fresh source IP when it presents a
    /// decoy-tainted session cookie or bearer token.
    #[serde(default = "default_true")]
    pub propagate_decoy_coupling: bool,
    /// Lookback window for retroactively tainting recent authenticated
    /// sessions observed from an IP when that IP is later confirmed as an
    /// attacker on an unauthenticated request (Tier-2 decoy engagement,
    /// probing/under-fire/sequence ban, or JWT policy violation). `0s`
    /// disables retroactive session tainting.
    #[serde(default = "minutes5", deserialize_with = "de_duration")]
    pub retroactive_taint_window: Duration,
}

impl Default for SessionSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            cookies: default_session_cookies(),
            baseline_min_observations: default_session_min_observations(),
            baseline_ttl: days30(),
            max_tracked: default_max_tracked_sessions(),
            taint_ttl: minutes15(),
            taint_fast_ban_blocks: default_session_taint_fast_ban_blocks(),
            track_bearer: true,
            propagate_decoy_coupling: true,
            retroactive_taint_window: minutes5(),
        }
    }
}

fn default_session_cookies() -> Vec<String> {
    [
        "session",
        "_session_id",
        "JSESSIONID",
        "PHPSESSID",
        "connect.sid",
        "token",
        "__session",
        "nuxt-session",
        "next-auth.session-token",
        "__Secure-next-auth.session-token",
        "authjs.session-token",
        "__Secure-authjs.session-token",
        "better-auth.session_token",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_session_min_observations() -> u32 {
    2
}

fn default_session_taint_fast_ban_blocks() -> u32 {
    3
}

fn default_max_tracked_sessions() -> usize {
    10_000
}

fn default_probing_min_blocks() -> u32 {
    8
}

fn default_probing_min_rules() -> u32 {
    2
}

fn default_under_fire_min_blocks() -> u32 {
    8
}

fn default_under_fire_min_sources() -> u32 {
    2
}

fn secs15() -> Duration {
    Duration::from_secs(15)
}

fn secs90() -> Duration {
    Duration::from_secs(90)
}

fn minutes2() -> Duration {
    Duration::from_secs(120)
}

fn minutes15() -> Duration {
    Duration::from_secs(15 * 60)
}

fn days30() -> Duration {
    Duration::from_secs(30 * 24 * 60 * 60)
}

fn default_sequence_threshold() -> f64 {
    12.0
}

fn default_sequence_min_windows() -> u32 {
    2
}

fn default_sequence_min_dimensions() -> u32 {
    2
}

fn default_max_connections_per_ip() -> u32 {
    32
}

fn default_max_connections() -> u32 {
    1024
}

fn default_requests_per_second() -> f64 {
    20.0
}

fn default_burst() -> f64 {
    60.0
}

fn default_global_requests_per_second() -> f64 {
    2000.0
}

fn default_max_tracked_ips() -> usize {
    100_000
}

fn default_aggregate_ipv6_prefix() -> u8 {
    64
}

fn default_ban_violations() -> u32 {
    5
}

fn default_behavior_min_requests() -> u32 {
    30
}

fn default_not_found_ratio() -> f64 {
    0.5
}

fn default_distinct_paths() -> u32 {
    40
}

fn default_auth_min_failures() -> u32 {
    20
}

fn default_global_auth_min_failures() -> u32 {
    100
}

fn secs5() -> Duration {
    Duration::from_secs(5)
}

fn secs60() -> Duration {
    Duration::from_secs(60)
}

fn hours1() -> Duration {
    Duration::from_secs(3600)
}

fn secs10() -> Duration {
    Duration::from_secs(10)
}

fn secs30() -> Duration {
    Duration::from_secs(30)
}

fn minutes10() -> Duration {
    Duration::from_secs(600)
}

fn minutes5() -> Duration {
    Duration::from_secs(300)
}

fn hours6() -> Duration {
    Duration::from_secs(6 * 3600)
}

fn default_max_path_bytes() -> usize {
    8 * 1024
}

fn default_max_header_bytes() -> usize {
    32 * 1024
}

fn default_max_headers() -> usize {
    100
}

fn default_max_body_bytes() -> usize {
    8 * 1024 * 1024
}

fn default_websocket_message_bytes() -> usize {
    1024 * 1024
}

fn default_max_response_body_bytes() -> usize {
    1024 * 1024
}

fn default_max_concurrent_streams() -> u32 {
    100
}

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub header_read: Duration,
    pub body_read: Duration,
    pub upstream_connect: Duration,
    pub upstream_response: Duration,
    pub response_body: Duration,
    pub shutdown_grace: Duration,
    pub connection_idle: Duration,
    pub websocket_idle: Duration,
}

impl From<&TimeoutsSpec> for Timeouts {
    fn from(spec: &TimeoutsSpec) -> Self {
        Self {
            header_read: spec.header_read,
            body_read: spec.body_read,
            upstream_connect: spec.upstream_connect,
            upstream_response: spec.upstream_response,
            response_body: spec.response_body,
            shutdown_grace: spec.shutdown_grace,
            connection_idle: spec.connection_idle,
            websocket_idle: spec.websocket_idle,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_path_bytes: usize,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
    pub websocket_message_bytes: usize,
    pub max_response_body_bytes: usize,
    pub body_inspection: BodyInspection,
    pub upload_inspection: UploadInspection,
    pub upload_expansion: UploadExpansion,
    pub upload_image: UploadImageLimits,
    pub max_concurrent_streams: u32,
    pub graphql: Graphql,
    pub jwt: Jwt,
    pub hardening: Hardening,
    pub form: FormLimits,
    pub json: JsonLimits,
    pub saml: SamlLimits,
    pub response_dlp: ResponseDlp,
}

impl Limits {
    fn compile(spec: &LimitsSpec, issues: &mut Vec<String>) -> Self {
        Self {
            max_path_bytes: spec.max_path_bytes,
            max_header_bytes: spec.max_header_bytes,
            max_headers: spec.max_headers,
            max_body_bytes: spec.max_body_bytes,
            websocket_message_bytes: spec.websocket_message_bytes,
            max_response_body_bytes: spec.max_response_body_bytes,
            body_inspection: spec.body_inspection,
            upload_inspection: spec.upload_inspection,
            upload_expansion: spec.upload_expansion,
            upload_image: spec.upload_image,
            max_concurrent_streams: spec.max_concurrent_streams,
            graphql: Graphql::from(&spec.graphql),
            jwt: Jwt::from(&spec.jwt),
            hardening: Hardening::from(&spec.hardening),
            form: spec.form.clone(),
            json: spec.json,
            saml: spec.saml,
            response_dlp: compile_response_dlp(&spec.response_dlp, issues),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseDlpMode {
    #[default]
    Block,
    Log,
    Off,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailDlpScope {
    /// Three-tier policy (default):
    /// 1. Operators (`protection.allowlist` or an active per-client manual
    ///    `admin_access open --client <ip>` override when `exempt_operators`
    ///    is enabled) are exempt.
    /// 2. Unengaged non-operators receive responses with bulk emails masked to
    ///    `<first>***@***.invalid` (including chunked streaming redaction past
    ///    `max_response_body_bytes`); binary SQLite dumps remain blocked.
    /// 3. Confirmed attackers (Tier-2 CORS-immune decoy engagement, active
    ///    tainted session, or confirmed evasion probing/under-fire when
    ///    `include_probing` is true) are blocked / oracle-degraded.
    #[default]
    Tiered,
    /// Inspect responses only for clients already confirmed as attackers
    /// (Tier-2 CORS-immune decoy engagement, active tainted session, or
    /// confirmed evasion probing/under-fire when `include_probing` is true).
    Engaged,
    /// Block bulk email responses for every non-operator client regardless of
    /// attacker state.
    All,
}

impl EmailDlpScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tiered => "tiered",
            Self::Engaged => "engaged",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseDlpSpec {
    pub credit_card: CreditCardDlpSpec,
    pub email: EmailDlpSpec,
    pub user_directory: UserDirectoryDlpSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UserDirectoryDlpSpec {
    pub mode: ResponseDlpMode,
    pub scope: EmailDlpScope,
    pub exempt_operators: bool,
    pub min_records: usize,
    pub include_probing: bool,
    pub exclude_paths: Vec<String>,
}

impl Default for UserDirectoryDlpSpec {
    fn default() -> Self {
        Self {
            mode: ResponseDlpMode::Block,
            scope: EmailDlpScope::Tiered,
            exempt_operators: true,
            min_records: 100,
            include_probing: true,
            exclude_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CreditCardDlpSpec {
    pub mode: ResponseDlpMode,
    pub bulk_threshold: usize,
    pub min_luhn_ratio: f64,
    pub exclude_paths: Vec<String>,
}

impl Default for CreditCardDlpSpec {
    fn default() -> Self {
        Self {
            mode: ResponseDlpMode::Block,
            bulk_threshold: 5,
            min_luhn_ratio: 0.7,
            exclude_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmailDripSpec {
    pub enabled: bool,
    #[serde(deserialize_with = "de_duration")]
    pub window: Duration,
    pub source_min_unique: usize,
    pub route_min_unique: usize,
    pub route_min_sources: usize,
    #[serde(deserialize_with = "de_duration")]
    pub route_duration: Duration,
}

impl Default for EmailDripSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            window: minutes15(),
            source_min_unique: 10,
            route_min_unique: 30,
            route_min_sources: 3,
            route_duration: minutes15(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmailDlpSpec {
    pub mode: ResponseDlpMode,
    pub scope: EmailDlpScope,
    pub exempt_operators: bool,
    pub min_unique: usize,
    pub include_probing: bool,
    pub include_sqlite_dump: bool,
    pub exclude_paths: Vec<String>,
    pub drip: EmailDripSpec,
}

impl Default for EmailDlpSpec {
    fn default() -> Self {
        Self {
            mode: ResponseDlpMode::Block,
            scope: EmailDlpScope::Tiered,
            exempt_operators: true,
            min_unique: 5,
            include_probing: true,
            include_sqlite_dump: true,
            exclude_paths: Vec::new(),
            drip: EmailDripSpec::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResponseDlp {
    pub credit_card: CreditCardDlp,
    pub email: EmailDlp,
    pub user_directory: UserDirectoryDlp,
}

#[derive(Debug, Clone)]
pub struct UserDirectoryDlp {
    pub mode: ResponseDlpMode,
    pub scope: EmailDlpScope,
    pub exempt_operators: bool,
    pub min_records: usize,
    pub include_probing: bool,
    pub exclude_paths: Vec<Regex>,
}

impl UserDirectoryDlp {
    pub fn is_active(&self) -> bool {
        self.mode != ResponseDlpMode::Off
    }

    /// True only when every decoded and normalized form of `raw_path` matches
    /// at least one configured exclusion pattern.
    pub fn is_path_excluded(&self, raw_path: &str) -> bool {
        if self.exclude_paths.is_empty() {
            return false;
        }
        let forms = crate::request_view::routed_path_forms(raw_path);
        self.exclude_paths
            .iter()
            .any(|pattern| forms.iter().all(|form| pattern.is_match(form)))
    }
}

#[derive(Debug, Clone)]
pub struct CreditCardDlp {
    pub mode: ResponseDlpMode,
    pub bulk_threshold: usize,
    pub min_luhn_ratio: f64,
    pub exclude_paths: Vec<Regex>,
}

impl CreditCardDlp {
    pub fn is_active(&self) -> bool {
        self.mode != ResponseDlpMode::Off
    }

    /// True only when every decoded and normalized form of `raw_path` matches
    /// at least one configured exclusion pattern.
    pub fn is_path_excluded(&self, raw_path: &str) -> bool {
        if self.exclude_paths.is_empty() {
            return false;
        }
        let forms = crate::request_view::routed_path_forms(raw_path);
        self.exclude_paths
            .iter()
            .any(|pattern| forms.iter().all(|form| pattern.is_match(form)))
    }
}

#[derive(Debug, Clone)]
pub struct EmailDrip {
    pub enabled: bool,
    pub window: Duration,
    pub source_min_unique: usize,
    pub route_min_unique: usize,
    pub route_min_sources: usize,
    pub route_duration: Duration,
}

impl EmailDrip {
    pub fn is_active(&self) -> bool {
        self.enabled && (self.source_min_unique > 0 || self.route_min_unique > 0)
    }
}

#[derive(Debug, Clone)]
pub struct EmailDlp {
    pub mode: ResponseDlpMode,
    pub scope: EmailDlpScope,
    pub exempt_operators: bool,
    pub min_unique: usize,
    pub include_probing: bool,
    pub include_sqlite_dump: bool,
    pub exclude_paths: Vec<Regex>,
    pub drip: EmailDrip,
}

impl EmailDlp {
    pub fn is_active(&self) -> bool {
        self.mode != ResponseDlpMode::Off
    }

    /// True only when every decoded and normalized form of `raw_path` matches
    /// at least one configured exclusion pattern.
    pub fn is_path_excluded(&self, raw_path: &str) -> bool {
        if self.exclude_paths.is_empty() {
            return false;
        }
        let forms = crate::request_view::routed_path_forms(raw_path);
        self.exclude_paths
            .iter()
            .any(|pattern| forms.iter().all(|form| pattern.is_match(form)))
    }
}

fn compile_response_dlp(spec: &ResponseDlpSpec, issues: &mut Vec<String>) -> ResponseDlp {
    let cc = &spec.credit_card;
    if cc.bulk_threshold == 0 || cc.bulk_threshold > 1000 {
        issues.push(
            "limits.response_dlp.credit_card.bulk_threshold must be between 1 and 1000".to_owned(),
        );
    }
    if !cc.min_luhn_ratio.is_finite() || !(0.1..=1.0).contains(&cc.min_luhn_ratio) {
        issues.push(
            "limits.response_dlp.credit_card.min_luhn_ratio must be between 0.1 and 1.0".to_owned(),
        );
    }
    if cc.exclude_paths.len() > 64 {
        issues.push(
            "limits.response_dlp.credit_card.exclude_paths must contain at most 64 entries"
                .to_owned(),
        );
    }
    let exclude_paths = compile_regexes(
        &cc.exclude_paths,
        "limits.response_dlp.credit_card.exclude_paths",
        issues,
    );

    let email = &spec.email;
    if email.min_unique == 0 || email.min_unique > 1000 {
        issues.push("limits.response_dlp.email.min_unique must be between 1 and 1000".to_owned());
    }
    if email.exclude_paths.len() > 64 {
        issues.push(
            "limits.response_dlp.email.exclude_paths must contain at most 64 entries".to_owned(),
        );
    }
    let email_exclude_paths = compile_regexes(
        &email.exclude_paths,
        "limits.response_dlp.email.exclude_paths",
        issues,
    );

    let user_directory = &spec.user_directory;
    if !(2..=10000).contains(&user_directory.min_records) {
        issues.push(
            "limits.response_dlp.user_directory.min_records must be between 2 and 10000".to_owned(),
        );
    }
    if user_directory.exclude_paths.len() > 64 {
        issues.push(
            "limits.response_dlp.user_directory.exclude_paths must contain at most 64 entries"
                .to_owned(),
        );
    }
    let user_directory_exclude_paths = compile_regexes(
        &user_directory.exclude_paths,
        "limits.response_dlp.user_directory.exclude_paths",
        issues,
    );

    let drip = &email.drip;
    if drip.window < secs10() || drip.window > hours24() {
        issues.push("limits.response_dlp.email.drip.window must be between 10s and 24h".to_owned());
    }
    if drip.source_min_unique > 1000 {
        issues.push(
            "limits.response_dlp.email.drip.source_min_unique must be at most 1000".to_owned(),
        );
    }
    if drip.route_min_unique > 5000 {
        issues.push(
            "limits.response_dlp.email.drip.route_min_unique must be at most 5000".to_owned(),
        );
    }
    if drip.route_min_unique > 0 && (drip.route_min_sources == 0 || drip.route_min_sources > 1000) {
        issues.push(
            "limits.response_dlp.email.drip.route_min_sources must be between 1 and 1000"
                .to_owned(),
        );
    }
    if drip.route_duration < secs10() || drip.route_duration > hours24() {
        issues.push(
            "limits.response_dlp.email.drip.route_duration must be between 10s and 24h".to_owned(),
        );
    }

    ResponseDlp {
        credit_card: CreditCardDlp {
            mode: cc.mode,
            bulk_threshold: cc.bulk_threshold,
            min_luhn_ratio: cc.min_luhn_ratio,
            exclude_paths,
        },
        email: EmailDlp {
            mode: email.mode,
            scope: email.scope,
            exempt_operators: email.exempt_operators,
            min_unique: email.min_unique,
            include_probing: email.include_probing,
            include_sqlite_dump: email.include_sqlite_dump,
            exclude_paths: email_exclude_paths,
            drip: EmailDrip {
                enabled: drip.enabled,
                window: drip.window,
                source_min_unique: drip.source_min_unique,
                route_min_unique: drip.route_min_unique,
                route_min_sources: drip.route_min_sources,
                route_duration: drip.route_duration,
            },
        },
        user_directory: UserDirectoryDlp {
            mode: user_directory.mode,
            scope: user_directory.scope,
            exempt_operators: user_directory.exempt_operators,
            min_records: user_directory.min_records,
            include_probing: user_directory.include_probing,
            exclude_paths: user_directory_exclude_paths,
        },
    }
}

#[derive(Debug, Clone)]
pub struct Graphql {
    pub enabled: bool,
    pub paths: Vec<String>,
    pub max_depth: usize,
    pub max_fields: usize,
    pub block_introspection: bool,
}

impl From<&GraphqlSpec> for Graphql {
    fn from(spec: &GraphqlSpec) -> Self {
        Self {
            enabled: spec.enabled,
            paths: spec.paths.clone(),
            max_depth: spec.max_depth,
            max_fields: spec.max_fields,
            block_introspection: spec.block_introspection,
        }
    }
}

impl Graphql {
    /// True when `path` names a GraphQL endpoint. Every path segment is
    /// compared case-insensitively so `/api/graphql`, `/v1/graphql`, and
    /// `/gql` are recognized without configuration; `paths` adds endpoints
    /// whose path does not contain one of those names. Matrix parameters
    /// (`;jsessionid=...`) and trailing slashes are ignored for both forms,
    /// mirroring the servlet and Rack routing this guard defends.
    pub fn matches_path(&self, path: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let path = trim_path(path);
        let stripped = path_without_matrix_params(path);
        let normalized = crate::decoding::normalize_path(&stripped);
        let plain = trim_path(normalized.as_deref().unwrap_or(&stripped));
        if self.paths.iter().any(|candidate| {
            path_without_matrix_params(trim_path(candidate)).eq_ignore_ascii_case(plain)
        }) {
            return true;
        }
        plain.split('/').any(|segment| {
            segment.eq_ignore_ascii_case("graphql") || segment.eq_ignore_ascii_case("gql")
        })
    }
}

/// JWT inspection policy. Explicit algorithm and claim pinning (`enabled` /
/// `allowed_algorithms`) stays opt-in because allowed issuers and algorithms
/// are application-specific, while scalar identity-claim validation and
/// origin-observed algorithm-confusion detection are independent guards enabled
/// by default unless disabled with `scalar_identity_claims: false` or
/// `algorithm_confusion: false`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtSpec {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub require_exp: bool,
    #[serde(default)]
    pub allowed_issuers: Vec<String>,
    #[serde(default)]
    pub allowed_audiences: Vec<String>,
    #[serde(default = "secs60", deserialize_with = "de_duration")]
    pub leeway: Duration,
    #[serde(default = "default_true")]
    pub scalar_identity_claims: bool,
    #[serde(default = "default_true")]
    pub algorithm_confusion: bool,
}

impl Default for JwtSpec {
    fn default() -> Self {
        Self {
            enabled: None,
            allowed_algorithms: Vec::new(),
            require_exp: false,
            allowed_issuers: Vec::new(),
            allowed_audiences: Vec::new(),
            leeway: secs60(),
            scalar_identity_claims: true,
            algorithm_confusion: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Jwt {
    pub enabled: bool,
    pub allowed_algorithms: Vec<String>,
    pub require_exp: bool,
    pub allowed_issuers: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub leeway: Duration,
    pub scalar_identity_claims: bool,
    pub algorithm_confusion: bool,
}

impl From<&JwtSpec> for Jwt {
    fn from(spec: &JwtSpec) -> Self {
        Self {
            enabled: jwt_enabled(spec),
            allowed_algorithms: spec
                .allowed_algorithms
                .iter()
                .map(|algorithm| algorithm.to_ascii_uppercase())
                .collect(),
            require_exp: spec.require_exp,
            allowed_issuers: spec.allowed_issuers.clone(),
            allowed_audiences: spec.allowed_audiences.clone(),
            leeway: spec.leeway,
            scalar_identity_claims: spec.scalar_identity_claims,
            algorithm_confusion: spec.algorithm_confusion,
        }
    }
}

fn jwt_enabled(spec: &JwtSpec) -> bool {
    spec.enabled.unwrap_or(!spec.allowed_algorithms.is_empty())
}

impl Jwt {
    pub fn allowed(&self) -> &[String] {
        if self.enabled {
            &self.allowed_algorithms
        } else {
            &[]
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled || self.scalar_identity_claims || self.algorithm_confusion
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardeningSpec {
    #[serde(default)]
    pub ssrf: SsrfSpec,
    #[serde(default)]
    pub duplicate_parameters: DuplicateSpec,
    #[serde(default)]
    pub cache_deception: CacheDeceptionSpec,
    #[serde(default)]
    pub redirects: RedirectSpec,
    /// Built-in SQL quote-breakout `||` concatenation / SQLite `==` expression
    /// injection guard evaluated alongside request rules (respects `ALLOW`,
    /// `content_routes`, `mode: detection`, and `disabled_rules`).
    #[serde(default = "default_true")]
    pub sql_concat: bool,
}

impl Default for HardeningSpec {
    fn default() -> Self {
        Self {
            ssrf: SsrfSpec::default(),
            duplicate_parameters: DuplicateSpec::default(),
            cache_deception: CacheDeceptionSpec::default(),
            redirects: RedirectSpec::default(),
            sql_concat: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsrfSpec {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub internal_hosts: Vec<String>,
    #[serde(default)]
    pub internal_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DuplicateSpec {
    pub enabled: bool,
    /// Check every conflicting parameter name. The default checks only
    /// privilege, identity, redirect, and signed-hash names so ordinary array
    /// parameters are not rejected.
    pub strict: bool,
    pub json_keys: bool,
    pub allow_parameters: Vec<String>,
    #[serde(default = "default_signing_parameters")]
    pub signing_parameters: Vec<String>,
}

impl Default for DuplicateSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            strict: false,
            json_keys: true,
            allow_parameters: Vec::new(),
            signing_parameters: default_signing_parameters(),
        }
    }
}

fn default_signing_parameters() -> Vec<String> {
    vec!["_hash".to_owned()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheDeceptionSpec {
    pub enabled: bool,
    pub static_suffixes: Vec<String>,
    pub auth_cookies: Vec<String>,
    pub exempt_prefixes: Option<Vec<String>>,
}

impl Default for CacheDeceptionSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            static_suffixes: Vec::new(),
            auth_cookies: Vec::new(),
            exempt_prefixes: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectSpec {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub parameters: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Hardening {
    pub ssrf: SsrfPolicy,
    pub duplicates: DuplicatePolicy,
    pub cache: CachePolicy,
    pub redirects: RedirectPolicy,
    pub sql_concat: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SsrfPolicy {
    pub enabled: bool,
    pub internal_hosts: Vec<String>,
    pub internal_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DuplicatePolicy {
    pub enabled: bool,
    pub strict: bool,
    pub json_keys: bool,
    pub allow_parameters: Vec<String>,
    pub signing_parameters: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CachePolicy {
    pub enabled: bool,
    pub static_suffixes: Vec<String>,
    pub auth_cookies: Vec<String>,
    pub exempt_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RedirectPolicy {
    pub enabled: bool,
    pub allowed_hosts: Vec<String>,
    pub parameters: Vec<String>,
}

fn ssrf_enabled(spec: &SsrfSpec) -> bool {
    spec.enabled
        .unwrap_or(!spec.internal_hosts.is_empty() || !spec.internal_suffixes.is_empty())
}

fn redirects_enabled(spec: &RedirectSpec) -> bool {
    spec.enabled.unwrap_or(!spec.allowed_hosts.is_empty())
}

impl From<&HardeningSpec> for Hardening {
    fn from(spec: &HardeningSpec) -> Self {
        Self {
            ssrf: SsrfPolicy {
                enabled: ssrf_enabled(&spec.ssrf),
                internal_hosts: spec
                    .ssrf
                    .internal_hosts
                    .iter()
                    .map(|host| host.to_ascii_lowercase())
                    .collect(),
                internal_suffixes: spec
                    .ssrf
                    .internal_suffixes
                    .iter()
                    .map(|suffix| suffix.trim_start_matches('.').to_ascii_lowercase())
                    .collect(),
            },
            duplicates: DuplicatePolicy {
                enabled: spec.duplicate_parameters.enabled,
                strict: spec.duplicate_parameters.strict,
                json_keys: spec.duplicate_parameters.json_keys,
                allow_parameters: spec
                    .duplicate_parameters
                    .allow_parameters
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                signing_parameters: spec.duplicate_parameters.signing_parameters.clone(),
            },
            redirects: RedirectPolicy {
                enabled: redirects_enabled(&spec.redirects),
                allowed_hosts: spec
                    .redirects
                    .allowed_hosts
                    .iter()
                    .map(|host| host.to_ascii_lowercase())
                    .collect(),
                parameters: if spec.redirects.parameters.is_empty() {
                    DEFAULT_REDIRECT_PARAMETERS
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect()
                } else {
                    spec.redirects
                        .parameters
                        .iter()
                        .map(|name| name.to_ascii_lowercase())
                        .collect()
                },
            },
            cache: CachePolicy {
                enabled: spec.cache_deception.enabled,
                static_suffixes: if spec.cache_deception.static_suffixes.is_empty() {
                    DEFAULT_CACHE_SUFFIXES
                        .iter()
                        .map(|suffix| (*suffix).to_owned())
                        .collect()
                } else {
                    spec.cache_deception
                        .static_suffixes
                        .iter()
                        .map(|suffix| suffix.to_ascii_lowercase())
                        .collect()
                },
                auth_cookies: if spec.cache_deception.auth_cookies.is_empty() {
                    DEFAULT_AUTH_COOKIES
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect()
                } else {
                    spec.cache_deception
                        .auth_cookies
                        .iter()
                        .map(|name| name.to_ascii_lowercase())
                        .collect()
                },
                exempt_prefixes: match &spec.cache_deception.exempt_prefixes {
                    None => DEFAULT_CACHE_EXEMPT_PREFIXES
                        .iter()
                        .map(|prefix| (*prefix).to_owned())
                        .collect(),
                    Some(prefixes) => prefixes
                        .iter()
                        .map(|prefix| prefix.to_ascii_lowercase())
                        .collect(),
                },
            },
            sql_concat: spec.sql_concat,
        }
    }
}

const DEFAULT_CACHE_EXEMPT_PREFIXES: &[&str] = &[
    "/static/",
    "/assets/",
    "/build/",
    "/dist/",
    "/_next/static/",
    "/_nuxt/",
    "/_app/",
    "/_astro/",
    "/_build/",
    "/images/",
    "/img/",
    "/fonts/",
    "/media/",
    "/public/",
    "/chunks/",
    "/js/",
    "/css/",
];

const DEFAULT_CACHE_SUFFIXES: &[&str] = &[
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot",
];
const DEFAULT_AUTH_COOKIES: &[&str] = &[
    "session",
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "access_token",
    "id_token",
];
const DEFAULT_REDIRECT_PARAMETERS: &[&str] = &[
    "redirect_uri",
    "redirect",
    "redirect_url",
    "redirect_to",
    "return_to",
    "next",
    "continue",
    "goto",
    "dest",
    "destination",
    "target_url",
    "out_url",
];

fn trim_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

fn path_without_matrix_params(path: &str) -> String {
    path.split('/')
        .map(|segment| segment.split(';').next().unwrap_or(segment))
        .collect::<Vec<_>>()
        .join("/")
}

/// Where automatically managed certificates are cached between restarts.
pub const DEFAULT_ACME_CACHE_DIR: &str = "/var/lib/kunato/acme";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub acme: Option<Acme>,
}

/// Resolved ACME settings: the directory URL and cache path defaults are
/// applied here so the runtime never deals with optional variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acme {
    pub domains: Vec<String>,
    pub contact: Option<String>,
    pub directory: String,
    pub cache_dir: PathBuf,
    pub allowed_origins: Vec<String>,
    pub profile: Option<String>,
    pub key_type: AcmeKeyType,
    /// Whether `certs/cert.pem` and `certs/cert.meta.json` are written group-readable
    /// (`0640` in `0750`) so a remote `kunato-console` user can read them without
    /// touching `account/account.key`.
    pub cert_share_mode: bool,
}

impl From<&TlsSpec> for Tls {
    fn from(spec: &TlsSpec) -> Self {
        Self {
            cert_file: spec.cert_file.clone(),
            key_file: spec.key_file.clone(),
            acme: spec
                .acme
                .as_ref()
                .filter(|acme| acme.enabled)
                .map(Acme::from),
        }
    }
}

impl From<&AcmeSpec> for Acme {
    fn from(spec: &AcmeSpec) -> Self {
        let directory = spec.directory.clone().unwrap_or_else(|| {
            match spec.staging {
                true => crate::acme::LETS_ENCRYPT_STAGING_DIRECTORY,
                false => crate::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            }
            .to_owned()
        });
        Self {
            domains: spec.domains.clone(),
            contact: spec.contact.clone(),
            directory,
            cache_dir: spec
                .cache_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_ACME_CACHE_DIR)),
            allowed_origins: spec.allowed_origins.clone(),
            profile: spec.profile.clone(),
            key_type: spec.key_type,
            cert_share_mode: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Http3 {
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
}

fn http3_enabled(spec: &Http3Spec, tls: &Option<TlsSpec>) -> bool {
    spec.enabled.unwrap_or(tls.is_some())
}

impl Http3 {
    fn from_spec(spec: &Http3Spec, tls: &Option<TlsSpec>) -> Self {
        Self {
            enabled: http3_enabled(spec, tls),
            listen: spec.listen,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RulesUpdate {
    pub enabled: bool,
    pub url: Option<Uri>,
    pub checksum_url: Option<Uri>,
    pub allow_unsigned: bool,
    pub interval: Duration,
    pub jitter_percent: u8,
    pub max_bytes: usize,
}

impl Default for RulesUpdate {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            checksum_url: None,
            allow_unsigned: false,
            interval: hours24(),
            jitter_percent: default_jitter_percent(),
            max_bytes: default_max_rules_bytes(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResponseHeaders {
    remove: Vec<HeaderName>,
    set: Vec<(HeaderName, HeaderValue)>,
}

impl ResponseHeaders {
    /// Remove and replace configured response headers. Removal runs first, so a
    /// name that appears in both lists is replaced rather than deleted.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name, value.clone());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl From<&AdminSpec> for Admin {
    fn from(spec: &AdminSpec) -> Self {
        Self {
            enabled: spec.enabled,
            listen: spec.listen,
        }
    }
}

/// Compiled monitoring console configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Console {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub source: SocketAddr,
    pub instance: String,
    pub storage_dir: PathBuf,
    pub max_bytes: u64,
    pub event_retention: Duration,
    pub allowed_clients: Vec<IpNet>,
    pub allowed_hosts: Option<AllowedHosts>,
    pub auth: Option<ConsoleAuth>,
    pub tls: Option<ConsoleTls>,
    pub edr: ConsoleEdr,
    pub ip_info: ConsoleIpInfo,
}

impl Console {
    /// Whether this console accepts connections from outside the host.
    pub fn is_remote(&self) -> bool {
        !self.listen.ip().is_loopback()
    }

    pub fn auth_enabled(&self) -> bool {
        self.auth.is_some()
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleIpInfo {
    pub asn_database: Option<PathBuf>,
    pub rdap: ConsoleRdap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleRdap {
    pub enabled: bool,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    pub cache_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleEdr {
    pub enabled: bool,
    pub window: Duration,
    pub baseline: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleAuth {
    pub token_file: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleTls {
    pub cert_file: PathBuf,
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Protection {
    pub enabled: bool,
    pub mode: EnforcementMode,
    pub allowlist: Vec<IpNet>,
    pub max_connections_per_ip: u32,
    pub max_connections: u32,
    pub requests_per_second: f64,
    pub burst: f64,
    pub global_requests_per_second: f64,
    pub max_tracked_ips: usize,
    pub aggregate_ipv6_prefix: u8,
    pub ban: BanConfig,
    pub behavior: BehaviorConfig,
}

#[derive(Debug, Clone)]
pub struct BehaviorConfig {
    pub enabled: bool,
    pub window: Duration,
    pub min_requests: u32,
    pub enumeration: EnumerationConfig,
    pub auth: AuthConfig,
    pub global_auth: GlobalAuthConfig,
    pub scraping: ScrapingConfig,
    pub session: SessionConfig,
    pub sequence: SequenceConfig,
    pub probing: ProbingConfig,
    pub under_fire: UnderFireConfig,
}

impl BehaviorConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            window: secs60(),
            min_requests: default_behavior_min_requests(),
            enumeration: EnumerationConfig {
                enabled: false,
                action: BehaviorAction::Log,
                not_found_ratio: default_not_found_ratio(),
                distinct_paths: default_distinct_paths(),
                detect_spa_soft_404: false,
                count_server_errors: false,
            },
            auth: AuthConfig {
                enabled: false,
                action: BehaviorAction::Log,
                min_failures: default_auth_min_failures(),
                paths: RegexSet::empty(),
                success: Vec::new(),
            },
            global_auth: GlobalAuthConfig {
                enabled: false,
                window: secs60(),
                min_failures: default_global_auth_min_failures(),
                action: BehaviorAction::Log,
                ban: secs60(),
            },
            scraping: ScrapingConfig {
                enabled: false,
                action: BehaviorAction::Log,
                min_requests: default_scraping_min_requests(),
                distinct_paths: default_scraping_distinct_paths(),
            },
            session: SessionConfig {
                enabled: false,
                cookies: Vec::new(),
                baseline_min_observations: default_session_min_observations(),
                baseline_ttl: days30(),
                max_tracked: default_max_tracked_sessions(),
                taint_ttl: Duration::ZERO,
                taint_fast_ban_blocks: 0,
                track_bearer: false,
                propagate_decoy_coupling: false,
                retroactive_taint_window: Duration::ZERO,
            },
            sequence: SequenceConfig {
                enabled: false,
                action: BehaviorAction::Log,
                short_window: minutes10(),
                long_window: hours24(),
                half_life: hours6(),
                threshold: default_sequence_threshold(),
                min_windows: default_sequence_min_windows(),
                min_dimensions: default_sequence_min_dimensions(),
                ban: minutes5(),
            },
            probing: ProbingConfig {
                enabled: false,
                action: BehaviorAction::Log,
                window: minutes2(),
                min_blocks: default_probing_min_blocks(),
                min_rules: default_probing_min_rules(),
                ban: minutes2(),
            },
            under_fire: UnderFireConfig {
                enabled: false,
                action: BehaviorAction::Log,
                window: minutes5(),
                min_blocks: default_under_fire_min_blocks(),
                min_sources: default_under_fire_min_sources(),
                ban: minutes2(),
            },
        }
    }
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EnumerationConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub not_found_ratio: f64,
    pub distinct_paths: u32,
    pub detect_spa_soft_404: bool,
    pub count_server_errors: bool,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub min_failures: u32,
    pub paths: RegexSet,
    pub success: Vec<AuthSuccessEndpoint>,
}

/// A compiled authentication-success endpoint. Success is an upstream outcome
/// only: local blocks, errors, and redirects generated by Kunato never reach
/// the observation hook.
#[derive(Debug, Clone)]
pub struct AuthSuccessEndpoint {
    pub path: Regex,
    pub methods: Vec<String>,
    pub statuses: Vec<u16>,
}

impl AuthSuccessEndpoint {
    pub fn accepts_outcome(&self, method: &Method, status: u16) -> bool {
        self.statuses.contains(&status) && self.methods.iter().any(|value| value == method.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub enabled: bool,
    pub cookies: Vec<String>,
    pub baseline_min_observations: u32,
    pub baseline_ttl: Duration,
    pub max_tracked: usize,
    pub taint_ttl: Duration,
    pub taint_fast_ban_blocks: u32,
    pub track_bearer: bool,
    pub propagate_decoy_coupling: bool,
    pub retroactive_taint_window: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct GlobalAuthConfig {
    pub enabled: bool,
    pub window: Duration,
    pub min_failures: u32,
    pub action: BehaviorAction,
    pub ban: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct ScrapingConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub min_requests: u32,
    pub distinct_paths: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct SequenceConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub short_window: Duration,
    pub long_window: Duration,
    pub half_life: Duration,
    pub threshold: f64,
    pub min_windows: u32,
    pub min_dimensions: u32,
    pub ban: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct ProbingConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub window: Duration,
    pub min_blocks: u32,
    pub min_rules: u32,
    pub ban: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct UnderFireConfig {
    pub enabled: bool,
    pub action: BehaviorAction,
    pub window: Duration,
    pub min_blocks: u32,
    pub min_sources: u32,
    pub ban: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct BanConfig {
    pub violations: u32,
    pub window: Duration,
    pub duration: Duration,
    pub max_duration: Duration,
    pub obfuscate_retry_after: bool,
    pub retry_after_min: Duration,
    pub retry_after_max: Duration,
    pub probe_extension: Duration,
}

#[derive(Debug, Clone)]
pub struct Upstream {
    scheme: String,
    authority: String,
}

impl Upstream {
    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub fn port(&self) -> u16 {
        let default = if self.scheme == "https" { 443 } else { 80 };
        url_port_and_dns(&format!("{}://{}", self.scheme, self.authority), default)
            .map(|(port, _)| port)
            .unwrap_or(default)
    }

    pub fn is_ip_literal(&self) -> bool {
        url_port_and_dns(&format!("{}://{}", self.scheme, self.authority), 80)
            .is_some_and(|(_, needs_dns)| !needs_dns)
    }

    pub fn request_uri(&self, path_and_query: &str) -> Result<Uri, http::Error> {
        Uri::builder()
            .scheme(self.scheme.as_str())
            .authority(self.authority.as_str())
            .path_and_query(path_and_query)
            .build()
    }
}

#[derive(Debug, Clone)]
pub struct ContentRoute {
    path: Regex,
    methods: Option<Vec<Method>>,
}

impl ContentRoute {
    /// Every path form must match so a request cannot be normalized by the
    /// upstream into a different endpoint after the body rules were skipped.
    fn matches(&self, method: &Method, path_forms: &[std::borrow::Cow<'_, str>]) -> bool {
        if let Some(methods) = &self.methods
            && !methods.contains(method)
        {
            return false;
        }
        !path_forms.is_empty() && path_forms.iter().all(|form| self.path.is_match(form))
    }
}

#[derive(Debug)]
pub struct CompiledConfig {
    pub observation_id: String,
    pub listen: SocketAddr,
    pub upstream: Upstream,
    pub allowed_hosts: Option<AllowedHosts>,
    pub client_ip: ClientIp,
    pub geoip: Arc<crate::geoip::GeoIp>,
    pub country_policy: Option<CountryPolicy>,
    pub content_routes: Vec<ContentRoute>,
    pub decoys: crate::decoy::config::Policy,
    pub categories: Vec<CompiledCategory>,
    pub timeouts: Timeouts,
    pub limits: Limits,
    pub protection: Protection,
    pub admin: Admin,
    pub console: Console,
    pub admin_access: AdminAccess,
    pub tls: Option<Tls>,
    pub http3: Http3,
    pub response_headers: ResponseHeaders,
    pub error_page: ErrorPageConfig,
    pub php: Php,
    pub rules_file: Option<PathBuf>,
    pub overrides_file: Option<PathBuf>,
    pub rules_update: RulesUpdate,
    pub sandbox: SandboxSpec,
}

impl CompiledConfig {
    /// Global enforcement policy. Detection mode records `BLOCK` decisions
    /// without enforcing them; availability controls remain active.
    pub fn mode(&self) -> EnforcementMode {
        self.protection.mode
    }

    /// Warning to log while rule and policy blocks are recorded but not
    /// enforced, so an operator cannot mistake detection for protection.
    pub fn detection_warning(&self) -> Option<String> {
        self.mode().is_detection().then(|| {
            "mode is `detection`: BLOCK rule matches, behavioral bans, and decoy \
             credential rejection are recorded but not enforced, so matching traffic is \
             forwarded. Resource, protocol, and admission controls (rate limits, \
             connection caps, body/form/upload/SAML/GraphQL/PHP checks, hardening, \
             country policy, host policy, and administrative access) remain enforced. \
             Review the audit log, add minimal exclusions, then set `mode: blocking`."
                .to_owned()
        })
    }

    pub fn decoy_routes(&self) -> Vec<String> {
        if !self.decoys.enabled {
            return Vec::new();
        }
        let mut routes = Vec::new();
        for site in &self.decoys.sites {
            routes.push(format!(
                "decoy site={} origin={} path={} sink",
                site.name, site.origin, site.sink
            ));
            for (path, template) in &site.traps {
                routes.push(format!(
                    "decoy site={} origin={} path={} template={}",
                    site.name,
                    site.origin,
                    path,
                    template.name()
                ));
            }
            for family in &self.decoys.families {
                routes.push(format!(
                    "decoy site={} origin={} family={}",
                    site.name,
                    site.origin,
                    family.name()
                ));
            }
            if self.decoys.ghost.upstream_404
                || self.decoys.ghost.rule_404
                || self.decoys.ghost.spa_soft_404
            {
                routes.push(format!(
                    "decoy site={} ghost=upstream:{},rules:{},spa-soft-404:{}",
                    site.name,
                    self.decoys.ghost.upstream_404,
                    self.decoys.ghost.rule_404,
                    self.decoys.ghost.spa_soft_404
                ));
            }
            if self.decoys.discovery.robots
                || self.decoys.discovery.sitemap
                || self.decoys.discovery.security_txt
            {
                routes.push(format!(
                    "decoy site={} discovery=robots:{},sitemap:{},security-txt:{}",
                    site.name,
                    self.decoys.discovery.robots,
                    self.decoys.discovery.sitemap,
                    self.decoys.discovery.security_txt
                ));
            }
            if self.decoys.ladder {
                routes.push(format!(
                    "decoy site={} origin={} path={} template=api-docs",
                    site.name, site.origin, site.docs
                ));
                routes.push(format!(
                    "decoy site={} origin={} path={} template=storage-list",
                    site.name, site.origin, site.export
                ));
                routes.push(format!(
                    "decoy site={} origin={} path={} template=webhook-ok",
                    site.name, site.origin, site.webhook
                ));
                routes.push(format!(
                    "decoy site={} origin={} path={} template=notes",
                    site.name, site.origin, site.beacon
                ));
            }
            if self.decoys.trail.enabled {
                routes.push(format!(
                    "decoy site={} origin={} path={}/<cursor> template=restore-trail landing={}",
                    site.name, site.origin, site.trail, self.decoys.trail.landing
                ));
            }
            if self.decoys.mcp.enabled {
                routes.push(format!(
                    "decoy site={} origin={} path={} template=mirage-mcp",
                    site.name, site.origin, site.mcp
                ));
            }
            if self.decoys.shadow.enabled {
                routes.push(format!(
                    "decoy site={} origin={} path={}/* template=shadow-reality",
                    site.name, site.origin, site.shadow
                ));
            }
        }
        routes
    }

    /// One-line startup summary so an operator can see that decoys are active,
    /// which shape families are enabled, and whether a fallback site exists.
    pub fn decoy_summary(&self) -> Option<String> {
        if !self.decoys.enabled {
            return None;
        }
        let families = self
            .decoys
            .families
            .iter()
            .map(|family| family.name())
            .collect::<Vec<_>>()
            .join(",");
        let default_site = self
            .decoys
            .default_site
            .map(|index| self.decoys.sites[index].name.as_str())
            .unwrap_or("none");
        Some(format!(
            "decoys active: sites={} on_reuse={} camouflage={} phantom={} coupling={} steering={} mcp={} shadow={} families=[{}] ghost=upstream:{},rules:{},spa-soft-404:{} discovery=robots:{},sitemap:{},security-txt:{} ladder:{} trail:{}:{} default_site={}",
            self.decoys.sites.len(),
            self.decoys.on_reuse.as_str(),
            self.decoys.camouflage.mode.as_str(),
            self.decoys.phantom.summary(),
            self.decoys.coupling.summary(),
            self.decoys.steering.summary(),
            self.decoys.mcp.summary(),
            self.decoys.shadow.summary(),
            families,
            self.decoys.ghost.upstream_404,
            self.decoys.ghost.rule_404,
            self.decoys.ghost.spa_soft_404,
            self.decoys.discovery.robots,
            self.decoys.discovery.sitemap,
            self.decoys.discovery.security_txt,
            self.decoys.ladder,
            self.decoys.trail.enabled,
            self.decoys.trail.landing,
            default_site
        ))
    }

    pub fn decoy_warnings(&self) -> Vec<String> {
        if !self.decoys.enabled {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        if !self.protection.enabled {
            warnings.push("decoys are suppressed because protection is disabled; owned paths use normal routing".to_owned());
        }
        if self.decoys.phantom.enabled
            && self.decoys.on_reuse == crate::decoy::config::ReuseAction::Block
        {
            warnings.push(
                "decoys: phantom query oracles on authenticated routes are masked while on_reuse is BLOCK"
                    .to_owned(),
            );
        }
        if self.decoys.coupling.enabled {
            let coupling = &self.decoys.coupling;
            if coupling.sequence.enabled
                && (!self.protection.behavior.enabled || !self.protection.behavior.sequence.enabled)
            {
                warnings.push(
                    "decoys: coupling.sequence is enabled but protection.behavior.sequence is disabled; decoy engagement will not score sequence"
                        .to_owned(),
                );
            }
            if coupling.lock_admin_access.enabled && !self.admin_access.enabled {
                warnings.push(
                    "decoys: coupling.lock_admin_access is enabled but admin_access is disabled; decoy engagement will not lock administrative routes"
                        .to_owned(),
                );
            }
            if coupling.lock_admin_access.enabled
                && self.admin_access.enabled
                && coupling.lock_admin_access.scope == crate::decoy::config::AdminLockScope::Global
                && self.protection.allowlist.is_empty()
                && !self.admin.enabled
            {
                warnings.push(
                    "decoys: coupling.lock_admin_access uses scope=global without protection.allowlist or the admin listener; an active decoy event will temporarily lock all clients out of admin_access routes until ttl expires"
                        .to_owned(),
                );
            }
            if coupling.gravity.enabled
                && coupling.gravity.requests_per_second >= self.protection.requests_per_second
            {
                warnings.push(
                    "decoys: coupling.gravity.requests_per_second is not lower than protection.requests_per_second; baseline rate limiting takes precedence"
                        .to_owned(),
                );
            }
        }
        if self.decoys.steering.enabled
            && !self.decoys.trail.enabled
            && (self.decoys.steering.high_cot_artifacts
                || self.decoys.steering.milestones
                || self.decoys.steering.deterrence)
        {
            warnings.push(
                "decoys: steering trail features (high_cot_artifacts, milestones, deterrence) are inactive while decoys.trail.enabled is false"
                    .to_owned(),
            );
        }
        if self.decoys.shadow.enabled && !self.decoys.coupling.enabled {
            warnings.push(
                "decoys: shadow reality is enabled but decoys.coupling is disabled; active engagement tracking is inactive so shadow capture will not trigger"
                    .to_owned(),
            );
        }
        if self.decoys.shadow.enabled && !self.admin_access.enabled {
            warnings.push(
                "decoys: shadow reality is enabled but admin_access is disabled; administrative routes will not be intercepted into the mirror realm"
                    .to_owned(),
            );
        }
        for site in &self.decoys.sites {
            for path in
                std::iter::once(site.sink.as_str()).chain(site.traps.keys().map(String::as_str))
            {
                let forms = crate::request_view::path_forms(path);
                let admin = self.admin_access.enabled
                    && self
                        .admin_access
                        .functions
                        .iter()
                        .any(|function| function.matches(&forms));
                let content = self
                    .content_routes
                    .iter()
                    .any(|route| route.path.is_match(path));
                let graphql = self.limits.graphql.enabled && self.limits.graphql.matches_path(path);
                let php = http::Request::builder()
                    .uri(path)
                    .header("host", site.origin.trim_start_matches("https://"))
                    .body(())
                    .ok()
                    .is_some_and(|request| self.php.matches(&request.into_parts().0));
                if admin || content || graphql || php {
                    warnings.push(format!("decoy site={} path={} overlaps application scope (admin_access={}, content_route={}, graphql={}, php={}); early gates take precedence",site.name,path,admin,content,graphql,php));
                }
            }
        }
        warnings
    }

    /// Route check for callers that only have the request head, so body
    /// inspection can be skipped before the body is collected.
    pub fn is_content_route(&self, method: &Method, uri: &Uri) -> bool {
        if self.content_routes.is_empty() {
            return false;
        }
        let forms = crate::request_view::routed_path_forms(uri.path());
        self.content_routes
            .iter()
            .any(|route| route.matches(method, &forms))
    }

    pub fn has_response_rules(&self) -> bool {
        self.categories
            .iter()
            .any(|category| category.phase == Phase::Response && !category.rules.is_empty())
    }

    pub fn has_body_target_rules(&self) -> bool {
        self.categories.iter().any(|category| {
            category
                .rules
                .iter()
                .any(|rule| targets(&rule.matcher, TARGET_BODY))
        })
    }

    /// Warning to log when body rules are configured in `stream` mode, where
    /// the uninspected remainder can carry a payload past every body rule.
    pub fn body_inspection_warning(&self) -> Option<String> {
        if self.limits.body_inspection != BodyInspection::Stream {
            return None;
        }
        let subject = match (
            self.has_body_target_rules(),
            self.limits.upload_inspection != UploadInspection::Off,
        ) {
            (true, true) => "body rules and multipart uploads",
            (true, false) => "body rules",
            (false, true) => "multipart uploads",
            (false, false) => return None,
        };
        Some(format!(
            "limits.body_inspection is `stream`: only the first {} bytes are inspected for \
             {subject} and larger request bodies may be forwarded uninspected; set `strict` to \
             reject them unless a rule allows the request. Enabled form limits and PHP profiles \
             still reject forms that cannot be inspected completely",
            self.limits.max_body_bytes
        ))
    }

    /// Warning to log when an enabled ACME domain is missing from
    /// `allowed_hosts`, which would reject every request for that name with a
    /// `421` even though a certificate was issued for it.
    pub fn allowed_hosts_warning(&self) -> Option<String> {
        let allowed = self.allowed_hosts.as_ref()?;
        let acme = self.tls.as_ref()?.acme.as_ref()?;
        let missing: Vec<&str> = acme
            .domains
            .iter()
            .map(String::as_str)
            .filter(|domain| !allowed.matches(domain))
            .collect();
        if missing.is_empty() {
            return None;
        }
        Some(format!(
            "allowed_hosts does not include the ACME domain(s) {}; requests for those names are \
             rejected with 421. Add them to allowed_hosts.",
            missing.join(", ")
        ))
    }

    /// Warning to log when the console is enabled but the loopback admin
    /// listener that serves its statistics snapshot is disabled.
    pub fn console_warning(&self) -> Option<String> {
        (self.console.enabled && !self.admin.enabled).then(|| {
            "console is enabled but the admin listener is disabled; the console \
             cannot collect the statistics snapshot"
                .to_owned()
        })
    }

    /// Warning to log when `admin_access` is enabled but the loopback admin
    /// listener is disabled, which leaves no way to open or close access.
    pub fn admin_access_warning(&self) -> Option<String> {
        if !self.admin_access.enabled || self.admin.enabled {
            return None;
        }
        Some(
            "admin_access is enabled but the admin listener is disabled; no open or close command can \
             be applied and every configured administrative function uses its configured default. \
             Enable `admin` (listener changes require a restart) or disable `admin_access`."
                .to_owned(),
        )
    }

    pub fn has_response_body_rules(&self) -> bool {
        self.categories.iter().any(|category| {
            category.phase == Phase::Response
                && category
                    .rules
                    .iter()
                    .any(|rule| targets(&rule.matcher, TARGET_RESPONSE_BODY))
        })
    }

    /// True when a response-phase rule inspects the *request* body. Only then
    /// does response evaluation need the request-body decoded forms.
    pub fn response_targets_request_body(&self) -> bool {
        self.categories.iter().any(|category| {
            category.phase == Phase::Response
                && category
                    .rules
                    .iter()
                    .any(|rule| targets(&rule.matcher, TARGET_BODY))
        })
    }
}

fn targets(matcher: &Matcher, target: u8) -> bool {
    matcher
        .payload
        .as_ref()
        .is_some_and(|payload| payload.targets & target != 0)
}

#[derive(Debug)]
pub struct CompiledCategory {
    pub name: String,
    pub phase: Phase,
    pub action: Option<Action>,
    pub response: Option<ResponseSpec>,
    pub threshold: Option<u32>,
    pub rules: Vec<CompiledRule>,
}

#[derive(Debug)]
pub struct CompiledRule {
    pub name: String,
    pub action: Option<Action>,
    pub response: Option<ResponseSpec>,
    pub limit: Option<RuleLimit>,
    pub limit_key: RuleLimitKey,
    pub matcher: Matcher,
}

pub type RuleLimitKey = Arc<(String, String)>;

#[derive(Debug, Clone, Copy)]
pub struct RuleLimit {
    pub requests: u32,
    pub window: Duration,
}

pub fn load(path: &Path) -> Result<CompiledConfig, Error> {
    PreparedSpec::read(path)?.compile_full()
}

/// Validate a managed rules candidate against the main and overrides files
/// before it is installed, including on the first download.
pub fn load_with_rules_candidate(path: &Path, rules: &str) -> Result<CompiledConfig, Error> {
    PreparedSpec::read(path)?.compile_with_rules_candidate(rules)
}

/// Load the main configuration file without reading `rules_file` or
/// `overrides_file`. Used by `kunato console` and `kunato update-rules`, which
/// must work before the managed rules file exists for the first time.
pub fn load_settings(path: &Path) -> Result<CompiledConfig, Error> {
    PreparedSpec::read(path)?.compile_settings()
}

/// Certificate and private-key paths used by the listener or console.
#[derive(Debug, Clone)]
pub struct TlsPaths {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

/// ACME cache paths and network requirements derived from the main config.
#[derive(Debug, Clone)]
pub struct AcmeInputs {
    pub cache_dir: PathBuf,
    pub cert_share_mode: bool,
    pub connect_ports: Vec<u16>,
    pub needs_dns: bool,
}

/// Rules-updater network requirements derived from the main config.
#[derive(Debug, Clone)]
pub struct RulesUpdateInputs {
    pub enabled: bool,
    pub connect_ports: Vec<u16>,
    pub needs_dns: bool,
    pub needs_tls_roots: bool,
}

/// Console paths and network requirements relevant to the console profile.
#[derive(Debug, Clone)]
pub struct ConsoleInputs {
    pub enabled: bool,
    pub admin_enabled: bool,
    pub source_port: u16,
    pub storage_dir: PathBuf,
    pub auth_token_file: Option<PathBuf>,
    pub tls: Option<TlsPaths>,
    pub asn_database: Option<PathBuf>,
    pub rdap_enabled: bool,
}

/// Sandbox-relevant metadata derived from a [`PreparedSpec`] without opening
/// external rules, overrides, TLS keys, or GeoIP/ASN databases.
#[derive(Debug, Clone)]
pub struct SandboxInputs {
    /// Lexical absolute path to the main configuration file (preserves a
    /// symlink's original parent directory so reloading after symlink
    /// replacement stays permitted).
    pub config_file: PathBuf,
    pub rules_file: Option<PathBuf>,
    pub overrides_file: Option<PathBuf>,
    pub rules_update: RulesUpdateInputs,
    pub upstream_port: Option<u16>,
    pub upstream_needs_dns: bool,
    pub tls: Option<TlsPaths>,
    pub acme: Option<AcmeInputs>,
    pub geoip_database: Option<PathBuf>,
    pub console: ConsoleInputs,
    pub sandbox: SandboxSpec,
}

/// A parsed, defaulted, and path-resolved main configuration before external
/// sources (`rules_file`, `overrides_file`, GeoIP/ASN databases, TLS material)
/// are opened.
///
/// Startup and reload both parse the YAML once into `PreparedSpec`, derive the
/// sandbox policy from it, and then compile the exact same in-memory struct.
#[derive(Debug, Clone)]
pub struct PreparedSpec {
    config_file: PathBuf,
    spec: ConfigSpec,
    rules_file_defaulted: bool,
}

impl PreparedSpec {
    /// Read and parse `path` once, apply global defaults, and resolve every
    /// relative path field against `path`'s parent directory.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let mut spec = read_spec(path)?;
        let rules_file_defaulted = spec.rules_file.is_none();
        apply_global_defaults(&mut spec);
        let config_file = std::path::absolute(path).map_err(Error::Io)?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        resolve_all_paths(base, &mut spec);
        Ok(Self {
            config_file,
            spec,
            rules_file_defaulted,
        })
    }

    pub fn sandbox(&self) -> SandboxSpec {
        self.spec.sandbox
    }

    pub fn validated_sandbox(&self) -> Result<SandboxSpec, Error> {
        let mut issues = Vec::new();
        validate_sandbox(&self.spec.sandbox, &mut issues);
        if !issues.is_empty() {
            return Err(Error::ConfigInvalid(issues));
        }
        Ok(self.spec.sandbox)
    }

    pub fn console_should_run(&self) -> bool {
        self.spec.console.enabled && self.spec.admin.enabled
    }

    pub fn console_enabled(&self) -> bool {
        self.spec.console.enabled
    }

    pub fn admin_enabled(&self) -> bool {
        self.spec.admin.enabled
    }

    /// Derive paths, ports, and feature requirements for `SandboxPolicy`.
    /// Empty path fields and contradictory sandbox flags fail with
    /// `Error::ConfigInvalid` so operators get schema errors before sandbox
    /// setup errors.
    pub fn sandbox_inputs(&self) -> Result<SandboxInputs, Error> {
        let mut issues = Vec::new();
        validate_sandbox(&self.spec.sandbox, &mut issues);
        validate_non_empty_paths(&self.spec, &mut issues);
        if !issues.is_empty() {
            return Err(Error::ConfigInvalid(issues));
        }

        let spec = &self.spec;
        let rules_file = spec
            .rules_file
            .as_deref()
            .map(std::path::absolute)
            .transpose()
            .map_err(Error::Io)?;
        let overrides_file = spec
            .overrides_file
            .as_deref()
            .map(std::path::absolute)
            .transpose()
            .map_err(Error::Io)?;
        let geoip_database = spec
            .geoip
            .database
            .as_deref()
            .map(std::path::absolute)
            .transpose()
            .map_err(Error::Io)?;

        let (upstream_port, upstream_needs_dns) = match url_port_and_dns(&spec.upstream, 80) {
            Some((port, dns)) => (Some(port), dns),
            None => (None, false),
        };

        let acme_enabled = spec
            .tls
            .as_ref()
            .and_then(|tls| tls.acme.as_ref())
            .is_some_and(|acme| acme.enabled);
        let tls = spec.tls.as_ref().filter(|_| !acme_enabled).map(|tls| {
            Ok::<_, Error>(TlsPaths {
                cert_file: tls
                    .cert_file
                    .as_deref()
                    .map(std::path::absolute)
                    .transpose()
                    .map_err(Error::Io)?,
                key_file: tls
                    .key_file
                    .as_deref()
                    .map(std::path::absolute)
                    .transpose()
                    .map_err(Error::Io)?,
            })
        });
        let tls = tls.transpose()?;

        let acme = if acme_enabled {
            let compiled_acme = spec
                .tls
                .as_ref()
                .and_then(|tls| tls.acme.as_ref())
                .map(Acme::from)
                .map(|mut acme| {
                    acme.cert_share_mode = acme_cert_shared_with_console(&spec.console, &acme);
                    acme
                });
            compiled_acme
                .map(|acme| {
                    let mut ports = BTreeSet::new();
                    let mut needs_dns = false;
                    for raw in std::iter::once(acme.directory.as_str())
                        .chain(acme.allowed_origins.iter().map(String::as_str))
                    {
                        if let Some((port, dns)) = url_port_and_dns(raw, 443) {
                            ports.insert(port);
                            needs_dns |= dns;
                        }
                    }
                    Ok::<_, Error>(AcmeInputs {
                        cache_dir: std::path::absolute(&acme.cache_dir).map_err(Error::Io)?,
                        cert_share_mode: acme.cert_share_mode,
                        connect_ports: ports.into_iter().collect(),
                        needs_dns,
                    })
                })
                .transpose()?
        } else {
            None
        };

        let update_spec = spec.rules_update.clone().unwrap_or_default();
        let mut update_ports = BTreeSet::new();
        let mut update_dns = false;
        let mut update_https = false;
        if update_spec.enabled {
            for raw in [
                update_spec.url.as_deref(),
                update_spec.checksum_url.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let is_https = raw
                    .get(..8)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
                let default_port = if is_https { 443 } else { 80 };
                if is_https {
                    update_https = true;
                    // Allow port 443 for cross-host HTTPS CDN redirects.
                    update_ports.insert(443);
                }
                if let Some((port, dns)) = url_port_and_dns(raw, default_port) {
                    update_ports.insert(port);
                    update_dns |= dns;
                }
            }
        }
        let rules_update = RulesUpdateInputs {
            enabled: update_spec.enabled,
            connect_ports: update_ports.into_iter().collect(),
            needs_dns: update_dns,
            needs_tls_roots: update_https,
        };

        let console_storage = std::path::absolute(&spec.console.storage_dir).map_err(Error::Io)?;
        let auth_token_file = if spec.console.auth.enabled {
            let token = spec
                .console
                .auth
                .token_file
                .clone()
                .unwrap_or_else(|| spec.console.storage_dir.join("console-token"));
            Some(std::path::absolute(&token).map_err(Error::Io)?)
        } else {
            None
        };
        let console_tls = spec
            .console
            .tls
            .as_ref()
            .map(|tls| {
                Ok::<_, Error>(TlsPaths {
                    cert_file: Some(std::path::absolute(&tls.cert_file).map_err(Error::Io)?),
                    key_file: tls
                        .key_file
                        .as_deref()
                        .map(std::path::absolute)
                        .transpose()
                        .map_err(Error::Io)?,
                })
            })
            .transpose()?;
        let console_asn = spec
            .console
            .ip_info
            .asn_database
            .as_deref()
            .map(std::path::absolute)
            .transpose()
            .map_err(Error::Io)?;
        let source_port = spec.console.source.unwrap_or(spec.admin.listen).port();

        Ok(SandboxInputs {
            config_file: self.config_file.clone(),
            rules_file,
            overrides_file,
            rules_update,
            upstream_port,
            upstream_needs_dns,
            tls,
            acme,
            geoip_database,
            console: ConsoleInputs {
                enabled: spec.console.enabled,
                admin_enabled: spec.admin.enabled,
                source_port,
                storage_dir: console_storage,
                auth_token_file,
                tls: console_tls,
                asn_database: console_asn,
                rdap_enabled: spec.console.enabled && spec.console.ip_info.rdap.enabled,
            },
            sandbox: spec.sandbox,
        })
    }

    pub fn compile_full(self) -> Result<CompiledConfig, Error> {
        let allow_missing_default = self.rules_file_defaulted;
        self.compile_with_optional_rules(None, allow_missing_default)
    }

    /// Compile for a hot reload. Never treats a missing default managed rules
    /// file as an empty rule set, so removing or misplacing `rules.yaml` while
    /// running fails closed and retains the previous active snapshot.
    pub fn compile_for_reload(self) -> Result<CompiledConfig, Error> {
        self.compile_with_optional_rules(None, false)
    }

    pub fn compile_with_rules_candidate(self, rules_yaml: &str) -> Result<CompiledConfig, Error> {
        self.compile_with_optional_rules(Some(rules_yaml), false)
    }

    pub fn compile_settings(self) -> Result<CompiledConfig, Error> {
        let sources = RulesSources {
            rules_file: self.spec.rules_file.clone(),
            overrides_file: self.spec.overrides_file.clone(),
            ..RulesSources::default()
        };
        compile(self.spec, sources).map_err(Error::ConfigInvalid)
    }

    fn compile_with_optional_rules(
        self,
        candidate: Option<&str>,
        allow_missing_default_rules: bool,
    ) -> Result<CompiledConfig, Error> {
        let rules_file = self.spec.rules_file.clone();
        let overrides_file = self.spec.overrides_file.clone();
        let rules = match candidate {
            Some(text) => yaml::from_str(text)?,
            None => load_rules_spec(&rules_file, false, allow_missing_default_rules)?,
        };
        let overrides = load_rules_spec(&overrides_file, true, false)?;
        let sources = RulesSources {
            overrides,
            rules,
            rules_file,
            overrides_file,
        };
        compile(self.spec, sources).map_err(Error::ConfigInvalid)
    }
}

/// Resolve every non-empty relative path in `spec` against `base` (the main
/// configuration file's parent directory). Empty paths are left untouched so
/// schema validation emits the exact field-specific error.
fn resolve_all_paths(base: &Path, spec: &mut ConfigSpec) {
    let resolve_non_empty = |path: &mut PathBuf| {
        if !path.as_os_str().is_empty() {
            *path = resolve_path(base, path);
        }
    };
    if let Some(rules) = spec.rules_file.as_mut() {
        resolve_non_empty(rules);
    }
    if let Some(overrides) = spec.overrides_file.as_mut() {
        resolve_non_empty(overrides);
    }
    if let Some(database) = spec.geoip.database.as_mut() {
        resolve_non_empty(database);
    }
    if let Some(tls) = spec.tls.as_mut() {
        if let Some(cert) = tls.cert_file.as_mut() {
            resolve_non_empty(cert);
        }
        if let Some(key) = tls.key_file.as_mut() {
            resolve_non_empty(key);
        }
        if let Some(acme) = tls.acme.as_mut()
            && let Some(cache_dir) = acme.cache_dir.as_mut()
        {
            resolve_non_empty(cache_dir);
        }
    }
    resolve_non_empty(&mut spec.console.storage_dir);
    if let Some(token) = spec.console.auth.token_file.as_mut() {
        resolve_non_empty(token);
    }
    if let Some(tls) = spec.console.tls.as_mut() {
        resolve_non_empty(&mut tls.cert_file);
        if let Some(key) = tls.key_file.as_mut() {
            resolve_non_empty(key);
        }
    }
    if let Some(database) = spec.console.ip_info.asn_database.as_mut() {
        resolve_non_empty(database);
    }
}

fn validate_non_empty_paths(spec: &ConfigSpec, issues: &mut Vec<String>) {
    if spec
        .rules_file
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        issues.push("rules_file must not be empty".to_owned());
    }
    if spec
        .overrides_file
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        issues.push("overrides_file must not be empty".to_owned());
    }
    if spec
        .geoip
        .database
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        issues.push("geoip.database must not be empty".to_owned());
    }
    if let Some(tls) = &spec.tls {
        let acme_enabled = tls.acme.as_ref().is_some_and(|acme| acme.enabled);
        if !acme_enabled {
            if tls
                .cert_file
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
            {
                issues.push("tls.cert_file must not be empty".to_owned());
            }
            if tls
                .key_file
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
            {
                issues.push("tls.key_file must not be empty".to_owned());
            }
        } else if tls
            .acme
            .as_ref()
            .and_then(|acme| acme.cache_dir.as_ref())
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            issues.push("tls.acme.cache_dir must not be empty".to_owned());
        }
    }
    if spec.console.storage_dir.as_os_str().is_empty() {
        issues.push("console.storage_dir must not be empty".to_owned());
    }
    if spec.console.auth.enabled
        && spec
            .console
            .auth
            .token_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
    {
        issues.push("console.auth.token_file must not be empty".to_owned());
    }
    if let Some(tls) = &spec.console.tls {
        if tls.cert_file.as_os_str().is_empty() {
            issues.push("console.tls.cert_file must not be empty".to_owned());
        }
        if tls
            .key_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            issues.push("console.tls.key_file must not be empty".to_owned());
        }
    }
    if spec
        .console
        .ip_info
        .asn_database
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        issues.push("console.ip_info.asn_database must not be empty".to_owned());
    }
}

fn validate_sandbox(spec: &SandboxSpec, issues: &mut Vec<String>) {
    if spec.mode == SandboxMode::Off && spec.network == SandboxNetworkMode::Require {
        issues.push(
            "sandbox.network: `require` cannot be combined with sandbox.mode: `off`".to_owned(),
        );
    }
}

fn acme_cert_shared_with_console(console: &ConsoleSpec, acme: &Acme) -> bool {
    if !console.enabled || console.listen.ip().is_loopback() {
        return false;
    }
    let expected = acme.cache_dir.join("certs").join("cert.pem");
    console
        .tls
        .as_ref()
        .is_some_and(|tls| tls.cert_file == expected)
}

/// Extract `(port, needs_dns)` from an HTTP/HTTPS URL or host:port authority.
pub(crate) fn url_port_and_dns(raw: &str, default_port: u16) -> Option<(u16, bool)> {
    let uri = Uri::from_str(raw).ok()?;
    let host = uri.host()?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let needs_dns = bare.parse::<IpAddr>().is_err();
    let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("https") => 443,
        Some(s) if s.eq_ignore_ascii_case("http") => 80,
        _ => default_port,
    });
    Some((port, needs_dns))
}

fn read_spec(path: &Path) -> Result<ConfigSpec, Error> {
    let text = read_config_text(path)?;
    Ok(yaml::from_str(&text)?)
}

pub(crate) fn read_config_text(path: &Path) -> Result<String, Error> {
    let read = || -> std::io::Result<String> {
        if !std::fs::metadata(path)?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "configuration source must be a regular file",
            ));
        }
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "configuration source must be a regular file",
            ));
        }
        let mut text = String::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "configuration source exceeds the 16 MiB limit",
            ));
        }
        Ok(text)
    };
    read().map_err(|source| Error::ConfigRead {
        path: path.to_path_buf(),
        source,
    })
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn load_rules_spec(
    path: &Option<PathBuf>,
    allow_empty: bool,
    allow_missing_default: bool,
) -> Result<RulesFileSpec, Error> {
    let Some(path) = path else {
        return Ok(RulesFileSpec::default());
    };
    let text = match read_config_text(path) {
        Ok(text) => text,
        // A fresh installation may start before the first managed download.
        // Treat an automatically defaulted destination as empty on initial
        // startup only; explicit paths and hot reloads always fail closed.
        Err(Error::ConfigRead { source, .. })
            if allow_missing_default
                && source.kind() == std::io::ErrorKind::NotFound
                && path.as_path() == Path::new(DEFAULT_RULES_FILE) =>
        {
            return Ok(RulesFileSpec::default());
        }
        Err(error) => return Err(error),
    };
    if text.trim().is_empty() {
        // A blank managed rule set is indistinguishable from a disabled WAF.
        // An explicitly configured overrides file may legitimately be empty,
        // so only that caller opts in; the managed set fails closed, and a
        // reload keeps the previous snapshot.
        if allow_empty {
            return Ok(RulesFileSpec::default());
        }
        return Err(Error::Message(format!(
            "`{}` is empty; refusing an empty managed rule set",
            path.display()
        )));
    }
    yaml::from_str(&text).map_err(|source| Error::RulesParse {
        path: path.clone(),
        source: Box::new(source),
    })
}

pub fn parse(text: &str) -> Result<CompiledConfig, Error> {
    let mut spec: ConfigSpec = yaml::from_str(text)?;
    apply_global_defaults(&mut spec);
    let sources = RulesSources {
        rules_file: spec.rules_file.clone(),
        overrides_file: spec.overrides_file.clone(),
        ..RulesSources::default()
    };
    compile(spec, sources).map_err(Error::ConfigInvalid)
}

/// A categories-only rule set compiled from a `rules_file` or `overrides_file`
/// document, used to validate downloaded rules before they replace the active file.
#[derive(Debug, Default)]
pub struct ParsedRules {
    pub categories: Vec<CompiledCategory>,
    pub disabled_rules: Vec<String>,
}

pub fn parse_rules(text: &str) -> Result<ParsedRules, Error> {
    if text.trim().is_empty() {
        return Ok(ParsedRules::default());
    }
    let spec: RulesFileSpec = yaml::from_str(text)?;
    let disabled = normalize_disabled_rules(&spec.disabled_rules);
    let mut issues = Vec::new();
    let categories = compile_categories(
        &[("rules file", spec.categories.as_slice())],
        &disabled,
        &mut issues,
    );
    if !issues.is_empty() {
        return Err(Error::ConfigInvalid(issues));
    }
    Ok(ParsedRules {
        categories,
        disabled_rules: spec.disabled_rules,
    })
}

fn normalize_disabled_rules(names: &[String]) -> BTreeSet<String> {
    names
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Debug, Default)]
struct RulesSources {
    overrides: RulesFileSpec,
    rules: RulesFileSpec,
    rules_file: Option<PathBuf>,
    overrides_file: Option<PathBuf>,
}

fn compile(spec: ConfigSpec, sources: RulesSources) -> Result<CompiledConfig, Vec<String>> {
    let mut issues = Vec::new();

    validate_limits(&spec.limits, &mut issues);
    validate_timeouts(&spec.timeouts, &mut issues);
    validate_sandbox(&spec.sandbox, &mut issues);
    let protection = compile_protection(&spec.protection, spec.mode, &mut issues);
    validate_admin(&spec.admin, &mut issues);
    let console = compile_console(&spec.console, &spec.admin, &mut issues);
    validate_tls(&spec.tls, &mut issues);
    if spec.listen.port() == 443 && spec.tls.is_none() {
        issues.push(
            "tls is required when listening on port 443; set `host` for ACME or configure `tls`"
                .to_owned(),
        );
    }
    validate_http3(&spec.http3, &spec.tls, &mut issues);
    let allowed_hosts = compile_allowed_hosts(&spec.allowed_hosts, &mut issues);
    let decoys_spec = spec.decoys.clone().unwrap_or_default();
    let decoys = crate::decoy::config::Policy::compile(
        &decoys_spec,
        allowed_hosts.as_ref(),
        protection.enabled,
        spec.mode.is_blocking(),
        &mut issues,
    );
    let client_ip = compile_client_ip(spec.client_ip.as_ref(), &mut issues);
    let geoip = compile_geoip(&spec.geoip, &mut issues);
    let country_policy = compile_country_policy(spec.geoip.policy.as_ref(), &mut issues);
    let content_routes = compile_content_routes(&spec.content_routes, &mut issues);
    let admin_access = compile_admin_access(&spec.admin_access, &mut issues);
    let response_headers = compile_response_headers(&spec.response_headers, &mut issues);
    let php = compile_php(&spec.php, &mut issues);
    let upstream = compile_upstream(&spec.upstream, &mut issues);
    let rules_update_spec = spec.rules_update.clone().unwrap_or_default();
    let rules_update = compile_rules_update(&rules_update_spec, &sources.rules_file, &mut issues);

    let mut disabled = normalize_disabled_rules(&sources.overrides.disabled_rules);
    if !sources.rules.disabled_rules.is_empty() {
        issues.push(
            "rules file: `disabled_rules` is only supported in the overrides file".to_owned(),
        );
    }
    disabled.extend(normalize_disabled_rules(&sources.rules.disabled_rules));

    let categories = compile_categories(
        &[
            ("overrides file", sources.overrides.categories.as_slice()),
            ("", spec.categories.as_slice()),
            ("rules file", sources.rules.categories.as_slice()),
        ],
        &disabled,
        &mut issues,
    );

    let mut limits = Limits::compile(&spec.limits, &mut issues);
    if disabled.contains("sql-injection")
        || disabled.contains("quote-concat-expression")
        || disabled.contains("sql-injection/quote-concat-expression")
    {
        limits.hardening.sql_concat = false;
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    let Some(upstream) = upstream else {
        return Err(vec!["invalid upstream configuration".to_owned()]);
    };
    let Some(php) = php else {
        return Err(vec!["invalid PHP profile".to_owned()]);
    };
    let Some(geoip) = geoip else {
        return Err(vec!["country database is unavailable".to_owned()]);
    };

    let observation_id =
        crate::console::measurements::identity(&format!("{allowed_hosts:?}:{categories:?}"));
    Ok(CompiledConfig {
        observation_id,
        listen: spec.listen,
        upstream,
        allowed_hosts,
        client_ip,
        geoip,
        country_policy,
        content_routes,
        decoys,
        categories,
        timeouts: Timeouts::from(&spec.timeouts),
        limits,
        protection,
        admin: Admin::from(&spec.admin),
        console,
        admin_access,
        tls: spec.tls.as_ref().map(|tls_spec| {
            let mut tls = Tls::from(tls_spec);
            if let Some(acme) = tls.acme.as_mut() {
                acme.cert_share_mode = acme_cert_shared_with_console(&spec.console, acme);
            }
            tls
        }),
        http3: Http3::from_spec(&spec.http3, &spec.tls),
        response_headers,
        error_page: spec.error_page,
        php,
        rules_file: sources.rules_file,
        overrides_file: sources.overrides_file,
        rules_update,
        sandbox: spec.sandbox,
    })
}

fn compile_content_routes(
    routes: &[ContentRouteSpec],
    issues: &mut Vec<String>,
) -> Vec<ContentRoute> {
    if routes.len() > MAX_CONTENT_ROUTES {
        issues.push(format!(
            "content_routes: too many entries (max {MAX_CONTENT_ROUTES})"
        ));
    }

    let mut compiled = Vec::new();
    for (index, route) in routes.iter().take(MAX_CONTENT_ROUTES).enumerate() {
        let context = format!("content_routes[{index}]");
        if route.path.trim().is_empty() {
            issues.push(format!("{context}: `path` is required"));
            continue;
        }
        let mut regexes = compile_regexes(std::slice::from_ref(&route.path), &context, issues);
        let Some(path) = regexes.pop() else {
            continue;
        };
        if !regex_syntax::Parser::new()
            .parse(&route.path)
            .is_ok_and(|hir| anchored_start(&hir))
        {
            issues.push(format!(
                "{context}: `path` must be anchored at the start with `^` so it cannot exempt a different path prefix"
            ));
            continue;
        }
        let methods = match &route.methods {
            None => None,
            Some(values) if values.is_empty() => {
                issues.push(format!(
                    "{context}: `methods` must not be empty; omit it for every method"
                ));
                continue;
            }
            Some(values) => {
                let methods = compile_methods(values, &context, issues);
                if methods.is_empty() {
                    continue;
                }
                Some(methods)
            }
        };
        compiled.push(ContentRoute { path, methods });
    }
    compiled
}

fn compile_admin_access(spec: &AdminAccessSpec, issues: &mut Vec<String>) -> AdminAccess {
    if spec.max_overrides == 0 || spec.max_overrides > MAX_ADMIN_ACCESS_OVERRIDES {
        issues.push(format!(
            "admin_access.max_overrides must be between 1 and {MAX_ADMIN_ACCESS_OVERRIDES}"
        ));
    }
    if spec.max_ttl < Duration::from_secs(1) || spec.max_ttl > MAX_ADMIN_ACCESS_TTL {
        issues.push(format!(
            "admin_access.max_ttl must be between 1s and {}s",
            MAX_ADMIN_ACCESS_TTL.as_secs()
        ));
    }
    if spec.default_ttl < Duration::from_secs(1) || spec.default_ttl > spec.max_ttl {
        issues.push(
            "admin_access.default_ttl must be at least 1s and must not exceed max_ttl".to_owned(),
        );
    }

    let mut functions = Vec::new();
    if spec.presets {
        for preset in crate::admin_access::DEFAULT_FUNCTIONS {
            let context = format!("admin_access.presets.{}", preset.name);
            let paths = compile_regexes(preset.paths, &context, issues);
            let exclude = compile_regexes(preset.exclude, &context, issues);
            if paths.is_empty() {
                issues.push(format!("{context}: preset has no valid paths"));
                continue;
            }
            functions.push(AdminFunction::new(preset.name.to_owned(), paths, exclude));
        }
    }

    if spec.functions.len() > MAX_ADMIN_ACCESS_FUNCTIONS {
        issues.push(format!(
            "admin_access: too many functions (max {MAX_ADMIN_ACCESS_FUNCTIONS})"
        ));
    }

    let mut seen = BTreeSet::new();
    for (index, function) in spec
        .functions
        .iter()
        .take(MAX_ADMIN_ACCESS_FUNCTIONS)
        .enumerate()
    {
        let context = format!("admin_access.functions[{index}]");
        if function.name.trim().is_empty() {
            issues.push(format!("{context}: `name` is required"));
            continue;
        }
        if !valid_admin_function_name(&function.name) {
            issues.push(format!(
                "{context}: `{}` is not a valid function name; use 1-{MAX_ADMIN_ACCESS_NAME_BYTES} \
                 ASCII letters, digits, `.`, `_`, or `-`",
                function.name
            ));
            continue;
        }
        if !seen.insert(function.name.as_str()) {
            issues.push(format!(
                "{context}: duplicate function name `{}`",
                function.name
            ));
            continue;
        }
        if function.paths.is_empty() {
            issues.push(format!("{context}: `paths` must not be empty"));
            continue;
        }
        if function.paths.len() > MAX_ADMIN_ACCESS_PATHS {
            issues.push(format!(
                "{context}: too many paths (max {MAX_ADMIN_ACCESS_PATHS})"
            ));
        }
        let paths = &function.paths[..function.paths.len().min(MAX_ADMIN_ACCESS_PATHS)];
        if paths.iter().any(|path| path.trim().is_empty()) {
            issues.push(format!("{context}: path patterns must not be empty"));
            continue;
        }
        let patterns = compile_regexes(paths, &context, issues);
        if patterns.is_empty() {
            continue;
        }
        if function.exclude.len() > MAX_ADMIN_ACCESS_PATHS {
            issues.push(format!(
                "{context}: too many exclusions (max {MAX_ADMIN_ACCESS_PATHS})"
            ));
        }
        let exclude_patterns =
            &function.exclude[..function.exclude.len().min(MAX_ADMIN_ACCESS_PATHS)];
        if exclude_patterns
            .iter()
            .any(|pattern| pattern.trim().is_empty())
        {
            issues.push(format!("{context}: exclusion patterns must not be empty"));
            continue;
        }
        let exclude = compile_regexes(exclude_patterns, &context, issues);
        let compiled = AdminFunction::new(function.name.clone(), patterns, exclude);
        if let Some(existing) = functions
            .iter_mut()
            .find(|existing| existing.name == compiled.name)
        {
            *existing = compiled;
        } else {
            functions.push(compiled);
        }
    }

    if functions.len() > MAX_ADMIN_ACCESS_FUNCTIONS {
        issues.push(format!(
            "admin_access: too many functions after presets (max {MAX_ADMIN_ACCESS_FUNCTIONS})"
        ));
        functions.truncate(MAX_ADMIN_ACCESS_FUNCTIONS);
    }
    if spec.enabled && functions.is_empty() {
        issues.push(
            "admin_access: `enabled` requires at least one function; set `presets: true` or \
             declare `functions`"
                .to_owned(),
        );
    }

    AdminAccess {
        enabled: spec.enabled,
        default: spec.default,
        default_ttl: spec.default_ttl,
        max_ttl: spec.max_ttl,
        max_overrides: spec.max_overrides,
        functions,
    }
}

pub(crate) fn valid_admin_function_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ADMIN_ACCESS_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn compile_geoip(spec: &GeoIpSpec, issues: &mut Vec<String>) -> Option<Arc<crate::geoip::GeoIp>> {
    let mut embedded = || match crate::geoip::GeoIp::embedded() {
        Ok(database) => {
            tracing::info!(
                source = %database.info().source,
                database_type = %database.info().database_type,
                build = %database.info().build_time_label(),
                "country database loaded"
            );
            Some(database)
        }
        Err(error) => {
            issues.push(format!("geoip: embedded country database: {error}"));
            None
        }
    };

    let Some(path) = spec.database.as_deref() else {
        return embedded();
    };
    match crate::geoip::GeoIp::open(path) {
        Ok(database) => {
            tracing::info!(
                source = %database.info().source,
                database_type = %database.info().database_type,
                build = %database.info().build_time_label(),
                "country database loaded"
            );
            Some(Arc::new(database))
        }
        Err(error) if spec.strict => {
            issues.push(format!("geoip.database: {error}"));
            None
        }
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                error = %error,
                "country database rejected; using the embedded database"
            );
            embedded()
        }
    }
}

fn compile_country_policy(
    spec: Option<&GeoIpPolicySpec>,
    issues: &mut Vec<String>,
) -> Option<CountryPolicy> {
    let spec = spec?;
    let (mode, default_unknown) = match (&spec.only, &spec.block) {
        (Some(only), None) => {
            if only.is_empty() {
                issues.push("geoip.policy.only must not be empty".to_owned());
            }
            (
                CountryPolicyMode::Only(compile_countries(only, "geoip.policy.only", issues)),
                UnknownCountryAction::Block,
            )
        }
        (None, Some(block)) => {
            if block.is_empty() {
                issues.push("geoip.policy.block must not be empty".to_owned());
            }
            (
                CountryPolicyMode::Block(compile_countries(block, "geoip.policy.block", issues)),
                UnknownCountryAction::Allow,
            )
        }
        (Some(_), Some(_)) => {
            issues.push("geoip.policy must set exactly one of `only` or `block`".to_owned());
            return None;
        }
        (None, None) => {
            issues.push("geoip.policy must set exactly one of `only` or `block`".to_owned());
            return None;
        }
    };
    const MAX_EXEMPT: usize = 64;
    if spec.exempt.len() > MAX_EXEMPT {
        issues.push(format!(
            "geoip.policy.exempt: too many networks (max {MAX_EXEMPT})"
        ));
    }
    let exempt = compile_networks(&spec.exempt, "geoip.policy.exempt", issues);
    let unknown = spec.unknown.unwrap_or(default_unknown);
    let action = spec.action.unwrap_or(CountryPolicyAction::Block);
    Some(CountryPolicy::new(mode, unknown, action, exempt))
}

fn compile_client_ip(spec: Option<&ClientIpSpec>, issues: &mut Vec<String>) -> ClientIp {
    let Some(spec) = spec else {
        return ClientIp::default();
    };
    if spec.trusted_proxies.is_empty() || spec.trusted_proxies.len() > 64 {
        issues.push(
            "client_ip.trusted_proxies must contain between 1 and 64 IPs or CIDRs".to_owned(),
        );
    }
    let mut networks = Vec::new();
    for value in spec.trusted_proxies.iter().take(64) {
        match parse_ip_net(value) {
            Ok(network) => {
                networks.push(network.to_ipv4_mapped().unwrap_or(network));
            }
            Err(error) => issues.push(format!("client_ip.trusted_proxies: {error}")),
        }
    }
    let header = HeaderName::from_bytes(spec.header.as_bytes())
        .ok()
        .filter(|name| {
            matches!(
                name.as_str(),
                "x-forwarded-for" | "x-real-ip" | "cf-connecting-ip" | "true-client-ip"
            )
        });
    let header = header.unwrap_or_else(|| {
        issues.push("client_ip.header must be x-forwarded-for, x-real-ip, cf-connecting-ip, or true-client-ip".to_owned());
        HeaderName::from_static("x-forwarded-for")
    });
    ClientIp::new(networks, header)
}

fn compile_allowed_hosts(
    spec: &Option<Vec<String>>,
    issues: &mut Vec<String>,
) -> Option<AllowedHosts> {
    let entries = spec.as_ref()?;
    AllowedHosts::validate(entries, issues)
}

fn compile_categories(
    sources: &[(&str, &[CategorySpec])],
    disabled: &BTreeSet<String>,
    issues: &mut Vec<String>,
) -> Vec<CompiledCategory> {
    let mut seen_categories: BTreeSet<String> = BTreeSet::new();
    let mut categories = Vec::new();

    for (source, specs) in sources {
        for category in *specs {
            let context = prefixed(source, &format!("category `{}`", category.name));

            if category.name.trim().is_empty() {
                issues.push(prefixed(source, "category name must not be empty"));
            } else if !seen_categories.insert(category.name.clone()) {
                issues.push(format!("{context}: duplicate category name"));
            }

            if *source == "rules file" && category.enabled && category.action == Some(Action::Allow)
            {
                issues.push(format!(
                    "{context}: enabled ALLOW categories are not permitted in the rules file; move local exceptions to overrides_file or inline categories"
                ));
            }

            if let Some(response) = &category.response {
                validate_response(response, &context, issues);
            }

            if let Some(threshold) = category.threshold {
                if threshold == 0 {
                    issues.push(format!("{context}: threshold must be greater than zero"));
                }
                if category.enabled {
                    match category.action {
                        None => issues.push(format!(
                            "{context}: `threshold` requires `action` on the category"
                        )),
                        Some(Action::Allow) => issues.push(format!(
                            "{context}: a threshold category cannot use action ALLOW"
                        )),
                        Some(_) => {}
                    }
                }
            }
            let scoring = category.threshold.is_some();

            let mut seen_rules: BTreeSet<&str> = BTreeSet::new();
            let mut rules = Vec::new();

            for rule in &category.rules {
                let rule_context = prefixed(source, &format!("{context}: rule `{}`", rule.name));

                if rule.name.trim().is_empty() {
                    issues.push(format!("{context}: rule name must not be empty"));
                } else if !seen_rules.insert(rule.name.as_str()) {
                    issues.push(format!("{rule_context}: duplicate rule name"));
                }

                if *source == "rules file" && rule.action == Some(Action::Allow) {
                    issues.push(format!(
                        "{rule_context}: rule-level ALLOW actions are not permitted in the rules file; move local exceptions to overrides_file or inline categories"
                    ));
                }

                if let Some(response) = &rule.response {
                    validate_response(response, &rule_context, issues);
                }

                if scoring && category.enabled && rule.enabled {
                    if rule.action.is_some() {
                        issues.push(format!(
                            "{rule_context}: rules in a threshold category cannot set `action`"
                        ));
                    }
                    if rule.response.is_some() {
                        issues.push(format!(
                            "{rule_context}: rules in a threshold category cannot set `response`"
                        ));
                    }
                    if rule.limit.is_some() {
                        issues.push(format!(
                            "{rule_context}: rules in a threshold category cannot set `limit`"
                        ));
                    }
                }

                let effective_action = rule.action.or(category.action);
                let matcher = compile_matcher(
                    &rule.matcher,
                    category.phase,
                    effective_action,
                    &rule_context,
                    issues,
                );
                if !scoring && category.enabled && rule.enabled && effective_action.is_none() {
                    issues.push(format!(
                        "{rule_context}: no effective action; set `action` on the rule or the category"
                    ));
                }

                let limit = compile_limit(
                    rule.limit.as_ref(),
                    category.phase,
                    effective_action,
                    &rule_context,
                    issues,
                );

                if !category.enabled
                    || !rule.enabled
                    || (*source != "overrides file" && disabled.contains(rule.name.as_str()))
                {
                    continue;
                }

                rules.push(CompiledRule {
                    name: rule.name.clone(),
                    action: rule.action,
                    response: rule.response.clone(),
                    limit_key: Arc::new((category.name.clone(), rule.name.clone())),
                    limit,
                    matcher,
                });
            }

            if !category.enabled {
                continue;
            }

            categories.push(CompiledCategory {
                name: category.name.clone(),
                phase: category.phase,
                action: category.action,
                response: category.response.clone(),
                threshold: category.threshold,
                rules,
            });
        }
    }

    categories
}

fn prefixed(source: &str, message: &str) -> String {
    if source.is_empty() {
        message.to_owned()
    } else {
        format!("{source}: {message}")
    }
}

fn compile_limit(
    spec: Option<&LimitSpec>,
    phase: Phase,
    action: Option<Action>,
    context: &str,
    issues: &mut Vec<String>,
) -> Option<RuleLimit> {
    let spec = spec?;
    if phase != Phase::Request {
        issues.push(format!(
            "{context}: `limit` is only valid in request-phase categories"
        ));
    }
    if spec.requests == 0 {
        issues.push(format!(
            "{context}: limit.requests must be greater than zero"
        ));
    }
    if spec.window.is_zero() {
        issues.push(format!("{context}: limit.window must be greater than zero"));
    }
    if action == Some(Action::Allow) {
        issues.push(format!(
            "{context}: a rule with `limit` cannot resolve to ALLOW"
        ));
    }
    Some(RuleLimit {
        requests: spec.requests,
        window: spec.window,
    })
}

fn validate_limits(limits: &LimitsSpec, issues: &mut Vec<String>) {
    for (name, value, max) in [
        (
            "max_path_bytes",
            limits.max_path_bytes,
            MAX_PATH_BYTES_LIMIT,
        ),
        (
            "max_header_bytes",
            limits.max_header_bytes,
            MAX_HEADER_BYTES_LIMIT,
        ),
        ("max_headers", limits.max_headers, MAX_HEADERS_LIMIT),
        (
            "max_body_bytes",
            limits.max_body_bytes,
            MAX_BODY_BYTES_LIMIT,
        ),
        (
            "websocket_message_bytes",
            limits.websocket_message_bytes,
            MAX_BODY_BYTES_LIMIT,
        ),
        (
            "max_response_body_bytes",
            limits.max_response_body_bytes,
            MAX_BODY_BYTES_LIMIT,
        ),
    ] {
        if value == 0 {
            issues.push(format!("limits.{name} must be greater than zero"));
        } else if value > max {
            issues.push(format!("limits.{name} must not exceed {max}"));
        }
    }
    if !(1..=1000).contains(&limits.max_concurrent_streams) {
        issues.push("limits.max_concurrent_streams must be between 1 and 1000".to_owned());
    }
    if limits.upload_expansion.max_bytes == 0
        || limits.upload_expansion.max_bytes > MAX_UPLOAD_EXPANSION_BYTES
    {
        issues.push(format!(
            "limits.upload_expansion.max_bytes must be between 1 and {MAX_UPLOAD_EXPANSION_BYTES}"
        ));
    }
    if limits.upload_expansion.max_total_bytes == 0
        || limits.upload_expansion.max_total_bytes > MAX_UPLOAD_EXPANSION_BYTES
    {
        issues.push(format!(
            "limits.upload_expansion.max_total_bytes must be between 1 and \
             {MAX_UPLOAD_EXPANSION_BYTES}"
        ));
    }
    if limits.upload_expansion.max_entries == 0
        || limits.upload_expansion.max_entries > MAX_UPLOAD_EXPANSION_ENTRIES
    {
        issues.push(format!(
            "limits.upload_expansion.max_entries must be between 1 and \
             {MAX_UPLOAD_EXPANSION_ENTRIES}"
        ));
    }
    if limits.upload_image.max_width > MAX_UPLOAD_IMAGE_DIMENSION {
        issues.push(format!(
            "limits.upload_image.max_width must be 0 (disabled) or at most {MAX_UPLOAD_IMAGE_DIMENSION}"
        ));
    }
    if limits.upload_image.max_height > MAX_UPLOAD_IMAGE_DIMENSION {
        issues.push(format!(
            "limits.upload_image.max_height must be 0 (disabled) or at most {MAX_UPLOAD_IMAGE_DIMENSION}"
        ));
    }
    if limits.upload_image.max_pixels > MAX_UPLOAD_IMAGE_PIXELS {
        issues.push(format!(
            "limits.upload_image.max_pixels must be 0 (disabled) or at most {MAX_UPLOAD_IMAGE_PIXELS}"
        ));
    }
    if limits.saml.max_decoded_bytes == 0 || limits.saml.max_decoded_bytes > MAX_SAML_DECODED_BYTES
    {
        issues.push(format!(
            "limits.saml.max_decoded_bytes must be between 1 and {MAX_SAML_DECODED_BYTES}"
        ));
    }
    validate_graphql(&limits.graphql, issues);
    validate_jwt(&limits.jwt, issues);
    validate_hardening(&limits.hardening, issues);
    for (name, value, max) in [
        ("max_parts", limits.form.max_parts, 64),
        (
            "max_headers_per_part",
            limits.form.max_headers_per_part,
            128,
        ),
        (
            "max_part_header_bytes",
            limits.form.max_part_header_bytes,
            64 * 1024,
        ),
        (
            "max_field_name_bytes",
            limits.form.max_field_name_bytes,
            4096,
        ),
        ("max_nesting_depth", limits.form.max_nesting_depth, 64),
        ("max_fields", limits.form.max_fields, 10_000),
        ("max_empty_files", limits.form.max_empty_files, 64),
        ("max_complexity", limits.form.max_complexity, 100_000),
    ] {
        if value == 0 || value > max {
            issues.push(format!("limits.form.{name} must be between 1 and {max}"));
        }
    }
    if limits.json.max_keys > MAX_JSON_KEYS_LIMIT {
        issues.push(format!(
            "limits.json.max_keys must be 0 (disabled) or between 1 and {MAX_JSON_KEYS_LIMIT}"
        ));
    }
}

fn compile_php(spec: &PhpSpec, issues: &mut Vec<String>) -> Option<Php> {
    let enabled = spec
        .enabled
        .unwrap_or(spec.hosts.is_some() || !spec.paths.is_empty());
    if enabled && spec.hosts.is_none() && spec.paths.is_empty() {
        issues.push(
            "php.enabled requires hosts or paths; use paths: [/] to explicitly cover every path"
                .to_owned(),
        );
    }
    let hosts = spec.hosts.as_ref().and_then(|entries| {
        let mut errors = Vec::new();
        let hosts = AllowedHosts::validate(entries, &mut errors);
        issues.extend(
            errors
                .into_iter()
                .map(|error| format!("php.hosts: {error}")),
        );
        hosts
    });
    if spec.paths.len() > 16 {
        issues.push("php.paths must contain at most 16 entries".to_owned());
    }
    for path in &spec.paths {
        if !path.starts_with('/')
            || path.len() > 1024
            || path.contains(['?', '#', '%'])
            || path.chars().any(char::is_whitespace)
            || crate::decoding::normalize_path(path).is_some_and(|normalized| normalized != *path)
        {
            issues.push(format!("php.paths entry `{path}` must be a normalized absolute path without query, fragment, encoding, or whitespace"));
        }
    }
    for (name, entries) in [
        ("upload_progress_names", &spec.upload_progress_names),
        ("session_cookies", &spec.session_cookies),
    ] {
        if entries.is_empty() || entries.len() > 16 {
            issues.push(format!("php.{name} must contain between 1 and 16 names"));
        }
        for entry in entries {
            if entry.len() > 128
                || entry.is_empty()
                || !entry
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            {
                issues.push(format!("php.{name} entries must be 1..128 ASCII letters, digits, underscores, hyphens, or dots"));
            }
        }
    }
    if !(1..=4096).contains(&spec.max_session_id_bytes) {
        issues.push("php.max_session_id_bytes must be between 1 and 4096".to_owned());
    }
    if spec.session_id_pattern.len() > MAX_PATTERN_BYTES
        || !is_fully_anchored(&spec.session_id_pattern)
    {
        issues.push(
            "php.session_id_pattern must be fully anchored and at most 4096 bytes".to_owned(),
        );
    }
    let session_id_pattern = match RegexBuilder::new(&spec.session_id_pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
    {
        Ok(regex) => regex,
        Err(error) => {
            issues.push(format!("php.session_id_pattern: {error}"));
            return None;
        }
    };
    Some(Php {
        enabled,
        hosts,
        paths: spec
            .paths
            .iter()
            .map(|path| {
                if path == "/" {
                    path.clone()
                } else {
                    path.trim_end_matches('/').to_owned()
                }
            })
            .collect(),
        block_multipart: spec.block_multipart,
        block_upload_progress: spec.block_upload_progress,
        upload_progress_names: spec.upload_progress_names.clone(),
        session_cookies: spec.session_cookies.clone(),
        max_session_id_bytes: spec.max_session_id_bytes,
        session_id_pattern,
    })
}

fn validate_hardening(spec: &HardeningSpec, issues: &mut Vec<String>) {
    if ssrf_enabled(&spec.ssrf)
        && spec.ssrf.internal_hosts.is_empty()
        && spec.ssrf.internal_suffixes.is_empty()
    {
        issues.push(
            "limits.hardening.ssrf requires at least one internal_hosts or internal_suffixes entry"
                .to_owned(),
        );
    }
    if spec.ssrf.internal_hosts.len() > 64 || spec.ssrf.internal_suffixes.len() > 64 {
        issues.push("limits.hardening.ssrf accepts at most 64 hosts and 64 suffixes".to_owned());
    }
    for host in spec
        .ssrf
        .internal_hosts
        .iter()
        .chain(spec.ssrf.internal_suffixes.iter())
    {
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            issues.push(format!(
                "limits.hardening.ssrf entry `{host}` is not a valid host"
            ));
        }
    }
    if spec.duplicate_parameters.allow_parameters.len() > 64 {
        issues.push(
            "limits.hardening.duplicate_parameters.allow_parameters accepts at most 64 entries"
                .to_owned(),
        );
    }
    for name in &spec.duplicate_parameters.allow_parameters {
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')
            })
        {
            issues.push(format!(
                "limits.hardening.duplicate_parameters allow entry `{name}` is not a valid parameter name"
            ));
        }
    }
    if spec.duplicate_parameters.signing_parameters.len() > 64 {
        issues.push(
            "limits.hardening.duplicate_parameters.signing_parameters accepts at most 64 entries"
                .to_owned(),
        );
    }
    for name in &spec.duplicate_parameters.signing_parameters {
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')
            })
        {
            issues.push(format!(
                "limits.hardening.duplicate_parameters signing_parameters entry `{name}` is not a valid parameter name"
            ));
        }
    }
    if spec.cache_deception.static_suffixes.len() > 64
        || spec.cache_deception.auth_cookies.len() > 64
    {
        issues.push(
            "limits.hardening.cache_deception accepts at most 64 suffixes and 64 cookies"
                .to_owned(),
        );
    }
    for suffix in &spec.cache_deception.static_suffixes {
        if suffix.is_empty()
            || suffix.len() > 16
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            issues.push(format!(
                "limits.hardening.cache_deception suffix `{suffix}` is not a valid suffix"
            ));
        }
    }
    for name in &spec.cache_deception.auth_cookies {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            issues.push(format!(
                "limits.hardening.cache_deception cookie `{name}` is not a valid cookie name"
            ));
        }
    }
    if let Some(prefixes) = &spec.cache_deception.exempt_prefixes {
        if prefixes.len() > 64 {
            issues.push(
                "limits.hardening.cache_deception accepts at most 64 exempt_prefixes".to_owned(),
            );
        }
        for prefix in prefixes {
            let valid = prefix.len() >= 3
                && prefix.len() <= 128
                && prefix.starts_with('/')
                && prefix.ends_with('/')
                && !prefix.contains("..")
                && !prefix.contains("//")
                && prefix.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.')
                });
            if !valid {
                issues.push(format!(
                    "limits.hardening.cache_deception exempt_prefix `{prefix}` must start and end with `/` without traversal or special characters"
                ));
            }
        }
    }
    if redirects_enabled(&spec.redirects) && spec.redirects.allowed_hosts.is_empty() {
        issues.push("limits.hardening.redirects requires at least one allowed host".to_owned());
    }
    if spec.redirects.allowed_hosts.len() > 64 || spec.redirects.parameters.len() > 64 {
        issues.push(
            "limits.hardening.redirects accepts at most 64 hosts and 64 parameters".to_owned(),
        );
    }
    for host in &spec.redirects.allowed_hosts {
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            issues.push(format!(
                "limits.hardening.redirects host `{host}` is not valid"
            ));
        }
    }
    for name in &spec.redirects.parameters {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            issues.push(format!(
                "limits.hardening.redirects parameter `{name}` is not valid"
            ));
        }
    }
}

fn validate_jwt(jwt: &JwtSpec, issues: &mut Vec<String>) {
    if jwt_enabled(jwt) && jwt.allowed_algorithms.is_empty() {
        issues.push("limits.jwt.allowed_algorithms must not be empty when enabled".to_owned());
    }
    if jwt.allowed_algorithms.len() > 16 {
        issues.push("limits.jwt.allowed_algorithms must contain at most 16 entries".to_owned());
    }
    for algorithm in &jwt.allowed_algorithms {
        if algorithm.is_empty()
            || algorithm.len() > 32
            || !algorithm
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            issues.push(format!(
                "limits.jwt.allowed_algorithms entry `{algorithm}` must be 1-32 ASCII letters, digits, '-' or '_'"
            ));
        }
    }
    if jwt.allowed_issuers.len() > 16 || jwt.allowed_audiences.len() > 16 {
        issues.push("limits.jwt accepts at most 16 issuers and 16 audiences".to_owned());
    }
    for value in jwt
        .allowed_issuers
        .iter()
        .chain(jwt.allowed_audiences.iter())
    {
        if value.is_empty() || value.len() > 512 {
            issues.push("limits.jwt issuer and audience entries must be 1-512 bytes".to_owned());
        }
    }
    if jwt.leeway > MAX_BEHAVIOR_WINDOW {
        issues.push("limits.jwt.leeway must be at most 1h".to_owned());
    }
}

fn validate_graphql(graphql: &GraphqlSpec, issues: &mut Vec<String>) {
    if graphql.max_depth == 0 || graphql.max_depth > MAX_GRAPHQL_DEPTH_LIMIT {
        issues.push(format!(
            "limits.graphql.max_depth must be between 1 and {MAX_GRAPHQL_DEPTH_LIMIT}"
        ));
    }
    if graphql.max_fields == 0 || graphql.max_fields > MAX_GRAPHQL_FIELDS_LIMIT {
        issues.push(format!(
            "limits.graphql.max_fields must be between 1 and {MAX_GRAPHQL_FIELDS_LIMIT}"
        ));
    }
    if graphql.paths.len() > MAX_GRAPHQL_PATHS {
        issues.push(format!(
            "limits.graphql.paths must contain at most {MAX_GRAPHQL_PATHS} entries"
        ));
    }
    for path in &graphql.paths {
        if !path.starts_with('/') {
            issues.push(format!(
                "limits.graphql.paths entry `{path}` must start with `/`"
            ));
        } else if path.len() > MAX_GRAPHQL_PATH_BYTES {
            issues.push(format!(
                "limits.graphql.paths entry is longer than {MAX_GRAPHQL_PATH_BYTES} bytes"
            ));
        } else if path.contains('?') || path.contains('#') {
            issues.push(format!(
                "limits.graphql.paths entry `{path}` must not contain a query or fragment"
            ));
        } else if path.chars().any(char::is_whitespace) {
            issues.push(format!(
                "limits.graphql.paths entry `{path}` must not contain whitespace"
            ));
        }
    }
}

fn validate_timeouts(timeouts: &TimeoutsSpec, issues: &mut Vec<String>) {
    for (name, value) in [
        ("header_read", timeouts.header_read),
        ("body_read", timeouts.body_read),
        ("upstream_connect", timeouts.upstream_connect),
        ("upstream_response", timeouts.upstream_response),
        ("response_body", timeouts.response_body),
        ("shutdown_grace", timeouts.shutdown_grace),
        ("connection_idle", timeouts.connection_idle),
        ("websocket_idle", timeouts.websocket_idle),
    ] {
        if value.is_zero() {
            issues.push(format!("timeouts.{name} must be greater than zero"));
        }
    }
}

fn validate_tls(spec: &Option<TlsSpec>, issues: &mut Vec<String>) {
    let Some(tls) = spec else {
        return;
    };
    let acme_enabled = tls.acme.as_ref().is_some_and(|acme| acme.enabled);
    match acme_enabled {
        true => {
            if tls.cert_file.is_some() || tls.key_file.is_some() {
                issues.push(
                    "tls.cert_file and tls.key_file cannot be combined with tls.acme".to_owned(),
                );
            }
            if let Some(acme) = &tls.acme {
                validate_acme(acme, issues);
            }
        }
        false => match (&tls.cert_file, &tls.key_file) {
            (Some(cert), Some(key)) => {
                if cert.as_os_str().is_empty() {
                    issues.push("tls.cert_file must not be empty".to_owned());
                }
                if key.as_os_str().is_empty() {
                    issues.push("tls.key_file must not be empty".to_owned());
                }
            }
            _ => issues.push(
                "tls.cert_file and tls.key_file are required unless tls.acme is enabled".to_owned(),
            ),
        },
    }
}

fn validate_acme(acme: &AcmeSpec, issues: &mut Vec<String>) {
    if acme.domains.is_empty() {
        issues.push("tls.acme.domains must contain at least one domain".to_owned());
    }
    let mut seen_domains = std::collections::HashSet::new();
    for domain in &acme.domains {
        if let Err(reason) = validate_acme_domain(domain) {
            issues.push(format!("tls.acme.domains: `{domain}` {reason}"));
        }
        if !seen_domains.insert(domain.to_ascii_lowercase()) {
            issues.push(format!(
                "tls.acme.domains: `{domain}` is a duplicate (domains are case-insensitive)"
            ));
        }
    }
    if acme.staging && acme.directory.is_some() {
        issues.push("tls.acme.staging cannot be combined with tls.acme.directory".to_owned());
    }
    if let Some(directory) = &acme.directory
        && let Err(reason) = validate_acme_url(directory)
    {
        issues.push(format!("tls.acme.directory {reason}"));
    }
    if let Some(contact) = &acme.contact
        && (contact.trim().is_empty() || !contact.contains('@'))
    {
        issues.push("tls.acme.contact must be an email address".to_owned());
    }
    if let Some(cache_dir) = &acme.cache_dir
        && cache_dir.as_os_str().is_empty()
    {
        issues.push("tls.acme.cache_dir must not be empty".to_owned());
    }
    for origin in &acme.allowed_origins {
        if let Err(reason) = validate_acme_origin(origin) {
            issues.push(format!("tls.acme.allowed_origins: `{origin}` {reason}"));
        }
    }
    if let Some(profile) = &acme.profile
        && let Err(reason) = validate_acme_profile(profile)
    {
        issues.push(format!("tls.acme.profile {reason}"));
    }
}

fn validate_acme_profile(profile: &str) -> Result<(), &'static str> {
    if profile.is_empty() {
        return Err("must not be empty");
    }
    if profile.len() > 64 {
        return Err("must be at most 64 bytes");
    }
    if !profile
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err("must contain only ASCII letters, digits, '.', '_', and '-'");
    }
    Ok(())
}

fn validate_acme_url(url: &str) -> Result<(), &'static str> {
    let uri: Uri = url.parse().map_err(|_| "must be a valid URL")?;
    if uri.scheme_str() != Some("https") {
        return Err("must use https://");
    }
    let Some(authority) = uri.authority() else {
        return Err("must include a host");
    };
    if authority.as_str().contains('@') {
        return Err("must not include user information");
    }
    if uri.host().is_none() {
        return Err("must include a host");
    }
    Ok(())
}

fn validate_acme_origin(origin: &str) -> Result<(), &'static str> {
    validate_acme_url(origin)?;
    let uri: Uri = origin.parse().map_err(|_| "must be a valid URL")?;
    if uri.path() != "/" || uri.query().is_some() {
        return Err("must be an origin without a path or query");
    }
    Ok(())
}

fn validate_acme_domain(domain: &str) -> Result<(), &'static str> {
    if domain.is_empty() {
        return Err("must not be empty");
    }
    if domain.len() > 253 {
        return Err("is longer than 253 bytes");
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err("must not start or end with a dot");
    }
    if domain.contains('*') {
        return Err("must not be a wildcard; TLS-ALPN-01 cannot validate wildcards");
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err("must be a DNS name, not an IP address");
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err("contains an empty label");
        }
        if label.len() > 63 {
            return Err("contains a label longer than 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("contains a label starting or ending with a hyphen");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("contains characters other than ASCII letters, digits, and hyphens");
        }
    }
    Ok(())
}

fn validate_http3(spec: &Http3Spec, tls: &Option<TlsSpec>, issues: &mut Vec<String>) {
    if http3_enabled(spec, tls) && tls.is_none() {
        issues.push("http3 requires a tls block".to_owned());
    }
}

fn compile_rules_update(
    spec: &RulesUpdateSpec,
    rules_file: &Option<PathBuf>,
    issues: &mut Vec<String>,
) -> RulesUpdate {
    let url = spec
        .url
        .as_deref()
        .and_then(|raw| compile_update_uri(raw, "rules_update.url", issues));
    let checksum_url = spec
        .checksum_url
        .as_deref()
        .and_then(|raw| compile_update_uri(raw, "rules_update.checksum_url", issues));

    if spec.enabled {
        if url.is_none() {
            issues.push("rules_update.enabled requires `rules_update.url`".to_owned());
        }
        if checksum_url.is_none() {
            issues.push("rules_update.enabled requires `rules_update.checksum_url`".to_owned());
        }
        if rules_file.is_none() {
            issues.push("rules_update.enabled requires `rules_file`".to_owned());
        }
        if spec.interval.is_zero() {
            issues.push("rules_update.interval must be greater than zero".to_owned());
        }
        if spec.jitter_percent > MAX_RULES_UPDATE_JITTER_PERCENT {
            issues.push(format!(
                "rules_update.jitter_percent must be at most {MAX_RULES_UPDATE_JITTER_PERCENT}"
            ));
        }
        if spec.max_bytes == 0 || spec.max_bytes > MAX_RULES_UPDATE_BYTES {
            issues.push(format!(
                "rules_update.max_bytes must be between 1 and {MAX_RULES_UPDATE_BYTES}"
            ));
        }
    }
    if url
        .as_ref()
        .is_some_and(|url| url.scheme_str() == Some("http"))
        && !spec.allow_unsigned
    {
        // Plain HTTP is accepted only for a loopback mirror, where any local
        // process can replace the served bytes. Such a channel carries no
        // detached signature unless the operator explicitly accepts it.
        issues.push(
            "rules_update.url uses plain HTTP without `rules_update.allow_unsigned: true`; the loopback development mirror installs unsigned rule sets"
                .to_owned(),
        );
    }

    RulesUpdate {
        enabled: spec.enabled,
        url,
        checksum_url,
        allow_unsigned: spec.allow_unsigned,
        interval: spec.interval,
        jitter_percent: spec.jitter_percent,
        max_bytes: spec.max_bytes,
    }
}

fn compile_update_uri(raw: &str, field: &str, issues: &mut Vec<String>) -> Option<Uri> {
    let uri = match Uri::from_str(raw) {
        Ok(uri) => uri,
        Err(err) => {
            issues.push(format!("{field}: invalid URL `{raw}`: {err}"));
            return None;
        }
    };
    if uri.authority().is_none() {
        issues.push(format!("{field}: `{raw}` is missing a host"));
        return None;
    }
    let scheme = uri.scheme_str().unwrap_or_default();
    if scheme != "https" && !(scheme == "http" && uri_host_is_loopback(&uri)) {
        issues.push(format!(
            "{field}: `{raw}` must use https (http is only allowed for loopback hosts)"
        ));
        return None;
    }
    Some(uri)
}

fn uri_host_is_loopback(uri: &Uri) -> bool {
    match uri.host() {
        Some(host) => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        }
        None => false,
    }
}

fn compile_response_headers(
    spec: &ResponseHeadersSpec,
    issues: &mut Vec<String>,
) -> ResponseHeaders {
    let mut remove = Vec::new();
    if spec.remove.len() > MAX_RESPONSE_HEADER_ENTRIES {
        issues.push(format!(
            "response_headers.remove: too many entries (max {MAX_RESPONSE_HEADER_ENTRIES})"
        ));
    }
    for raw in spec.remove.iter().take(MAX_RESPONSE_HEADER_ENTRIES) {
        match HeaderName::from_bytes(raw.as_bytes()) {
            Ok(name) if is_proxy_managed_header(&name) => issues.push(format!(
                "response_headers.remove: `{raw}` is managed by the proxy and cannot be removed"
            )),
            Ok(name) => remove.push(name),
            Err(_) => issues.push(format!(
                "response_headers.remove: invalid header name `{raw}`"
            )),
        }
    }

    let mut set = Vec::new();
    if spec.set.len() > MAX_RESPONSE_HEADER_ENTRIES {
        issues.push(format!(
            "response_headers.set: too many entries (max {MAX_RESPONSE_HEADER_ENTRIES})"
        ));
    }
    for (raw_name, raw_value) in spec.set.iter().take(MAX_RESPONSE_HEADER_ENTRIES) {
        let name = match HeaderName::from_bytes(raw_name.as_bytes()) {
            Ok(name) if is_proxy_managed_header(&name) => {
                issues.push(format!(
                    "response_headers.set: `{raw_name}` is managed by the proxy and cannot be set"
                ));
                continue;
            }
            Ok(name) => name,
            Err(_) => {
                issues.push(format!(
                    "response_headers.set: invalid header name `{raw_name}`"
                ));
                continue;
            }
        };
        if raw_value.is_empty() {
            issues.push(format!(
                "response_headers.set: `{raw_name}` must not be empty; use `remove` instead"
            ));
            continue;
        }
        if raw_value.len() > MAX_RESPONSE_HEADER_VALUE_BYTES {
            issues.push(format!(
                "response_headers.set: `{raw_name}` value exceeds {MAX_RESPONSE_HEADER_VALUE_BYTES} bytes"
            ));
            continue;
        }
        match HeaderValue::from_str(raw_value) {
            Ok(value) => set.push((name, value)),
            Err(_) => issues.push(format!(
                "response_headers.set: invalid value for `{raw_name}`"
            )),
        }
    }

    ResponseHeaders { remove, set }
}

fn is_proxy_managed_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "alt-svc"
    )
}

fn validate_admin(spec: &AdminSpec, issues: &mut Vec<String>) {
    if spec.enabled && !spec.listen.ip().is_loopback() {
        issues.push(format!(
            "admin.listen must be a loopback address, got `{}`",
            spec.listen
        ));
    }
}

const MAX_CONSOLE_CLIENTS: usize = 256;

fn compile_console(spec: &ConsoleSpec, admin: &AdminSpec, issues: &mut Vec<String>) -> Console {
    let source = spec.source.unwrap_or(admin.listen);
    // An inherited `admin.listen` may be an ephemeral test port, and a
    // disabled admin listener only makes the console inert. Validate an
    // explicit source and let the console runtime report an unusable one.
    if let Some(explicit) = spec.source {
        if !explicit.ip().is_loopback() {
            issues.push(format!(
                "console.source must be a loopback address, got `{explicit}`"
            ));
        }
        if explicit.port() == 0 {
            issues.push("console.source must include a nonzero port".to_owned());
        }
    }
    if crate::console::validate_instance(&spec.instance).is_err() {
        issues.push("console.instance must be 1..=120 bytes of [A-Za-z0-9._:/-]".to_owned());
    }
    if spec.storage_dir.as_os_str().is_empty() {
        issues.push("console.storage_dir must not be empty".to_owned());
    }
    if !(512 * 1024..=1024_u64.pow(4)).contains(&spec.max_bytes) {
        issues.push("console.max_bytes must be between 512 KiB and 1 TiB".to_owned());
    }
    if spec.event_retention < Duration::from_millis(1)
        || spec.event_retention > Duration::from_millis(crate::console::history::RETENTION_MS)
    {
        issues.push("console.event_retention must be between 1 ms and 30 days".to_owned());
    }
    if spec
        .ip_info
        .asn_database
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        issues.push("console.ip_info.asn_database must not be empty".to_owned());
    }
    if spec.ip_info.rdap.enabled && !spec.enabled {
        issues.push("console.ip_info.rdap.enabled requires console.enabled".to_owned());
    }
    if spec.ip_info.rdap.timeout < Duration::from_secs(1)
        || spec.ip_info.rdap.timeout > Duration::from_secs(15)
    {
        issues.push(
            "console.ip_info.rdap.timeout must be between 1 second and 15 seconds".to_owned(),
        );
    }
    if spec.ip_info.rdap.cache_ttl < Duration::from_secs(60)
        || spec.ip_info.rdap.cache_ttl > Duration::from_secs(30 * 24 * 60 * 60)
    {
        issues
            .push("console.ip_info.rdap.cache_ttl must be between 1 minute and 30 days".to_owned());
    }
    if !(16..=1024).contains(&spec.ip_info.rdap.cache_entries) {
        issues.push("console.ip_info.rdap.cache_entries must be between 16 and 1024".to_owned());
    }
    if spec.edr.enabled && !spec.enabled {
        issues.push("console.edr.enabled requires console.enabled".to_owned());
    }
    if spec.edr.window < Duration::from_secs(60)
        || spec.edr.window > Duration::from_secs(24 * 60 * 60)
    {
        issues.push("console.edr.window must be between 1 minute and 24 hours".to_owned());
    }
    if spec.edr.baseline > Duration::from_secs(30 * 24 * 60 * 60) {
        issues.push("console.edr.baseline must not exceed 30 days".to_owned());
    }
    if spec.allowed_clients.len() > MAX_CONSOLE_CLIENTS {
        issues.push(format!(
            "console.allowed_clients must not contain more than {MAX_CONSOLE_CLIENTS} entries"
        ));
    }
    let mut allowed_clients =
        compile_networks(&spec.allowed_clients, "console.allowed_clients", issues);
    allowed_clients.sort_by_key(|network| (network.addr(), network.prefix_len()));
    allowed_clients.dedup();

    let allowed_hosts = if spec.allowed_hosts.is_empty() {
        None
    } else {
        let mut host_issues = Vec::new();
        let hosts = AllowedHosts::validate(&spec.allowed_hosts, &mut host_issues);
        issues.extend(
            host_issues
                .into_iter()
                .map(|issue| format!("console.{issue}")),
        );
        hosts
    };

    let auth = spec.auth.enabled.then(|| ConsoleAuth {
        token_file: spec
            .auth
            .token_file
            .clone()
            .unwrap_or_else(|| spec.storage_dir.join("console-token")),
    });
    if auth
        .as_ref()
        .is_some_and(|auth| auth.token_file.as_os_str().is_empty())
    {
        issues.push("console.auth.token_file must not be empty".to_owned());
    }

    let tls = spec.tls.as_ref().and_then(|tls| {
        if tls.cert_file.as_os_str().is_empty() {
            issues.push("console.tls.cert_file must not be empty".to_owned());
            return None;
        }
        if tls
            .key_file
            .as_ref()
            .is_some_and(|key| key.as_os_str().is_empty())
        {
            issues.push("console.tls.key_file must not be empty".to_owned());
            return None;
        }
        Some(ConsoleTls {
            cert_file: tls.cert_file.clone(),
            key_file: tls.key_file.clone(),
        })
    });

    if spec.enabled && !spec.listen.ip().is_loopback() {
        if auth.is_none() {
            issues.push(
                "console.auth.enabled is required when console.listen is not loopback".to_owned(),
            );
        }
        if tls.is_none() {
            issues.push("console.tls is required when console.listen is not loopback".to_owned());
        }
        if allowed_clients.is_empty() {
            issues.push(
                "console.allowed_clients must not be empty when console.listen is not loopback"
                    .to_owned(),
            );
        }
        if allowed_hosts.is_none() {
            issues.push(
                "console.allowed_hosts is required when console.listen is not loopback".to_owned(),
            );
        }
    }

    Console {
        enabled: spec.enabled,
        listen: spec.listen,
        source,
        instance: spec.instance.clone(),
        storage_dir: spec.storage_dir.clone(),
        max_bytes: spec.max_bytes,
        event_retention: spec.event_retention,
        allowed_clients,
        allowed_hosts,
        auth,
        tls,
        edr: ConsoleEdr {
            enabled: spec.edr.enabled,
            window: spec.edr.window,
            baseline: spec.edr.baseline,
        },
        ip_info: ConsoleIpInfo {
            asn_database: spec.ip_info.asn_database.clone(),
            rdap: ConsoleRdap {
                enabled: spec.ip_info.rdap.enabled,
                timeout: spec.ip_info.rdap.timeout,
                cache_ttl: spec.ip_info.rdap.cache_ttl,
                cache_entries: spec.ip_info.rdap.cache_entries,
            },
        },
    }
}

fn compile_protection(
    spec: &ProtectionSpec,
    mode: EnforcementMode,
    issues: &mut Vec<String>,
) -> Protection {
    validate_protection(spec, issues);
    let behavior = compile_behavior(&spec.behavior, issues);
    Protection {
        enabled: spec.enabled,
        mode,
        allowlist: spec
            .allowlist
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|value| parse_ip_net(value).ok())
            .collect(),
        max_connections_per_ip: spec.max_connections_per_ip,
        max_connections: spec.max_connections,
        requests_per_second: spec.requests_per_second,
        burst: spec.burst,
        global_requests_per_second: spec.global_requests_per_second,
        max_tracked_ips: spec.max_tracked_ips,
        aggregate_ipv6_prefix: spec.aggregate_ipv6_prefix,
        ban: BanConfig {
            violations: spec.ban.violations,
            window: spec.ban.window,
            duration: spec.ban.duration,
            max_duration: spec.ban.max_duration,
            obfuscate_retry_after: spec.ban.obfuscate_retry_after,
            retry_after_min: spec.ban.retry_after_min,
            retry_after_max: spec.ban.retry_after_max,
            probe_extension: spec.ban.probe_extension,
        },
        behavior,
    }
}

fn valid_session_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn compile_behavior(spec: &BehaviorSpec, issues: &mut Vec<String>) -> BehaviorConfig {
    if spec.window.is_zero() || spec.window > MAX_BEHAVIOR_WINDOW {
        issues
            .push("protection.behavior.window must be greater than zero and at most 1h".to_owned());
    }
    if spec.min_requests == 0 {
        issues.push("protection.behavior.min_requests must be greater than zero".to_owned());
    }
    if !spec.enumeration.not_found_ratio.is_finite()
        || !(0.0..=1.0).contains(&spec.enumeration.not_found_ratio)
    {
        issues.push(
            "protection.behavior.enumeration.not_found_ratio must be finite and between 0 and 1"
                .to_owned(),
        );
    }
    if !(1..=MAX_BEHAVIOR_DISTINCT_PATHS).contains(&spec.enumeration.distinct_paths) {
        issues.push(format!(
            "protection.behavior.enumeration.distinct_paths must be between 1 and {MAX_BEHAVIOR_DISTINCT_PATHS}"
        ));
    }
    if spec.auth.min_failures == 0 {
        issues.push("protection.behavior.auth.min_failures must be greater than zero".to_owned());
    }
    if spec.global_auth.window.is_zero() || spec.global_auth.window > MAX_BEHAVIOR_WINDOW {
        issues.push(
            "protection.behavior.global_auth.window must be greater than zero and at most 1h"
                .to_owned(),
        );
    }
    if spec.global_auth.min_failures == 0 {
        issues.push(
            "protection.behavior.global_auth.min_failures must be greater than zero".to_owned(),
        );
    }
    if spec.global_auth.ban.is_zero() || spec.global_auth.ban > MAX_BEHAVIOR_WINDOW {
        issues.push(
            "protection.behavior.global_auth.ban must be greater than zero and at most 1h"
                .to_owned(),
        );
    }
    if spec.scraping.min_requests == 0 {
        issues
            .push("protection.behavior.scraping.min_requests must be greater than zero".to_owned());
    }
    if !(1..=256).contains(&spec.scraping.distinct_paths) {
        issues.push(
            "protection.behavior.scraping.distinct_paths must be between 1 and 256".to_owned(),
        );
    }
    if spec.session.enabled {
        if spec.session.cookies.is_empty() {
            issues.push(
                "protection.behavior.session.cookies must not be empty when enabled".to_owned(),
            );
        }
        if spec.session.cookies.len() > MAX_SESSION_COOKIES {
            issues.push(format!(
                "protection.behavior.session.cookies must not contain more than {MAX_SESSION_COOKIES} entries"
            ));
        }
        for cookie in &spec.session.cookies {
            if !valid_session_cookie_name(cookie) {
                issues.push(format!(
                    "protection.behavior.session.cookies: invalid cookie name `{cookie}`"
                ));
            }
        }
        if !(1..=32).contains(&spec.session.baseline_min_observations) {
            issues.push(
                "protection.behavior.session.baseline_min_observations must be between 1 and 32"
                    .to_owned(),
            );
        }
        if spec.session.baseline_ttl.is_zero() || spec.session.baseline_ttl > days30() {
            issues.push(
                "protection.behavior.session.baseline_ttl must be greater than zero and at most 30d"
                    .to_owned(),
            );
        }
        if !(1..=MAX_SESSION_TRACKED).contains(&spec.session.max_tracked) {
            issues.push(format!(
                "protection.behavior.session.max_tracked must be between 1 and {MAX_SESSION_TRACKED}"
            ));
        }
        if spec.session.taint_ttl > hours24() {
            issues.push("protection.behavior.session.taint_ttl must be at most 24h".to_owned());
        }
        if spec.session.taint_fast_ban_blocks > 100 {
            issues.push(
                "protection.behavior.session.taint_fast_ban_blocks must be at most 100".to_owned(),
            );
        }
        if spec.session.retroactive_taint_window > hours1() {
            issues.push(
                "protection.behavior.session.retroactive_taint_window must be at most 1h"
                    .to_owned(),
            );
        }
    }
    let probing = &spec.probing;
    if probing.window < secs10() || probing.window > MAX_BEHAVIOR_WINDOW {
        issues.push("protection.behavior.probing.window must be between 10s and 1h".to_owned());
    }
    if !(2..=1000).contains(&probing.min_blocks) {
        issues.push("protection.behavior.probing.min_blocks must be between 2 and 1000".to_owned());
    }
    if !(1..=64).contains(&probing.min_rules) {
        issues.push("protection.behavior.probing.min_rules must be between 1 and 64".to_owned());
    }
    if probing.ban.is_zero() || probing.ban > MAX_SEQUENCE_WINDOW {
        issues.push(
            "protection.behavior.probing.ban must be greater than zero and at most 7d".to_owned(),
        );
    }
    let under_fire = &spec.under_fire;
    if under_fire.window < secs10() || under_fire.window > MAX_BEHAVIOR_WINDOW {
        issues.push("protection.behavior.under_fire.window must be between 10s and 1h".to_owned());
    }
    if !(2..=10_000).contains(&under_fire.min_blocks) {
        issues.push(
            "protection.behavior.under_fire.min_blocks must be between 2 and 10000".to_owned(),
        );
    }
    if !(1..=1000).contains(&under_fire.min_sources) {
        issues.push(
            "protection.behavior.under_fire.min_sources must be between 1 and 1000".to_owned(),
        );
    }
    if under_fire.ban.is_zero() || under_fire.ban > MAX_BEHAVIOR_WINDOW {
        issues.push(
            "protection.behavior.under_fire.ban must be greater than zero and at most 1h"
                .to_owned(),
        );
    }
    let sequence = &spec.sequence;
    if sequence.short_window.is_zero()
        || sequence.short_window > MAX_SEQUENCE_WINDOW
        || sequence.short_window > sequence.long_window
    {
        issues.push(
            "protection.behavior.sequence.short_window must be greater than zero and at most long_window"
                .to_owned(),
        );
    }
    if sequence.long_window.is_zero() || sequence.long_window > MAX_SEQUENCE_WINDOW {
        issues.push(
            "protection.behavior.sequence.long_window must be greater than zero and at most 7d"
                .to_owned(),
        );
    }
    if sequence.half_life.is_zero() || sequence.half_life > sequence.long_window {
        issues.push(
            "protection.behavior.sequence.half_life must be greater than zero and at most long_window"
                .to_owned(),
        );
    }
    if !sequence.threshold.is_finite() || sequence.threshold < 1.0 {
        issues.push(
            "protection.behavior.sequence.threshold must be finite and at least 1".to_owned(),
        );
    }
    if !(1..=MAX_SEQUENCE_WINDOWS).contains(&sequence.min_windows) {
        issues.push(format!(
            "protection.behavior.sequence.min_windows must be between 1 and {MAX_SEQUENCE_WINDOWS}"
        ));
    }
    if !(1..=MAX_SEQUENCE_DIMENSIONS).contains(&sequence.min_dimensions) {
        issues.push(format!(
            "protection.behavior.sequence.min_dimensions must be between 1 and {MAX_SEQUENCE_DIMENSIONS}"
        ));
    }
    if sequence.ban.is_zero() || sequence.ban > MAX_SEQUENCE_WINDOW {
        issues.push(
            "protection.behavior.sequence.ban must be greater than zero and at most 7d".to_owned(),
        );
    }

    let patterns: Vec<String> = match &spec.auth.paths {
        Some(paths) => paths.clone(),
        None => DEFAULT_AUTH_PATHS
            .iter()
            .map(|pattern| (*pattern).to_owned())
            .collect(),
    };
    let paths = compile_auth_paths(&patterns, issues);
    let success = compile_auth_success(&spec.auth.success, issues);
    if !success.is_empty() && !(spec.auth.enabled || spec.global_auth.enabled) {
        issues.push(
            "protection.behavior.auth.success requires auth.enabled or global_auth.enabled, because success findings compare against authentication failures"
                .to_owned(),
        );
    }

    BehaviorConfig {
        enabled: spec.enabled,
        window: spec.window,
        min_requests: spec.min_requests,
        enumeration: EnumerationConfig {
            enabled: spec.enumeration.enabled,
            action: spec.enumeration.action,
            not_found_ratio: spec.enumeration.not_found_ratio,
            distinct_paths: spec.enumeration.distinct_paths,
            detect_spa_soft_404: spec.enumeration.detect_spa_soft_404,
            count_server_errors: spec.enumeration.count_server_errors,
        },
        auth: AuthConfig {
            enabled: spec.auth.enabled,
            action: spec.auth.action,
            min_failures: spec.auth.min_failures,
            paths,
            success,
        },
        global_auth: GlobalAuthConfig {
            enabled: spec.global_auth.enabled,
            window: spec.global_auth.window,
            min_failures: spec.global_auth.min_failures,
            action: spec.global_auth.action,
            ban: spec.global_auth.ban,
        },
        scraping: ScrapingConfig {
            enabled: spec.scraping.enabled,
            action: spec.scraping.action,
            min_requests: spec.scraping.min_requests,
            distinct_paths: spec.scraping.distinct_paths,
        },
        session: SessionConfig {
            enabled: spec.session.enabled,
            cookies: spec.session.cookies.clone(),
            baseline_min_observations: spec.session.baseline_min_observations,
            baseline_ttl: spec.session.baseline_ttl,
            max_tracked: spec.session.max_tracked,
            taint_ttl: spec.session.taint_ttl,
            taint_fast_ban_blocks: spec.session.taint_fast_ban_blocks,
            track_bearer: spec.session.track_bearer,
            propagate_decoy_coupling: spec.session.propagate_decoy_coupling,
            retroactive_taint_window: spec.session.retroactive_taint_window,
        },
        sequence: SequenceConfig {
            enabled: spec.sequence.enabled,
            action: spec.sequence.action,
            short_window: spec.sequence.short_window,
            long_window: spec.sequence.long_window,
            half_life: spec.sequence.half_life,
            threshold: spec.sequence.threshold,
            min_windows: spec.sequence.min_windows,
            min_dimensions: spec.sequence.min_dimensions,
            ban: spec.sequence.ban,
        },
        probing: ProbingConfig {
            enabled: spec.probing.enabled,
            action: spec.probing.action,
            window: spec.probing.window,
            min_blocks: spec.probing.min_blocks,
            min_rules: spec.probing.min_rules,
            ban: spec.probing.ban,
        },
        under_fire: UnderFireConfig {
            enabled: spec.under_fire.enabled,
            action: spec.under_fire.action,
            window: spec.under_fire.window,
            min_blocks: spec.under_fire.min_blocks,
            min_sources: spec.under_fire.min_sources,
            ban: spec.under_fire.ban,
        },
    }
}

fn compile_auth_success(
    specs: &[AuthSuccessSpec],
    issues: &mut Vec<String>,
) -> Vec<AuthSuccessEndpoint> {
    if specs.len() > MAX_AUTH_SUCCESS_ENDPOINTS {
        issues.push(format!(
            "protection.behavior.auth.success: too many endpoints (max {MAX_AUTH_SUCCESS_ENDPOINTS})"
        ));
    }
    let mut endpoints = Vec::new();
    for (index, spec) in specs.iter().take(MAX_AUTH_SUCCESS_ENDPOINTS).enumerate() {
        let context = format!("protection.behavior.auth.success[{index}]");
        if spec.path.is_empty() || spec.path.len() > MAX_PATTERN_BYTES {
            issues.push(format!(
                "{context}.path must be between 1 and {MAX_PATTERN_BYTES} bytes"
            ));
            continue;
        }
        let path = match RegexBuilder::new(&spec.path)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
        {
            Ok(path) => path,
            Err(error) => {
                issues.push(format!("{context}.path: invalid regex: {error}"));
                continue;
            }
        };
        if spec.methods.is_empty() || spec.methods.len() > MAX_AUTH_SUCCESS_METHODS {
            issues.push(format!(
                "{context}.methods must contain between 1 and {MAX_AUTH_SUCCESS_METHODS} entries"
            ));
            continue;
        }
        let mut methods = Vec::with_capacity(spec.methods.len());
        let mut methods_valid = true;
        for method in &spec.methods {
            if method.is_empty()
                || method.len() > MAX_HTTP_METHOD_BYTES
                || method != &method.to_ascii_uppercase()
            {
                issues.push(format!(
                    "{context}.methods: `{method}` must be an uppercase HTTP method"
                ));
                methods_valid = false;
                continue;
            }
            match Method::from_bytes(method.as_bytes()) {
                Ok(parsed) => methods.push(parsed.as_str().to_owned()),
                Err(_) => {
                    issues.push(format!(
                        "{context}.methods: `{method}` is not a valid HTTP method"
                    ));
                    methods_valid = false;
                }
            }
        }
        if !methods_valid {
            continue;
        }
        if spec.statuses.is_empty() || spec.statuses.len() > MAX_AUTH_SUCCESS_STATUSES {
            issues.push(format!(
                "{context}.statuses must contain between 1 and {MAX_AUTH_SUCCESS_STATUSES} entries"
            ));
            continue;
        }
        let mut statuses = spec.statuses.clone();
        statuses.sort_unstable();
        statuses.dedup();
        if let Some(status) = statuses
            .iter()
            .copied()
            .find(|status| !(200..=399).contains(status))
        {
            issues.push(format!(
                "{context}.statuses: {status} is not a success status between 200 and 399"
            ));
            continue;
        }
        endpoints.push(AuthSuccessEndpoint {
            path,
            methods,
            statuses,
        });
    }
    endpoints
}

fn compile_auth_paths(patterns: &[String], issues: &mut Vec<String>) -> RegexSet {
    if patterns.len() > MAX_PATTERNS_PER_RULE {
        issues.push(format!(
            "protection.behavior.auth.paths: too many patterns (max {MAX_PATTERNS_PER_RULE})"
        ));
    }

    let mut valid = Vec::new();
    for pattern in patterns.iter().take(MAX_PATTERNS_PER_RULE) {
        if pattern.len() > MAX_PATTERN_BYTES {
            issues.push(format!(
                "protection.behavior.auth.paths: pattern exceeds {MAX_PATTERN_BYTES} bytes"
            ));
            continue;
        }
        match RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
        {
            Ok(_) => valid.push(pattern.as_str()),
            Err(err) => issues.push(format!(
                "protection.behavior.auth.paths: invalid regex: {err}"
            )),
        }
    }

    match RegexSet::new(valid.iter().copied()) {
        Ok(set) => set,
        Err(err) => {
            issues.push(format!(
                "protection.behavior.auth.paths: invalid regex set: {err}"
            ));
            RegexSet::empty()
        }
    }
}

fn validate_protection(spec: &ProtectionSpec, issues: &mut Vec<String>) {
    if !spec.requests_per_second.is_finite() || spec.requests_per_second <= 0.0 {
        issues
            .push("protection.requests_per_second must be finite and greater than zero".to_owned());
    }
    if !spec.burst.is_finite() || spec.burst < 1.0 {
        issues.push("protection.burst must be finite and at least 1".to_owned());
    }
    if !spec.global_requests_per_second.is_finite() || spec.global_requests_per_second <= 0.0 {
        issues.push(
            "protection.global_requests_per_second must be finite and greater than zero".to_owned(),
        );
    }
    if spec.max_connections == 0 {
        issues.push("protection.max_connections must be greater than zero".to_owned());
    }
    if spec.max_connections_per_ip == 0 {
        issues.push("protection.max_connections_per_ip must be greater than zero".to_owned());
    }
    if spec.max_tracked_ips == 0 {
        issues.push("protection.max_tracked_ips must be greater than zero".to_owned());
    }
    if !(1..=128).contains(&spec.aggregate_ipv6_prefix) {
        issues.push("protection.aggregate_ipv6_prefix must be between 1 and 128".to_owned());
    }
    if spec.ban.violations == 0 {
        issues.push("protection.ban.violations must be greater than zero".to_owned());
    }
    if spec.ban.window.is_zero() {
        issues.push("protection.ban.window must be greater than zero".to_owned());
    }
    if spec.ban.duration.is_zero() {
        issues.push("protection.ban.duration must be greater than zero".to_owned());
    }
    if spec.ban.max_duration < spec.ban.duration {
        issues.push("protection.ban.max_duration must not be shorter than duration".to_owned());
    }
    if spec.ban.retry_after_min.is_zero() || spec.ban.retry_after_min > hours1() {
        issues.push(
            "protection.ban.retry_after_min must be greater than zero and at most 1h".to_owned(),
        );
    }
    if spec.ban.retry_after_max < spec.ban.retry_after_min || spec.ban.retry_after_max > hours1() {
        issues.push(
            "protection.ban.retry_after_max must be between retry_after_min and 1h".to_owned(),
        );
    }
    if spec.ban.probe_extension > minutes10() {
        issues.push("protection.ban.probe_extension must be at most 10m".to_owned());
    }
    if let Some(allowlist) = &spec.allowlist {
        for value in allowlist {
            if let Err(message) = parse_ip_net(value) {
                issues.push(format!("protection.allowlist: {message}"));
            }
        }
    }
}

fn validate_response(response: &ResponseSpec, context: &str, issues: &mut Vec<String>) {
    if !(200..=599).contains(&response.status) {
        issues.push(format!(
            "{context}: block and error responses must use a status from 200 to 599, got {}",
            response.status
        ));
    }
    if let Some(body) = &response.body
        && body.len() > MAX_RESPONSE_BODY_BYTES
    {
        issues.push(format!(
            "{context}: response body exceeds {MAX_RESPONSE_BODY_BYTES} bytes"
        ));
    }
}

fn compile_upstream(raw: &str, issues: &mut Vec<String>) -> Option<Upstream> {
    let uri = match Uri::from_str(raw) {
        Ok(uri) => uri,
        Err(err) => {
            issues.push(format!("invalid upstream URL `{raw}`: {err}"));
            return None;
        }
    };

    let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
    if scheme != "http" {
        issues.push(format!(
            "upstream `{raw}`: only http upstreams are supported (https is planned)"
        ));
        return None;
    }

    let Some(authority) = uri.authority() else {
        issues.push(format!("upstream `{raw}`: missing host"));
        return None;
    };

    if let Some(path_and_query) = uri.path_and_query()
        && path_and_query.path() != "/"
    {
        issues.push(format!("upstream `{raw}`: base path is not supported"));
        return None;
    }

    Some(Upstream {
        scheme,
        authority: authority.as_str().to_owned(),
    })
}

fn compile_matcher(
    spec: &MatchSpec,
    phase: Phase,
    action: Option<Action>,
    context: &str,
    issues: &mut Vec<String>,
) -> Matcher {
    let mut matcher = Matcher {
        allow_mode: action == Some(Action::Allow),
        ..Matcher::default()
    };
    let mut has_condition = false;

    if let Some(patterns) = &spec.path {
        has_condition = true;
        if patterns.is_empty() {
            issues.push(format!("{context}: `path` must not be empty"));
        }
        matcher.paths = compile_regexes(patterns, &format!("{context}: path"), issues);
        if action == Some(Action::Allow) {
            require_start_anchored(patterns, &format!("{context}: path"), issues);
        }
    }

    if let Some(values) = &spec.method {
        has_condition = true;
        if values.is_empty() {
            issues.push(format!("{context}: `method` must not be empty"));
        }
        let methods = compile_methods(values, &format!("{context}: method"), issues);
        if !methods.is_empty() {
            matcher.methods = Some(methods);
        }
    }

    if let Some(values) = &spec.source_ip {
        has_condition = true;
        if values.is_empty() {
            issues.push(format!("{context}: `source_ip` must not be empty"));
        }
        let networks = compile_networks(values, &format!("{context}: source_ip"), issues);
        if !networks.is_empty() {
            matcher.source_ips = Some(networks);
        }
    }

    if let Some(values) = &spec.country {
        has_condition = true;
        if values.is_empty() {
            issues.push(format!("{context}: `country` must not be empty"));
        }
        if action == Some(Action::Allow) {
            issues.push(format!(
                "{context}: `country` cannot be used with ALLOW; use `geoip.policy` or a BLOCK rule"
            ));
        }
        let countries = compile_countries(values, &format!("{context}: country"), issues);
        if !countries.is_empty() {
            matcher.countries = Some(countries);
        }
    }

    if let Some(map) = &spec.headers {
        has_condition = true;
        if map.is_empty() {
            issues.push(format!("{context}: `headers` must not be empty"));
        }
        matcher.headers =
            compile_header_matchers(map, context, action == Some(Action::Allow), issues);
    }

    if let Some(map) = &spec.cookies {
        has_condition = true;
        if map.is_empty() {
            issues.push(format!("{context}: `cookies` must not be empty"));
        }
        matcher.cookies =
            compile_cookie_matchers(map, context, action == Some(Action::Allow), issues);
    }

    if let Some(items) = &spec.status {
        has_condition = true;
        if phase != Phase::Response {
            issues.push(format!("{context}: `status` requires `phase: response`"));
        } else {
            matcher.statuses = compile_statuses(items, &format!("{context}: status"), issues);
        }
    }

    if let Some(map) = &spec.response_headers {
        has_condition = true;
        if phase != Phase::Response {
            issues.push(format!(
                "{context}: `response_headers` requires `phase: response`"
            ));
        } else {
            if map.is_empty() {
                issues.push(format!("{context}: `response_headers` must not be empty"));
            }
            matcher.response_headers = compile_header_matchers(
                map,
                &format!("{context}: response_headers"),
                action == Some(Action::Allow),
                issues,
            );
        }
    }

    match &spec.regex {
        Some(patterns) => {
            has_condition = true;
            if patterns.is_empty() {
                issues.push(format!("{context}: `regex` must not be empty"));
            }
            matcher.payload = compile_payload(
                patterns,
                spec.targets.as_deref(),
                phase,
                action,
                context,
                issues,
            );
        }
        None => {
            if spec.targets.is_some() {
                issues.push(format!("{context}: `in` requires `regex`"));
            }
        }
    }

    if !has_condition {
        issues.push(format!(
            "{context}: `match` must contain at least one condition"
        ));
    }

    matcher
}

fn compile_payload(
    patterns: &[String],
    targets: Option<&[String]>,
    phase: Phase,
    action: Option<Action>,
    context: &str,
    issues: &mut Vec<String>,
) -> Option<PayloadMatcher> {
    let mut target_flags = 0u8;

    match targets {
        Some(targets) => {
            if targets.is_empty() {
                issues.push(format!("{context}: `in` must not be empty"));
            }
            for target in targets {
                match target.as_str() {
                    "path" => target_flags |= TARGET_PATH,
                    "query" => target_flags |= TARGET_QUERY,
                    "body" => target_flags |= TARGET_BODY,
                    "cookies" => target_flags |= TARGET_COOKIES,
                    "headers" => target_flags |= TARGET_HEADERS,
                    "response_body" => {
                        if phase == Phase::Response {
                            target_flags |= TARGET_RESPONSE_BODY;
                        } else {
                            issues.push(format!(
                                "{context}: `in` target `response_body` requires `phase: response`"
                            ));
                        }
                    }
                    other => issues.push(format!("{context}: {UNKNOWN_TARGET_ISSUE} `{other}`")),
                }
            }
        }
        None if phase == Phase::Response => target_flags = TARGET_RESPONSE_BODY,
        None => target_flags = TARGET_QUERY | TARGET_BODY | TARGET_COOKIES,
    }

    let regexes = compile_regexes(patterns, &format!("{context}: regex"), issues);
    if action == Some(Action::Allow) {
        require_anchored(patterns, &format!("{context}: regex"), issues);
    }
    if target_flags == 0 || regexes.is_empty() {
        return None;
    }

    Some(PayloadMatcher {
        regexes,
        targets: target_flags,
    })
}

/// ALLOW rules disable the WAF, so every pattern an ALLOW rule relies on must
/// cover the whole subject (entire header or cookie value, entire query/body
/// string). A pattern that matches anywhere inside a larger, attacker
/// controlled part lets the marker shadow later rules once it is appended.
fn require_anchored(patterns: &[String], context: &str, issues: &mut Vec<String>) {
    for pattern in patterns {
        if !is_fully_anchored(pattern) {
            issues.push(format!(
                "{context}: an ALLOW pattern must match the whole subject so an appended marker cannot trigger it; anchor the pattern at both ends, for example `^...$`"
            ));
        }
    }
}

/// ALLOW path patterns must be start-anchored (`^...`) so an attacker cannot
/// satisfy the allowlist by embedding the marker inside a deeper path segment.
fn require_start_anchored(patterns: &[String], context: &str, issues: &mut Vec<String>) {
    for pattern in patterns {
        let ok = regex_syntax::Parser::new()
            .parse(pattern)
            .is_ok_and(|hir| anchored_start(&hir));
        if !ok {
            issues.push(format!(
                "{context}: an ALLOW path pattern must be anchored at the start (for example `^/health(?:/|$)`) so an embedded segment cannot trigger it"
            ));
        }
    }
}

/// A payload pattern is fully anchored when it can only match entire target
/// strings, leaving no position where an appended marker could satisfy it.
/// The regex is parsed so the check follows the engine's semantics instead of
/// the bytes written by the operator: a top-level `|` creates two anchors that
/// must each be checked, `\$` is a literal dollar sign rather than an anchor,
/// and `(?m)` turns `$` into an end-of-line assertion. Inline flags such as
/// `(?i)` are harmless, and a non-capturing group around anchored expressions
/// is accepted.
fn is_fully_anchored(pattern: &str) -> bool {
    regex_syntax::Parser::new()
        .parse(pattern)
        .is_ok_and(|hir| anchored_start(&hir) && anchored_end(&hir))
}

fn anchored_start(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Capture(capture) => anchored_start(&capture.sub),
        HirKind::Concat(parts) => parts.first().is_some_and(anchored_start),
        HirKind::Alternation(branches) => {
            !branches.is_empty() && branches.iter().all(anchored_start)
        }
        HirKind::Look(Look::Start) => true,
        _ => false,
    }
}

fn anchored_end(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Capture(capture) => anchored_end(&capture.sub),
        HirKind::Concat(parts) => parts.last().is_some_and(anchored_end),
        HirKind::Alternation(branches) => !branches.is_empty() && branches.iter().all(anchored_end),
        HirKind::Look(Look::End) => true,
        _ => false,
    }
}

fn compile_regexes<S: AsRef<str>>(
    patterns: &[S],
    context: &str,
    issues: &mut Vec<String>,
) -> Vec<Regex> {
    let mut regexes = Vec::new();

    if patterns.len() > MAX_PATTERNS_PER_RULE {
        issues.push(format!(
            "{context}: too many patterns (max {MAX_PATTERNS_PER_RULE})"
        ));
    }

    for pattern in patterns.iter().take(MAX_PATTERNS_PER_RULE) {
        let pattern = pattern.as_ref();
        if pattern.len() > MAX_PATTERN_BYTES {
            issues.push(format!(
                "{context}: pattern exceeds {MAX_PATTERN_BYTES} bytes"
            ));
            continue;
        }
        match RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
        {
            Ok(regex) => regexes.push(regex),
            Err(err) => issues.push(format!("{context}: invalid regex: {err}")),
        }
    }

    regexes
}

fn compile_countries(
    values: &[CountrySpec],
    context: &str,
    issues: &mut Vec<String>,
) -> Vec<CountryCode> {
    const MAX_COUNTRY_CODES: usize = 256;
    if values.len() > MAX_COUNTRY_CODES {
        issues.push(format!(
            "{context}: too many country codes (max {MAX_COUNTRY_CODES})"
        ));
    }
    let mut countries = Vec::new();
    for value in values.iter().take(MAX_COUNTRY_CODES) {
        match value {
            CountrySpec::Text(value) => match CountryCode::parse(value) {
                Some(country) => countries.push(country),
                None => issues.push(format!(
                    "{context}: invalid ISO 3166-1 alpha-2 country code `{value}`"
                )),
            },
            CountrySpec::Boolean(_) => issues.push(format!(
                "{context}: country codes must be quoted strings; a YAML boolean is not a country code (quote `NO` as \"NO\")"
            )),
        }
    }
    countries.sort_unstable();
    countries.dedup();
    countries
}

fn compile_methods(values: &[String], context: &str, issues: &mut Vec<String>) -> Vec<Method> {
    let mut methods = Vec::new();
    for value in values {
        match Method::from_bytes(value.as_bytes()) {
            Ok(method) => {
                if is_lowercase_standard_method(value) {
                    issues.push(format!(
                        "{context}: `{value}` is case-sensitive; write `{}`",
                        value.to_ascii_uppercase()
                    ));
                } else {
                    methods.push(method);
                }
            }
            Err(_) => issues.push(format!("{context}: invalid HTTP method `{value}`")),
        }
    }
    methods
}

/// HTTP methods are case-sensitive tokens, so `post` parses as a distinct
/// extension method that can never match a real `POST` request. Catch the
/// lowercase spelling of standard methods at load time instead of letting the
/// rule silently never fire.
fn is_lowercase_standard_method(value: &str) -> bool {
    const STANDARD: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
    ];
    let upper = value.to_ascii_uppercase();
    value != upper && STANDARD.contains(&upper.as_str())
}

fn compile_networks(values: &[String], context: &str, issues: &mut Vec<String>) -> Vec<IpNet> {
    let mut networks = Vec::new();
    for value in values {
        match parse_ip_net(value) {
            Ok(network) => networks.push(network),
            Err(message) => issues.push(format!("{context}: {message}")),
        }
    }
    networks
}

fn compile_statuses(
    items: &[StatusItem],
    context: &str,
    issues: &mut Vec<String>,
) -> Vec<StatusRange> {
    if items.is_empty() {
        issues.push(format!("{context}: `status` must not be empty"));
    }
    if items.len() > MAX_PATTERNS_PER_RULE {
        issues.push(format!(
            "{context}: too many status entries (max {MAX_PATTERNS_PER_RULE})"
        ));
    }

    let mut ranges = Vec::new();
    for item in items.iter().take(MAX_PATTERNS_PER_RULE) {
        match item {
            StatusItem::Code(code) => match status_code_range(*code) {
                Some(range) => ranges.push(range),
                None => issues.push(format!("{context}: invalid status code {code}")),
            },
            StatusItem::Text(text) => match parse_status_range(text) {
                Ok(range) => ranges.push(range),
                Err(message) => issues.push(format!("{context}: {message}")),
            },
        }
    }
    ranges
}

fn parse_status_range(text: &str) -> Result<StatusRange, String> {
    let trimmed = text.trim();

    if trimmed.len() == 3 {
        let bytes = trimmed.as_bytes();
        let is_class =
            (bytes[1] == b'x' || bytes[1] == b'X') && (bytes[2] == b'x' || bytes[2] == b'X');
        if is_class {
            if !(b'1'..=b'5').contains(&bytes[0]) {
                return Err(format!("invalid status class `{trimmed}`"));
            }
            let start = u16::from(bytes[0] - b'0') * 100;
            return Ok(StatusRange {
                start,
                end: start + 99,
            });
        }
    }

    if let Some((start, end)) = trimmed.split_once('-') {
        let start: u16 = start
            .trim()
            .parse()
            .map_err(|_| format!("invalid status range `{trimmed}`"))?;
        let end: u16 = end
            .trim()
            .parse()
            .map_err(|_| format!("invalid status range `{trimmed}`"))?;
        if !(100..=599).contains(&start) || !(100..=599).contains(&end) || start > end {
            return Err(format!("invalid status range `{trimmed}`"));
        }
        return Ok(StatusRange { start, end });
    }

    let code: u16 = trimmed
        .parse()
        .map_err(|_| format!("invalid status `{trimmed}`"))?;
    status_code_range(code).ok_or_else(|| format!("invalid status `{trimmed}`"))
}

fn status_code_range(code: u16) -> Option<StatusRange> {
    (100..=599).contains(&code).then_some(StatusRange {
        start: code,
        end: code,
    })
}

fn parse_ip_net(value: &str) -> Result<IpNet, String> {
    if let Ok(network) = value.parse::<IpNet>() {
        return Ok(network);
    }
    let address: IpAddr = value
        .parse()
        .map_err(|_| format!("invalid IP address or CIDR `{value}`"))?;
    Ok(IpNet::from(address))
}

fn compile_header_matchers(
    map: &BTreeMap<String, StringOrSeq>,
    context: &str,
    allow: bool,
    issues: &mut Vec<String>,
) -> Vec<(HeaderName, Vec<Regex>)> {
    let mut matchers = Vec::new();
    for (name, patterns) in map {
        if matches!(patterns, StringOrSeq::Many(values) if values.is_empty()) {
            issues.push(format!(
                "{context}: header `{name}` patterns must not be empty"
            ));
        }
        let Ok(header) = HeaderName::from_bytes(name.as_bytes()) else {
            issues.push(format!("{context}: invalid header name `{name}`"));
            continue;
        };
        let regexes = compile_regexes(
            &patterns.clone().into_vec(),
            &format!("{context}: header `{name}`"),
            issues,
        );
        if allow {
            require_anchored(
                &patterns.clone().into_vec(),
                &format!("{context}: header `{name}`"),
                issues,
            );
        }
        if !regexes.is_empty() {
            matchers.push((header, regexes));
        }
    }
    matchers
}

fn compile_cookie_matchers(
    map: &BTreeMap<String, StringOrSeq>,
    context: &str,
    allow: bool,
    issues: &mut Vec<String>,
) -> Vec<(String, Vec<Regex>)> {
    let mut matchers = Vec::new();
    for (name, patterns) in map {
        if matches!(patterns, StringOrSeq::Many(values) if values.is_empty()) {
            issues.push(format!(
                "{context}: cookie `{name}` patterns must not be empty"
            ));
        }
        if name.trim().is_empty() {
            issues.push(format!("{context}: cookie name must not be empty"));
            continue;
        }
        let regexes = compile_regexes(
            &patterns.clone().into_vec(),
            &format!("{context}: cookie `{name}`"),
            issues,
        );
        if allow {
            require_anchored(
                &patterns.clone().into_vec(),
                &format!("{context}: cookie `{name}`"),
                issues,
            );
        }
        if !regexes.is_empty() {
            matchers.push((name.clone(), regexes));
        }
    }
    matchers
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DurationValue {
    Seconds(u64),
    Text(String),
}

pub(crate) fn de_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    match DurationValue::deserialize(deserializer)? {
        DurationValue::Seconds(seconds) => {
            bounded_duration(Duration::from_secs(seconds)).map_err(DeError::custom)
        }
        DurationValue::Text(text) => parse_duration(&text).map_err(DeError::custom),
    }
}

pub(crate) fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("duration must not be empty".to_owned());
    }

    let (number, unit) = if let Some(value) = text.strip_suffix("ms") {
        (value, "ms")
    } else if let Some(value) = text.strip_suffix('s') {
        (value, "s")
    } else if let Some(value) = text.strip_suffix('m') {
        (value, "m")
    } else if let Some(value) = text.strip_suffix('h') {
        (value, "h")
    } else {
        (text, "s")
    };

    let value: u64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration `{text}`"))?;

    let duration = match unit {
        "ms" => Duration::from_millis(value),
        "s" => Duration::from_secs(value),
        "m" => Duration::from_secs(
            value
                .checked_mul(60)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
        ),
        "h" => Duration::from_secs(
            value
                .checked_mul(3600)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
        ),
        _ => unreachable!("unit is one of the known suffixes"),
    };
    bounded_duration(duration)
}

fn bounded_duration(duration: Duration) -> Result<Duration, String> {
    if duration > MAX_DURATION {
        return Err("duration must not exceed 365 days".to_owned());
    }
    Ok(duration)
}

fn de_allowed_hosts<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<StringOrSeq>::deserialize(deserializer)?;
    match value {
        Some(value) => Ok(Some(value.into_vec())),
        None => Err(D::Error::custom(
            "allowed_hosts must not be empty; omit the field to disable host checking",
        )),
    }
}

fn de_opt_string_or_seq<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<StringOrSeq>::deserialize(deserializer)?;
    Ok(value.map(StringOrSeq::into_vec))
}

fn de_opt_country_specs<'de, D>(deserializer: D) -> Result<Option<Vec<CountrySpec>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<CountrySpecs>::deserialize(deserializer)?;
    Ok(value.map(|items| match items {
        CountrySpecs::One(item) => vec![item],
        CountrySpecs::Many(items) => items,
    }))
}

fn de_opt_statuses<'de, D>(deserializer: D) -> Result<Option<Vec<StatusItem>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<StatusItems>::deserialize(deserializer)?;
    Ok(value.map(|items| match items {
        StatusItems::One(item) => vec![item],
        StatusItems::Many(items) => items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n";

    fn parse_with(base: &str, rest: &str) -> Result<CompiledConfig, Error> {
        parse(&format!("{base}{rest}"))
    }

    #[test]
    fn an_empty_managed_rule_file_is_rejected() {
        let dir = std::env::temp_dir().join(format!("kunato-empty-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let empty_rules = dir.join("rules.yaml");
        std::fs::write(&empty_rules, "").expect("empty rules file");
        let config_path = dir.join("kunato.yaml");
        std::fs::write(
            &config_path,
            format!("{BASE}rules_file: {}\n", empty_rules.display()),
        )
        .expect("config file");
        let error = load(&config_path).expect_err("an empty managed rule set must fail");
        assert!(error.to_string().contains("empty"), "{error}");

        let empty_overrides = dir.join("overrides.yaml");
        std::fs::write(&empty_overrides, "\n").expect("empty overrides file");
        let config_path = dir.join("kunato-overrides.yaml");
        std::fs::write(
            &config_path,
            format!("{BASE}overrides_file: {}\n", empty_overrides.display()),
        )
        .expect("config file");
        load(&config_path).expect("an empty overrides file is valid");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_minimal_config() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(config.categories.is_empty());
        assert_eq!(config.limits.max_body_bytes, 8 * 1024 * 1024);
        assert_eq!(config.limits.body_inspection, BodyInspection::Strict);
        assert_eq!(config.limits.upload_inspection, UploadInspection::Strict);
        assert_eq!(config.limits.saml.mode, SamlInspection::Strict);
        assert_eq!(config.limits.saml.max_decoded_bytes, 1024 * 1024);
        assert_eq!(config.limits.saml.multi_assertion, SamlFindingAction::Block);
        assert_eq!(config.limits.saml.unsigned, SamlFindingAction::Log);
        assert_eq!(config.timeouts.header_read, Duration::from_secs(10));
        assert_eq!(config.timeouts.connection_idle, Duration::from_secs(60));
        assert_eq!(config.timeouts.response_body, Duration::from_secs(300));
    }

    #[test]
    fn host_seeds_single_site_defaults() {
        let config = parse("host: example.com\n").expect("valid minimal config");
        assert_eq!(config.listen, "[::]:443".parse().unwrap());
        assert_eq!(config.upstream.authority(), "127.0.0.1:8080");
        let allowed = config.allowed_hosts.as_ref().expect("host allowlist");
        assert!(allowed.matches("example.com"));
        assert!(!allowed.matches("www.example.com"));
        assert!(config.protection.enabled);
        assert_eq!(
            config.protection.behavior.enumeration.action,
            BehaviorAction::Block
        );
        assert_eq!(
            config.protection.behavior.scraping.action,
            BehaviorAction::Log
        );
        assert!(config.console.enabled);
        assert_eq!(config.console.listen, "127.0.0.1:9091".parse().unwrap());
        assert!(config.console.edr.enabled);
        assert!(config.console.ip_info.rdap.enabled);
        assert!(config.rules_update.enabled);
        assert_eq!(
            config.rules_update.url.as_ref().map(ToString::to_string),
            Some(DEFAULT_RULES_URL.to_owned())
        );
        assert_eq!(
            config.rules_file.as_deref(),
            Some(Path::new(DEFAULT_RULES_FILE))
        );

        let acme = config
            .tls
            .as_ref()
            .and_then(|tls| tls.acme.as_ref())
            .expect("default ACME");
        assert_eq!(acme.domains, ["example.com"]);
        assert_eq!(acme.cache_dir, Path::new(DEFAULT_ACME_CACHE_DIR));

        assert!(config.decoys.enabled);
        assert_eq!(config.decoys.sites.len(), 1);
        let site = &config.decoys.sites[0];
        assert_eq!(site.name, "default");
        assert_eq!(site.origin, "https://example.com");
        assert_eq!(site.sink, "/_decoy/api/v1/storage/list");
        assert_eq!(
            config
                .decoys
                .default_site
                .map(|index| config.decoys.sites[index].name.as_str()),
            Some("default")
        );
        assert_eq!(
            config.decoys.on_reuse,
            crate::decoy::config::ReuseAction::Mirage
        );
        assert_eq!(config.decoys.token_ttl, Duration::from_secs(2 * 3600));
        assert_eq!(config.decoys.families.len(), 9);
        assert!(config.decoys.ladder);
        assert!(config.decoys.trail.enabled);
        assert!(config.decoys.phantom.enabled);
        assert!(config.decoys.coupling.enabled);
        assert!(config.decoys.steering.enabled);
        assert!(config.decoys.mcp.enabled);
        assert!(config.decoys.shadow.enabled);
    }

    #[test]
    fn port_443_requires_tls() {
        let error = parse("listen: 0.0.0.0:443\nupstream: http://127.0.0.1:8080\n")
            .expect_err("plaintext 443");
        assert!(error.to_string().contains("tls is required"), "{error}");
    }

    #[test]
    fn host_merges_extra_hosts_and_fills_remote_console_defaults() {
        let config = parse(
            "host: example.com
allowed_hosts: [www.example.com, 172.238.31.29]
console: { listen: 0.0.0.0:9091, allowed_clients: [127.0.0.1/32] }
",
        )
        .expect("valid config");
        let allowed = config.allowed_hosts.as_ref().expect("allowlist");
        assert!(allowed.matches("example.com"));
        assert!(allowed.matches("www.example.com"));
        assert!(allowed.matches("172.238.31.29"));
        assert!(config.console.auth.is_some());
        assert_eq!(
            config
                .console
                .tls
                .as_ref()
                .map(|tls| tls.cert_file.as_path()),
            Some(Path::new("/var/lib/kunato/acme/certs/cert.pem"))
        );
        assert!(
            config
                .console
                .allowed_hosts
                .as_ref()
                .expect("console hosts")
                .matches("example.com")
        );
    }

    #[test]
    fn disabling_the_console_disables_its_subfeatures() {
        let config =
            parse("listen: 127.0.0.1:8080\nconsole: { enabled: false }\n").expect("valid config");
        assert!(!config.console.enabled);
        assert!(!config.console.edr.enabled);
        assert!(!config.console.ip_info.rdap.enabled);
    }

    #[test]
    fn content_routes_exempt_only_matching_methods_and_path_forms() {
        let config = parse_with(
            BASE,
            "content_routes:
  - path: ^/admin/posts(?:/|$)
    methods: [POST, PUT]
",
        )
        .expect("valid config");

        let uri: Uri = "/admin/posts/waf-in-rust".parse().expect("uri");
        assert!(config.is_content_route(&Method::POST, &uri));
        assert!(!config.is_content_route(&Method::GET, &uri));

        // The normalized form leaves the content route, so the exemption must
        // not apply even though the raw path has the prefix.
        let uri: Uri = "/admin/posts/../public".parse().expect("uri");
        assert!(!config.is_content_route(&Method::POST, &uri));
    }

    #[test]
    fn content_routes_without_methods_apply_to_every_method() {
        let config =
            parse_with(BASE, "content_routes:\n  - path: ^/editor(/|$)\n").expect("valid config");
        let uri: Uri = "/editor/draft".parse().expect("uri");
        for method in [Method::GET, Method::POST, Method::DELETE] {
            assert!(config.is_content_route(&method, &uri));
        }
    }

    #[test]
    fn rejects_invalid_content_routes() {
        for (rest, expected) in [
            ("content_routes:\n  - path: '('\n", "invalid regex"),
            ("content_routes:\n  - path: /admin\n", "must be anchored"),
            (
                "content_routes:\n  - path: ^/admin\n    methods: [post]\n",
                "case-sensitive",
            ),
            ("content_routes:\n  - path: ''\n", "`path` is required"),
            (
                "content_routes:\n  - path: ^/admin\n    methods: []\n",
                "must not be empty",
            ),
        ] {
            let error = parse_with(BASE, rest).expect_err("must fail");
            assert!(
                error.to_string().contains(expected),
                "expected `{expected}` in {error}"
            );
        }
    }

    #[test]
    fn rejects_too_many_content_routes() {
        let routes: String = (0..=MAX_CONTENT_ROUTES)
            .map(|index| format!("  - path: ^/route{index}$\n"))
            .collect();
        let error = parse_with(BASE, &format!("content_routes:\n{routes}")).expect_err("must fail");
        assert!(error.to_string().contains("too many entries"));
    }

    #[test]
    fn parses_admin_access_functions_and_limits() {
        let config = parse_with(
            BASE,
            r"admin_access:
  enabled: true
  default: close
  presets: false
  functions:
    - name: wordpress-admin
      paths: ['^/wp-admin(?:/|$)']
    - name: plugin-install
      paths:
        - ^/wp-admin/plugin-install\.php$
        - ^/wp-admin/update\.php$
",
        )
        .expect("valid config");

        assert!(config.admin_access.enabled);
        assert_eq!(
            config.admin_access.default,
            crate::admin_access::AccessState::Close
        );
        assert_eq!(config.admin_access.default_ttl, Duration::from_secs(600));
        assert_eq!(config.admin_access.max_ttl, Duration::from_secs(3600));
        assert_eq!(config.admin_access.max_overrides, 64);
        assert_eq!(config.admin_access.functions.len(), 2);
        assert!(
            config
                .admin_access
                .function("plugin-install")
                .expect("function")
                .matches(&crate::request_view::path_forms(
                    "/wp-admin/plugin-install.php"
                ))
        );
        assert!(config.admin_access_warning().is_none());
    }

    #[test]
    fn parses_admin_access_ttls_and_overrides() {
        let config = parse_with(
            BASE,
            "admin_access:
  enabled: true
  presets: false
  default_ttl: 2m
  max_ttl: 30m
  max_overrides: 4
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
",
        )
        .expect("valid config");
        assert_eq!(config.admin_access.default_ttl, Duration::from_secs(120));
        assert_eq!(config.admin_access.max_ttl, Duration::from_secs(1800));
        assert_eq!(config.admin_access.max_overrides, 4);
    }

    #[test]
    fn admin_access_is_enabled_by_default_with_presets() {
        let config = parse(BASE).expect("valid config");
        assert!(config.admin_access.enabled);
        assert_eq!(
            config.admin_access.default,
            crate::admin_access::AccessState::Open
        );
        assert!(!config.admin_access.functions.is_empty());
        assert!(config.admin_access_warning().is_none());
    }

    #[test]
    fn admin_access_default_state_is_open_unless_configured() {
        let config = parse_with(BASE, "admin_access:\n  enabled: true\n").expect("valid config");
        assert_eq!(
            config.admin_access.default,
            crate::admin_access::AccessState::Open
        );

        let config = parse_with(
            BASE,
            "admin_access:\n  enabled: true\n  default: close\n  presets: false\n  functions:\n    - name: admin\n      paths: ['^/admin(?:/|$)']\n",
        )
        .expect("valid config");
        assert_eq!(
            config.admin_access.default,
            crate::admin_access::AccessState::Close
        );

        let error = parse_with(BASE, "admin_access:\n  enabled: true\n  default: maybe\n")
            .expect_err("invalid default state");
        assert!(error.to_string().contains("unknown variant"), "{error}");
    }

    #[test]
    fn admin_access_presets_apply_without_custom_functions() {
        let config = parse_with(BASE, "admin_access:\n  enabled: true\n").expect("valid config");
        assert!(config.admin_access.enabled);
        assert_eq!(
            config.admin_access.default,
            crate::admin_access::AccessState::Open
        );
        assert!(
            config.admin_access.functions.len() >= 10,
            "the built-in presets must be loaded"
        );
        for name in [
            "wordpress-admin",
            "rails-admin",
            "laravel-admin",
            "generic-admin",
            "phpmyadmin",
            "adminer",
            "tomcat-manager",
            "java-console",
            "solr-admin",
            "spring-actuator",
            "nextcloud-admin",
            "ghost-admin",
            "typo3-admin",
            "nodejs-admin",
            "headless-cms-admin",
        ] {
            assert!(
                config.admin_access.function(name).is_some(),
                "missing default `{name}`"
            );
        }

        let wordpress = config
            .admin_access
            .function("wordpress-admin")
            .expect("wordpress default");
        assert!(wordpress.matches(&crate::request_view::path_forms("/wp-admin/")));
        assert!(wordpress.matches(&crate::request_view::path_forms("/blog/wp-admin/post.php")));
        assert!(!wordpress.matches(&crate::request_view::path_forms("/wp-admin/admin-ajax.php")));
        assert!(!wordpress.matches(&crate::request_view::path_forms(
            "/wp-content/themes/blog/style.css"
        )));

        let spring = config
            .admin_access
            .function("spring-actuator")
            .expect("actuator default");
        assert!(spring.matches(&crate::request_view::path_forms("/actuator/env")));
        assert!(!spring.matches(&crate::request_view::path_forms(
            "/actuator/health/liveness"
        )));
    }

    #[test]
    fn admin_access_presets_can_be_replaced_by_name() {
        let config = parse_with(
            BASE,
            "admin_access:
  enabled: true
  functions:
    - name: generic-admin
      paths: ['^/my-admin(?:/|$)']
",
        )
        .expect("valid config");
        let admin = config
            .admin_access
            .function("generic-admin")
            .expect("overridden default");
        assert!(admin.matches(&crate::request_view::path_forms("/my-admin/users")));
        assert!(!admin.matches(&crate::request_view::path_forms("/admin")));
        assert!(
            config.admin_access.function("wordpress-admin").is_some(),
            "the other presets stay active"
        );
    }

    #[test]
    fn admin_access_exclusions_stay_public() {
        let config = parse_with(
            BASE,
            "admin_access:
  enabled: true
  presets: false
  functions:
    - name: custom
      paths: ['^/tools(?:/|$)']
      exclude: ['^/tools/public(?:/|$)']
",
        )
        .expect("valid config");
        let custom = config
            .admin_access
            .function("custom")
            .expect("custom function");
        assert!(custom.matches(&crate::request_view::path_forms("/tools/private")));
        assert!(!custom.matches(&crate::request_view::path_forms("/tools/public")));
    }

    #[test]
    fn rejects_invalid_admin_access_configuration() {
        for (rest, expected) in [
            (
                "admin_access:\n  enabled: true\n  presets: false\n".to_owned(),
                "requires at least one function",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: bad name\n      paths: ['^/admin']\n".to_owned(),
                "not a valid function name",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: admin\n      paths: []\n"
                    .to_owned(),
                "`paths` must not be empty",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: admin\n      paths: ['']\n"
                    .to_owned(),
                "path patterns must not be empty",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: admin\n      paths: ['(']\n"
                    .to_owned(),
                "invalid regex",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: admin\n      paths: ['^/admin']\n      exclude: ['']\n".to_owned(),
                "exclusion patterns must not be empty",
            ),
            (
                "admin_access:\n  enabled: true\n  functions:\n    - name: admin\n      paths: ['^/admin']\n      exclude: ['(']\n".to_owned(),
                "invalid regex",
            ),
            (
                "admin_access:\n  enabled: true\n  default_ttl: 0\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "default_ttl",
            ),
            (
                "admin_access:\n  enabled: true\n  default_ttl: 2h\n  max_ttl: 1h\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "default_ttl",
            ),
            (
                "admin_access:\n  enabled: true\n  max_ttl: 25h\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "max_ttl",
            ),
            (
                "admin_access:\n  enabled: true\n  max_ttl: 500ms\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "max_ttl",
            ),
            (
                "admin_access:\n  enabled: true\n  default_ttl: 500ms\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "default_ttl",
            ),
            (
                "admin_access:\n  enabled: true\n  max_overrides: 0\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "max_overrides",
            ),
            (
                "admin_access:\n  enabled: true\n  max_overrides: 1025\n  functions:\n    - name: admin\n      paths: ['^/admin']\n".to_owned(),
                "max_overrides",
            ),
            (
                "admin_access:\n  enabled: true\n  unknown: true\n".to_owned(),
                "unknown field",
            ),
        ] {
            let error = parse_with(BASE, &rest).expect_err("must fail");
            assert!(
                error.to_string().contains(expected),
                "expected `{expected}` in {error}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_admin_access_functions() {
        let error = parse_with(
            BASE,
            "admin_access:
  enabled: true
  presets: false
  functions:
    - name: admin
      paths: ['^/admin']
    - name: admin
      paths: ['^/other']
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("duplicate function name"));
    }

    #[test]
    fn rejects_too_many_effective_admin_access_functions() {
        let functions: String = (0..MAX_ADMIN_ACCESS_FUNCTIONS)
            .map(|index| format!("  - name: custom-{index}\n    paths: ['^/custom{index}$']\n"))
            .collect();
        let error = parse_with(
            BASE,
            &format!("admin_access:\n  enabled: true\n  functions:\n{functions}"),
        )
        .expect_err("presets plus the maximum number of custom functions is too many");
        assert!(
            error
                .to_string()
                .contains("too many functions after presets"),
            "{error}"
        );
    }

    #[test]
    fn admin_access_without_an_admin_listener_warns() {
        let config = parse_with(
            BASE,
            "admin: { enabled: false }
admin_access:
  enabled: true
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
",
        )
        .expect("valid config");
        let warning = config.admin_access_warning().expect("warning");
        assert!(warning.contains("admin listener is disabled"), "{warning}");
    }

    #[test]
    fn disabled_admin_access_ignores_functions() {
        let config = parse_with(
            BASE,
            "admin_access:
  enabled: false
  functions:
    - name: admin
      paths: ['^/admin(?:/|$)']
",
        )
        .expect("valid config");
        assert!(!config.admin_access.enabled);
        assert!(config.admin_access_warning().is_none());
    }

    #[test]
    fn client_ip_configuration_validates_trust_and_header_names() {
        let peer = "127.0.0.1:443".parse().expect("peer");
        let headers = HeaderMap::new();
        assert!(
            parse(BASE)
                .expect("default")
                .client_ip
                .resolve(peer, &headers)
                .is_ok()
        );
        for entry in ["127.0.0.1", "127.0.0.0/8", "::ffff:127.0.0.1/128"] {
            let config = parse_with(
                BASE,
                &format!("client_ip: {{ trusted_proxies: ['{entry}'] }}\n"),
            )
            .expect("config");
            assert!(config.client_ip.resolve(peer, &headers).is_err());
        }
        for value in [
            "client_ip: {}\n",
            "client_ip: { trusted_proxies: [] }\n",
            "client_ip: { trusted_proxies: [localhost] }\n",
            "client_ip: { trusted_proxies: ['127.0.0.1/33'] }\n",
            "client_ip: { trusted_proxies: [127.0.0.1], header: host }\n",
            "client_ip: { trusted_proxies: [127.0.0.1], unknown: true }\n",
        ] {
            assert!(parse_with(BASE, value).is_err(), "{value}");
        }
        let entries = vec!["127.0.0.1"; 65].join(", ");
        assert!(
            parse_with(
                BASE,
                &format!("client_ip: {{ trusted_proxies: [{entries}] }}\n")
            )
            .is_err()
        );
        for header in [
            "X-Forwarded-For",
            "X-Real-IP",
            "CF-Connecting-IP",
            "True-Client-IP",
        ] {
            let config = parse_with(
                BASE,
                &format!("client_ip: {{ trusted_proxies: [127.0.0.1], header: {header} }}\n"),
            )
            .expect("config");
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_bytes(header.as_bytes()).expect("name"),
                HeaderValue::from_static("203.0.113.7"),
            );
            assert_eq!(
                config
                    .client_ip
                    .resolve(peer, &headers)
                    .expect("client")
                    .client_ip,
                "203.0.113.7".parse::<IpAddr>().expect("IP")
            );
        }
    }

    #[test]
    fn parses_allowed_hosts() {
        let config = parse_with(
            BASE,
            "allowed_hosts:
  - example.com
  - '*.example.com'
  - 127.0.0.1
  - '[::1]'
  - 'example.com:8443'
categories: []
",
        )
        .expect("valid config");
        let allowed = config.allowed_hosts.expect("allowed hosts");
        assert!(allowed.matches("example.com"));
        assert!(allowed.matches("Example.COM."));
        assert!(allowed.matches("www.example.com"));
        assert!(!allowed.matches("example.com.evil"));
        assert!(allowed.matches("127.0.0.1:8080"));
        assert!(allowed.matches("[::1]"));
        assert!(allowed.matches("example.com:8443"));
        assert!(allowed.matches("example.com:443"));
    }

    #[test]
    fn allows_a_single_allowed_host_scalar() {
        let config = parse_with(BASE, "allowed_hosts: example.com\n").expect("valid config");
        let allowed = config.allowed_hosts.expect("allowed hosts");
        assert!(allowed.matches("example.com"));
    }

    #[test]
    fn rejects_a_null_allowed_hosts() {
        let error = parse_with(BASE, "allowed_hosts:\n").expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"));
        let error = parse_with(BASE, "allowed_hosts: null\n").expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"));
    }

    #[test]
    fn rejects_empty_and_invalid_allowed_hosts() {
        let error = parse_with(BASE, "allowed_hosts: []\n").expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"));

        let error = parse_with(BASE, "allowed_hosts: ['example.com:0']\n").expect_err("must fail");
        assert!(error.to_string().contains("allowed_hosts"));

        let error = parse_with(BASE, "allowed_hosts: ['foo bar']\n").expect_err("must fail");
        assert!(error.to_string().contains("allowed_hosts"));
    }

    #[test]
    fn warns_when_an_acme_domain_is_missing_from_allowed_hosts() {
        let config = parse_with(
            BASE,
            "allowed_hosts: [example.com]
tls: { acme: { enabled: true, domains: [example.com, www.example.com] } }
",
        )
        .expect("valid config");
        let warning = config.allowed_hosts_warning().expect("warning");
        assert!(warning.contains("www.example.com"));
        assert!(warning.contains("421"));
    }

    #[test]
    fn wildcard_allowed_hosts_cover_acme_domains() {
        let config = parse_with(
            BASE,
            "allowed_hosts: ['*.example.com', example.com]
tls: { acme: { enabled: true, domains: [example.com, www.example.com] } }
",
        )
        .expect("valid config");
        assert!(config.allowed_hosts_warning().is_none());
    }

    #[test]
    fn allowed_hosts_warning_is_absent_without_acme_or_a_list() {
        let config = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: [example.com] } }\n",
        )
        .expect("valid config");
        assert!(config.allowed_hosts_warning().is_none());

        let config = parse_with(BASE, "allowed_hosts: [example.com]\n").expect("valid config");
        assert!(config.allowed_hosts_warning().is_none());
    }

    #[test]
    fn parses_compact_rule_style() {
        let config = parse_with(
            BASE,
            "categories:
  - name: sql-injection
    action: BLOCK
    response: { status: 403, body: Forbidden }
    rules:
      - name: union-select
        match: { regex: '(?i)\\bunion\\b.{0,40}\\bselect\\b', in: [query, body] }
",
        )
        .expect("valid config");
        let category = &config.categories[0];
        assert_eq!(category.action, Some(Action::Block));
        assert_eq!(category.response.as_ref().map(|r| r.status), Some(403));
        assert_eq!(category.rules.len(), 1);
        assert!(category.rules[0].matcher.payload.is_some());
    }

    #[test]
    fn parses_and_normalizes_country_matchers() {
        let config = parse_with(
            BASE,
            "categories:
  - name: geo
    action: BLOCK
    rules:
      - name: country
        match: { country: [jp, \"NO\"] }
",
        )
        .expect("valid config");
        let countries = config.categories[0].rules[0]
            .matcher
            .countries
            .as_ref()
            .expect("countries");
        assert_eq!(
            countries,
            &[
                CountryCode::parse("JP").expect("JP"),
                CountryCode::parse("NO").expect("NO")
            ]
        );
    }

    #[test]
    fn rejects_invalid_or_empty_country_matchers() {
        for (value, expected) in [
            ("JPN", "invalid ISO 3166-1 alpha-2 country code"),
            ("1P", "invalid ISO 3166-1 alpha-2 country code"),
            ("''", "invalid ISO 3166-1 alpha-2 country code"),
        ] {
            let error = parse_with(
                BASE,
                &format!(
                    "categories:
  - name: geo
    action: BLOCK
    rules:
      - name: country
        match: {{ country: [{value}] }}
"
                ),
            )
            .expect_err("must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }

        let error = parse_with(
            BASE,
            "categories:
  - name: geo
    action: BLOCK
    rules:
      - name: country
        match: { country: [] }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("`country` must not be empty"));
    }

    #[test]
    fn rejects_unquoted_boolean_country_values() {
        for value in ["NO", "no", "false"] {
            let error = parse_with(
                BASE,
                &format!(
                    "categories:
  - name: geo
    action: BLOCK
    rules:
      - name: country
        match: {{ country: [{value}] }}
"
                ),
            )
            .expect_err("boolean country value must fail");
            assert!(
                error.to_string().contains("YAML boolean"),
                "expected a boolean diagnostic for {value}, got {error}"
            );
        }

        let error = parse_with(
            BASE,
            "categories:
  - name: geo
    action: BLOCK
    rules:
      - name: country
        match: { country: NO }
",
        )
        .expect_err("scalar boolean country value must fail");
        assert!(
            error.to_string().contains("YAML boolean"),
            "expected a boolean diagnostic, got {error}"
        );
    }

    #[test]
    fn geoip_external_database_falls_back_or_fails_strictly() {
        let base = parse_with(BASE, "categories: []\n").expect("embedded database");
        assert_eq!(
            base.geoip.info().source,
            crate::geoip::GeoIpSource::Embedded
        );

        let fallback = parse_with(
            BASE,
            "geoip: { database: /nonexistent/dbip.mmdb }\ncategories: []\n",
        )
        .expect("fallback to embedded");
        assert_eq!(
            fallback.geoip.info().source,
            crate::geoip::GeoIpSource::Embedded
        );

        let error = parse_with(
            BASE,
            "geoip: { database: /nonexistent/dbip.mmdb, strict: true }\ncategories: []\n",
        )
        .expect_err("strict failure");
        assert!(error.to_string().contains("geoip.database"), "{error}");
    }

    #[test]
    fn parses_country_policy_modes() {
        let config = parse_with(
            BASE,
            "geoip:
  policy:
    only: [JP]
    unknown: block
    action: log
    exempt: [127.0.0.1/32, '::1/128']
",
        )
        .expect("allowlist policy");
        assert!(config.country_policy.is_some());

        let config = parse_with(
            BASE,
            "geoip:
  policy:
    block: [KP, RU]
",
        )
        .expect("blocklist policy");
        assert!(config.country_policy.is_some());
    }

    #[test]
    fn rejects_invalid_country_policies() {
        for (rest, expected) in [
            (
                "geoip: { policy: { only: [JP], block: [US] } }\n",
                "exactly one of `only` or `block`",
            ),
            (
                "geoip: { policy: {} }\n",
                "exactly one of `only` or `block`",
            ),
            (
                "geoip: { policy: { only: [] } }\n",
                "geoip.policy.only must not be empty",
            ),
            (
                "geoip: { policy: { only: [JP], unknown: maybe } }\n",
                "unknown variant",
            ),
            (
                "geoip: { policy: { only: [JP], exempt: [not-a-network] } }\n",
                "invalid IP address",
            ),
            ("geoip: { policy: { only: [NO] } }\n", "YAML boolean"),
        ] {
            let error = parse_with(BASE, rest).expect_err("must fail");
            assert!(
                error.to_string().contains(expected),
                "expected `{expected}` in {error}"
            );
        }
    }

    #[test]
    fn country_cannot_be_used_with_allow() {
        let error = parse_with(
            BASE,
            "categories:
  - name: geo
    action: ALLOW
    rules:
      - name: japan
        match: { country: [JP] }
",
        )
        .expect_err("country ALLOW must fail");
        assert!(
            error.to_string().contains("cannot be used with ALLOW"),
            "{error}"
        );
    }

    #[test]
    fn enforcement_mode_defaults_to_blocking() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.mode(), EnforcementMode::Blocking);
        assert!(config.detection_warning().is_none());
    }

    #[test]
    fn enforcement_mode_accepts_detection() {
        let config = parse_with(BASE, "mode: detection\ncategories: []\n").expect("valid config");
        assert_eq!(config.mode(), EnforcementMode::Detection);
        assert!(config.protection.mode.is_detection());
        let warning = config.detection_warning().expect("detection warning");
        assert!(warning.contains("not enforced"), "{warning}");
    }

    #[test]
    fn rejects_an_unknown_enforcement_mode() {
        let error = parse_with(BASE, "mode: monitor\ncategories: []\n").expect_err("must fail");
        assert!(matches!(error, Error::ConfigParse(_)));
    }

    #[test]
    fn rejects_unknown_fields() {
        let error = parse_with(BASE, "categories: []\nbogus: true\n").expect_err("must fail");
        assert!(matches!(error, Error::ConfigParse(_)));
    }

    #[test]
    fn rejects_rule_without_effective_action() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    rules:
      - name: rule
        match: { path: / }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("no effective action"));
    }

    #[test]
    fn rule_action_overrides_category_default() {
        let config = parse_with(
            BASE,
            "categories:
  - name: scanners
    action: LOG
    rules:
      - name: block-sensitive
        action: BLOCK
        match: { path: /admin }
",
        )
        .expect("valid config");
        assert_eq!(config.categories[0].rules[0].action, Some(Action::Block));
    }

    #[test]
    fn rejects_invalid_regex() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: { path: '(' }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("invalid regex"));
    }

    #[test]
    fn rejects_invalid_cidr() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: { source_ip: not-an-ip }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("invalid IP address"));
    }

    #[test]
    fn rejects_empty_match() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: {}
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("at least one condition"));
    }

    #[test]
    fn rule_limits_are_compiled() {
        let config = parse_with(
            BASE,
            "categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: login
        limit: { requests: 5, window: 30s }
        match: { path: ^/login }
",
        )
        .expect("valid config");
        let rule = &config.categories[0].rules[0];
        let limit = rule.limit.expect("compiled limit");
        assert_eq!(limit.requests, 5);
        assert_eq!(limit.window, Duration::from_secs(30));
        assert_eq!(
            *rule.limit_key,
            ("brute-force".to_owned(), "login".to_owned())
        );
    }

    #[test]
    fn rule_limit_keys_are_stable_across_reloads() {
        let yaml = "categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: login
        limit: { requests: 5 }
        match: { path: ^/login }
";
        let first = parse_with(BASE, yaml).expect("valid config");
        let second = parse_with(BASE, yaml).expect("valid config");
        assert_eq!(
            first.categories[0].rules[0].limit_key,
            second.categories[0].rules[0].limit_key
        );
    }

    #[test]
    fn rejects_invalid_rule_limits() {
        let error = parse_with(
            BASE,
            "categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: login
        limit: { requests: 0 }
        match: { path: ^/login }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("limit.requests"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: login
        limit: { requests: 5, window: 0s }
        match: { path: ^/login }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("limit.window"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: responses
    phase: response
    action: BLOCK
    rules:
      - name: leak
        limit: { requests: 5 }
        match: { regex: secret }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("request-phase"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: brute-force
    action: ALLOW
    rules:
      - name: login
        limit: { requests: 5 }
        match: { path: ^/login }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("ALLOW"), "{error}");
    }

    #[test]
    fn threshold_categories_are_compiled() {
        let config = parse_with(
            BASE,
            "categories:
  - name: anomaly
    action: BLOCK
    threshold: 2
    rules:
      - name: one
        match: { path: /a }
      - name: two
        match: { path: /b }
",
        )
        .expect("valid config");
        assert_eq!(config.categories[0].threshold, Some(2));
    }

    #[test]
    fn rejects_invalid_threshold_configurations() {
        let error = parse_with(
            BASE,
            "categories:
  - name: anomaly
    action: BLOCK
    threshold: 0
    rules:
      - name: one
        match: { path: /a }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("threshold"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: anomaly
    threshold: 2
    rules:
      - name: one
        match: { path: /a }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("requires `action`"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: anomaly
    action: ALLOW
    threshold: 2
    rules:
      - name: one
        match: { path: /a }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("ALLOW"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: anomaly
    action: BLOCK
    threshold: 2
    rules:
      - name: one
        action: LOG
        match: { path: /a }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("cannot set `action`"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: anomaly
    action: BLOCK
    threshold: 2
    rules:
      - name: one
        limit: { requests: 5 }
        match: { path: /a }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("cannot set `limit`"), "{error}");
    }

    #[test]
    fn rejects_duplicate_rule_names() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: same
        match: { path: /a }
      - name: same
        match: { path: /b }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("duplicate rule name"));
    }

    #[test]
    fn accepts_scalar_or_list_shorthand() {
        let config = parse_with(
            BASE,
            "categories:
  - name: methods
    action: LOG
    rules:
      - name: scalar
        match: { method: GET }
      - name: list
        match: { method: [GET, POST] }
      - name: ip-scalar
        match: { source_ip: 203.0.113.10 }
",
        )
        .expect("valid config");
        let methods = config.categories[0].rules[0]
            .matcher
            .methods
            .as_ref()
            .expect("methods");
        assert_eq!(methods.as_slice(), [Method::GET]);
    }

    #[test]
    fn skips_disabled_rules_and_categories() {
        let config = parse_with(
            BASE,
            "categories:
  - name: disabled-category
    enabled: false
    action: BLOCK
    rules:
      - name: rule
        match: { path: / }
  - name: live
    action: LOG
    rules:
      - name: disabled-rule
        enabled: false
        match: { path: /a }
",
        )
        .expect("valid config");
        assert_eq!(config.categories.len(), 1);
        assert!(config.categories[0].rules.is_empty());
    }

    #[test]
    fn parses_duration_units() {
        let config = parse_with(BASE, "timeouts: { header_read: 1500ms, body_read: 2m }\n")
            .expect("valid config");
        assert_eq!(config.timeouts.header_read, Duration::from_millis(1500));
        assert_eq!(config.timeouts.body_read, Duration::from_secs(120));
    }

    #[test]
    fn rejects_invalid_duration() {
        let error = parse_with(BASE, "timeouts: { header_read: soon }\n").expect_err("must fail");
        assert!(matches!(error, Error::ConfigParse(_)));
    }

    #[test]
    fn rejects_zero_limits() {
        let error = parse_with(BASE, "limits: { max_body_bytes: 0 }\n").expect_err("must fail");
        assert!(error.to_string().contains("max_body_bytes"));
    }

    #[test]
    fn rejects_limits_above_the_hard_caps() {
        for (name, value) in [
            ("max_path_bytes", MAX_PATH_BYTES_LIMIT + 1),
            ("max_header_bytes", MAX_HEADER_BYTES_LIMIT + 1),
            ("max_headers", MAX_HEADERS_LIMIT + 1),
            ("max_body_bytes", MAX_BODY_BYTES_LIMIT + 1),
            ("max_response_body_bytes", MAX_BODY_BYTES_LIMIT + 1),
        ] {
            let error = parse_with(BASE, &format!("limits: {{ {name}: {value} }}\n"))
                .expect_err("limit above the hard cap must fail");
            assert!(error.to_string().contains(name), "{error}");
        }
    }

    #[test]
    fn rejects_zero_shutdown_grace_and_connection_idle() {
        for name in ["shutdown_grace", "connection_idle"] {
            let error =
                parse_with(BASE, &format!("timeouts: {{ {name}: 0s }}\n")).expect_err("must fail");
            assert!(error.to_string().contains(name), "{error}");
        }
    }

    #[test]
    fn parses_and_validates_max_concurrent_streams() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.limits.max_concurrent_streams, 100);

        let config =
            parse_with(BASE, "limits: { max_concurrent_streams: 32 }\n").expect("valid config");
        assert_eq!(config.limits.max_concurrent_streams, 32);

        for value in [0, 1001] {
            let error = parse_with(
                BASE,
                &format!("limits: {{ max_concurrent_streams: {value} }}\n"),
            )
            .expect_err("must fail");
            assert!(
                error.to_string().contains("max_concurrent_streams"),
                "{error}"
            );
        }
    }

    #[test]
    fn parses_and_validates_json_key_limit() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.limits.json.max_keys, 1024);

        let config =
            parse_with(BASE, "limits:\n  json:\n    max_keys: 100\n").expect("valid config");
        assert_eq!(config.limits.json.max_keys, 100);

        let config = parse_with(BASE, "limits:\n  json:\n    max_keys: 0\n").expect("valid config");
        assert_eq!(config.limits.json.max_keys, 0);

        let error = parse_with(
            BASE,
            &format!(
                "limits:\n  json:\n    max_keys: {}\n",
                MAX_JSON_KEYS_LIMIT + 1
            ),
        )
        .expect_err("must fail");
        assert!(
            error.to_string().contains("limits.json.max_keys"),
            "{error}"
        );
    }

    #[test]
    fn rejects_lowercase_standard_methods() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: { method: post, path: / }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("POST"), "{error}");
    }

    #[test]
    fn rejects_informational_response_status() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    response: { status: 101 }
    rules:
      - name: rule
        match: { path: / }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("200 to 599"), "{error}");
    }

    #[test]
    fn parses_protection_block() {
        let config = parse_with(
            BASE,
            "protection:
  enabled: true
  allowlist: [10.0.0.0/8, 192.168.0.0/16]
  requests_per_second: 5
  burst: 10
  ban: { violations: 3, window: 20s, duration: 2m, max_duration: 30m }
",
        )
        .expect("valid config");
        assert!(config.protection.enabled);
        assert_eq!(config.protection.allowlist.len(), 2);
        assert_eq!(config.protection.requests_per_second, 5.0);
        assert_eq!(config.protection.burst, 10.0);
        assert_eq!(config.protection.aggregate_ipv6_prefix, 64);
        assert_eq!(config.protection.ban.violations, 3);
        assert_eq!(config.protection.ban.window, Duration::from_secs(20));
        assert_eq!(config.protection.ban.duration, Duration::from_secs(120));
        assert_eq!(
            config.protection.ban.max_duration,
            Duration::from_secs(1800)
        );
    }

    #[test]
    fn behavior_defaults_are_protective_and_log_scraping() {
        let config = parse_with(BASE, "").expect("valid config");
        let behavior = &config.protection.behavior;
        assert!(behavior.enabled);
        assert_eq!(behavior.window, Duration::from_secs(60));
        assert_eq!(behavior.min_requests, 30);
        assert!(behavior.enumeration.enabled);
        assert_eq!(behavior.enumeration.action, BehaviorAction::Block);
        assert_eq!(behavior.enumeration.not_found_ratio, 0.5);
        assert_eq!(behavior.enumeration.distinct_paths, 40);
        assert!(behavior.enumeration.detect_spa_soft_404);
        assert!(behavior.enumeration.count_server_errors);
        assert!(behavior.auth.enabled);
        assert_eq!(behavior.auth.action, BehaviorAction::Block);
        assert_eq!(behavior.auth.min_failures, 20);
        assert!(behavior.auth.paths.is_match("/login"));
        assert!(behavior.auth.paths.is_match("/j_security_check"));
        assert!(behavior.auth.paths.is_match("/api/v1/token"));
        assert!(!behavior.auth.paths.is_match("/api/v1/users"));
        assert!(behavior.global_auth.enabled);
        assert_eq!(behavior.global_auth.window, Duration::from_secs(60));
        assert_eq!(behavior.global_auth.min_failures, 100);
        assert_eq!(behavior.global_auth.action, BehaviorAction::Block);
        assert_eq!(behavior.global_auth.ban, Duration::from_secs(60));
        assert!(behavior.scraping.enabled);
        assert_eq!(behavior.scraping.action, BehaviorAction::Log);
        assert_eq!(behavior.scraping.min_requests, 40);
        assert_eq!(behavior.scraping.distinct_paths, 40);
        assert!(behavior.sequence.enabled);
        assert_eq!(behavior.sequence.action, BehaviorAction::Block);
        assert_eq!(behavior.sequence.short_window, Duration::from_secs(600));
        assert_eq!(
            behavior.sequence.long_window,
            Duration::from_secs(24 * 3600)
        );
        assert_eq!(behavior.sequence.half_life, Duration::from_secs(6 * 3600));
        assert_eq!(behavior.sequence.threshold, 12.0);
        assert_eq!(behavior.sequence.min_windows, 2);
        assert_eq!(behavior.sequence.min_dimensions, 2);
        assert_eq!(behavior.sequence.ban, Duration::from_secs(300));
    }

    #[test]
    fn parses_behavior_block() {
        let config = parse_with(
            BASE,
            "protection:
  behavior:
    enabled: false
    window: 30s
    min_requests: 5
    enumeration: { enabled: false, action: BLOCK, not_found_ratio: 0.25, distinct_paths: 10, count_server_errors: false }
    auth: { enabled: true, action: BLOCK, min_failures: 3, paths: ['^/custom$'] }
    global_auth: { enabled: false, window: 10s, min_failures: 50, action: BLOCK, ban: 5s }
    scraping: { enabled: false }
",
        )
        .expect("valid config");
        let behavior = &config.protection.behavior;
        assert!(!behavior.enabled);
        assert_eq!(behavior.window, Duration::from_secs(30));
        assert_eq!(behavior.min_requests, 5);
        assert!(!behavior.enumeration.enabled);
        assert_eq!(behavior.enumeration.action, BehaviorAction::Block);
        assert_eq!(behavior.enumeration.not_found_ratio, 0.25);
        assert_eq!(behavior.enumeration.distinct_paths, 10);
        assert!(!behavior.enumeration.count_server_errors);
        assert!(behavior.auth.enabled);
        assert_eq!(behavior.auth.action, BehaviorAction::Block);
        assert_eq!(behavior.auth.min_failures, 3);
        assert!(behavior.auth.paths.is_match("/custom"));
        assert!(!behavior.auth.paths.is_match("/login"));
        assert!(!behavior.global_auth.enabled);
        assert_eq!(behavior.global_auth.window, Duration::from_secs(10));
        assert_eq!(behavior.global_auth.min_failures, 50);
        assert_eq!(behavior.global_auth.action, BehaviorAction::Block);
        assert_eq!(behavior.global_auth.ban, Duration::from_secs(5));
        assert!(!behavior.scraping.enabled);
    }

    #[test]
    fn partial_behavior_blocks_keep_block_actions_and_scraping_log() {
        let config = parse_with(
            BASE,
            "protection:
  behavior:
    enumeration: { distinct_paths: 10 }
    auth: { min_failures: 5 }
    global_auth: { min_failures: 10 }
    sequence: { threshold: 7 }
    scraping: { min_requests: 5 }
",
        )
        .expect("valid config");
        let behavior = &config.protection.behavior;
        assert_eq!(behavior.enumeration.action, BehaviorAction::Block);
        assert_eq!(behavior.auth.action, BehaviorAction::Block);
        assert_eq!(behavior.global_auth.action, BehaviorAction::Block);
        assert_eq!(behavior.sequence.action, BehaviorAction::Block);
        assert!(behavior.scraping.enabled);
        assert_eq!(behavior.scraping.action, BehaviorAction::Log);
    }

    #[test]
    fn parses_scraping_behavior() {
        let config = parse_with(
            BASE,
            "protection:\n  behavior:\n    scraping: { enabled: true, action: BLOCK, min_requests: 3, distinct_paths: 4 }\n",
        )
        .expect("valid config");
        let scraping = config.protection.behavior.scraping;
        assert!(scraping.enabled);
        assert_eq!(scraping.action, BehaviorAction::Block);
        assert_eq!(scraping.min_requests, 3);
        assert_eq!(scraping.distinct_paths, 4);
    }

    #[test]
    fn parses_session_behavior() {
        let config = parse_with(
            BASE,
            "protection:
  behavior:
    session:
      enabled: true
      cookies: [session, _session_id]
      baseline_min_observations: 3
      baseline_ttl: 168h
      max_tracked: 123
",
        )
        .expect("valid config");
        let session = &config.protection.behavior.session;
        assert!(session.enabled);
        assert_eq!(session.cookies, ["session", "_session_id"]);
        assert_eq!(session.baseline_min_observations, 3);
        assert_eq!(session.baseline_ttl, Duration::from_secs(7 * 24 * 60 * 60));
        assert_eq!(session.max_tracked, 123);
    }

    #[test]
    fn session_behavior_is_enabled_by_default() {
        let config = parse_with(BASE, "protection: { behavior: { enabled: true } }\n")
            .expect("valid config");
        assert!(config.protection.behavior.session.enabled);
        assert_eq!(
            config.protection.behavior.session.cookies,
            [
                "session",
                "_session_id",
                "JSESSIONID",
                "PHPSESSID",
                "connect.sid",
                "token",
                "__session",
                "nuxt-session",
                "next-auth.session-token",
                "__Secure-next-auth.session-token",
                "authjs.session-token",
                "__Secure-authjs.session-token",
                "better-auth.session_token",
            ]
        );
    }

    #[test]
    fn parses_sequence_behavior() {
        let config = parse_with(
            BASE,
            "protection:
  behavior:
    sequence: { enabled: true, action: BLOCK, short_window: 2m, long_window: 2h, half_life: 30m, threshold: 7, min_windows: 3, min_dimensions: 1, ban: 90s }
",
        )
        .expect("valid config");
        let sequence = config.protection.behavior.sequence;
        assert!(sequence.enabled);
        assert_eq!(sequence.action, BehaviorAction::Block);
        assert_eq!(sequence.short_window, Duration::from_secs(120));
        assert_eq!(sequence.long_window, Duration::from_secs(7200));
        assert_eq!(sequence.half_life, Duration::from_secs(1800));
        assert_eq!(sequence.threshold, 7.0);
        assert_eq!(sequence.min_windows, 3);
        assert_eq!(sequence.min_dimensions, 1);
        assert_eq!(sequence.ban, Duration::from_secs(90));
    }

    #[test]
    fn empty_auth_paths_match_nothing() {
        let config = parse_with(BASE, "protection:\n  behavior:\n    auth: { paths: [] }\n")
            .expect("valid config");
        assert!(!config.protection.behavior.auth.paths.is_match("/login"));
    }

    #[test]
    fn parses_authentication_success_outcomes() {
        let config = parse_with(
            BASE,
            "protection:
  behavior:
    auth:
      success:
        - path: '(?i)^/login$'
          statuses: [303, 302]
        - path: '^/api/v1/auth/token$'
          methods: [POST, PUT]
          statuses: [200]
",
        )
        .expect("valid config");
        let success = &config.protection.behavior.auth.success;
        assert_eq!(success.len(), 2);
        assert_eq!(success[0].methods, ["POST"]);
        assert_eq!(success[0].statuses, [302, 303]);
        assert!(success[0].path.is_match("/login"));
        assert_eq!(success[1].methods, ["POST", "PUT"]);
        assert_eq!(success[1].statuses, [200]);
    }

    #[test]
    fn rejects_invalid_authentication_success_outcomes() {
        for (yaml, expected) in [
            ("success: [{ path: '(', statuses: [200] }]", "invalid regex"),
            (
                "success: [{ path: '^/login$', methods: [get], statuses: [200] }]",
                "uppercase HTTP method",
            ),
            (
                "success: [{ path: '^/login$', methods: [], statuses: [200] }]",
                "methods must contain",
            ),
            (
                "success: [{ path: '^/login$', statuses: [] }]",
                "statuses must contain",
            ),
            (
                "success: [{ path: '^/login$', statuses: [401] }]",
                "not a success status",
            ),
            (
                "success: [{ path: '^/login$', statuses: [200, 404] }]",
                "not a success status",
            ),
        ] {
            let yaml = format!("protection:\n  behavior:\n    auth:\n      {yaml}\n");
            let error = parse_with(BASE, &yaml).expect_err("invalid success config");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn authentication_success_requires_failure_observation() {
        let error = parse_with(
            BASE,
            "protection:
  behavior:
    auth: { enabled: false, success: [{ path: '^/login$', statuses: [200] }] }
    global_auth: { enabled: false }
",
        )
        .expect_err("success without failure observation must fail");
        assert!(
            error.to_string().contains("requires auth.enabled"),
            "{error}"
        );
    }

    #[test]
    fn rejects_invalid_behavior_values() {
        for (yaml, expected) in [
            (
                "protection: { behavior: { window: 0s } }\n",
                "behavior.window",
            ),
            (
                "protection: { behavior: { window: 2h } }\n",
                "behavior.window",
            ),
            (
                "protection: { behavior: { min_requests: 0 } }\n",
                "behavior.min_requests",
            ),
            (
                "protection: { behavior: { enumeration: { not_found_ratio: 1.5 } } }\n",
                "not_found_ratio",
            ),
            (
                "protection: { behavior: { enumeration: { distinct_paths: 0 } } }\n",
                "distinct_paths",
            ),
            (
                "protection: { behavior: { enumeration: { distinct_paths: 257 } } }\n",
                "distinct_paths",
            ),
            (
                "protection: { behavior: { auth: { min_failures: 0 } } }\n",
                "auth.min_failures",
            ),
            (
                "protection: { behavior: { global_auth: { window: 0s } } }\n",
                "global_auth.window",
            ),
            (
                "protection: { behavior: { global_auth: { min_failures: 0 } } }\n",
                "global_auth.min_failures",
            ),
            (
                "protection: { behavior: { global_auth: { ban: 0s } } }\n",
                "global_auth.ban",
            ),
            (
                "protection: { behavior: { scraping: { min_requests: 0 } } }\n",
                "scraping.min_requests",
            ),
            (
                "protection: { behavior: { scraping: { distinct_paths: 0 } } }\n",
                "scraping.distinct_paths",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: [] } } }\n",
                "session.cookies",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: ['bad name'] } } }\n",
                "session.cookies",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: [session], baseline_min_observations: 0 } } }\n",
                "session.baseline_min_observations",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: [session], baseline_ttl: 0s } } }\n",
                "session.baseline_ttl",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: [session], baseline_ttl: 744h } } }\n",
                "session.baseline_ttl",
            ),
            (
                "protection: { behavior: { session: { enabled: true, cookies: [session], max_tracked: 0 } } }\n",
                "session.max_tracked",
            ),
            (
                "protection: { behavior: { sequence: { short_window: 0s } } }\n",
                "sequence.short_window",
            ),
            (
                "protection: { behavior: { sequence: { short_window: 2h, long_window: 1h } } }\n",
                "sequence.short_window",
            ),
            (
                "protection: { behavior: { sequence: { long_window: 169h } } }\n",
                "sequence.long_window",
            ),
            (
                "protection: { behavior: { sequence: { half_life: 0s } } }\n",
                "sequence.half_life",
            ),
            (
                "protection: { behavior: { sequence: { threshold: 0 } } }\n",
                "sequence.threshold",
            ),
            (
                "protection: { behavior: { sequence: { min_windows: 0 } } }\n",
                "sequence.min_windows",
            ),
            (
                "protection: { behavior: { sequence: { min_dimensions: 0 } } }\n",
                "sequence.min_dimensions",
            ),
            (
                "protection: { behavior: { sequence: { ban: 0s } } }\n",
                "sequence.ban",
            ),
            (
                "protection: { behavior: { auth: { paths: ['('] } } }\n",
                "invalid regex",
            ),
        ] {
            let error = parse_with(BASE, yaml).expect_err("must fail");
            assert!(
                error.to_string().contains(expected),
                "{yaml}: {error} (expected {expected})"
            );
        }
    }

    #[test]
    fn rejects_unknown_behavior_fields_and_actions() {
        let error = parse_with(BASE, "protection: { behavior: { unknown: true } }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("unknown"), "{error}");

        let error = parse_with(
            BASE,
            "protection: { behavior: { enumeration: { action: DROP } } }\n",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("unknown"), "{error}");
    }

    #[test]
    fn parses_admin_block() {
        let config = parse_with(BASE, "admin: { listen: 127.0.0.1:8000 }\n").expect("valid config");
        assert!(config.admin.enabled);
        assert_eq!(config.admin.listen.port(), 8000);
    }

    #[test]
    fn rejects_non_loopback_admin_listener() {
        let error = parse_with(BASE, "admin: { listen: 0.0.0.0:9090 }\n").expect_err("must fail");
        assert!(error.to_string().contains("loopback"));
    }

    #[test]
    fn parses_tls_block() {
        let config = parse_with(
            BASE,
            "tls: { cert_file: /etc/kunato/cert.pem, key_file: /etc/kunato/key.pem }\n",
        )
        .expect("valid config");
        let tls = config.tls.expect("tls block");
        assert_eq!(
            tls.cert_file.as_deref(),
            Some(Path::new("/etc/kunato/cert.pem"))
        );
        assert_eq!(
            tls.key_file.as_deref(),
            Some(Path::new("/etc/kunato/key.pem"))
        );
        assert!(tls.acme.is_none());
    }

    #[test]
    fn rejects_empty_tls_paths() {
        let error =
            parse_with(BASE, "tls: { cert_file: '', key_file: key.pem }\n").expect_err("must fail");
        assert!(error.to_string().contains("cert_file"));
    }

    #[test]
    fn requires_cert_and_key_without_acme() {
        let error = parse_with(BASE, "tls: { cert_file: cert.pem }\n").expect_err("must fail");
        assert!(error.to_string().contains("tls.cert_file and tls.key_file"));
        let error = parse_with(BASE, "tls: {}\n").expect_err("must fail");
        assert!(error.to_string().contains("tls.cert_file and tls.key_file"));
    }

    #[test]
    fn parses_acme_block() {
        let config = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com, www.example.com]
    contact: admin@example.com
    allowed_origins: [https://cdn.example.com, https://acme.example.com:8443]
",
        )
        .expect("valid config");
        let tls = config.tls.expect("tls block");
        assert!(tls.cert_file.is_none());
        let acme = tls.acme.expect("acme settings");
        assert_eq!(acme.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(acme.contact.as_deref(), Some("admin@example.com"));
        assert_eq!(
            acme.allowed_origins,
            vec![
                "https://cdn.example.com".to_owned(),
                "https://acme.example.com:8443".to_owned()
            ]
        );
        assert_eq!(
            acme.directory,
            crate::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY
        );
        assert_eq!(acme.cache_dir, PathBuf::from(DEFAULT_ACME_CACHE_DIR));
        assert!(acme.profile.is_none());
        assert_eq!(acme.key_type, AcmeKeyType::P384);
    }

    #[test]
    fn parses_and_validates_acme_key_type() {
        let config = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    key_type: p256
",
        )
        .expect("p256 key_type");
        let acme = config.tls.expect("tls block").acme.expect("acme settings");
        assert_eq!(acme.key_type, AcmeKeyType::P256);

        let config = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    key_type: p384
",
        )
        .expect("p384 key_type");
        let acme = config.tls.expect("tls block").acme.expect("acme settings");
        assert_eq!(acme.key_type, AcmeKeyType::P384);

        let err = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    key_type: rsa2048
",
        )
        .expect_err("unsupported key_type must fail");
        assert!(err.to_string().contains("p384") || err.to_string().contains("key_type"));
    }

    #[test]
    fn parses_and_validates_acme_profile() {
        let config = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    profile: tlsserver
",
        )
        .expect("valid profile");
        let acme = config.tls.expect("tls block").acme.expect("acme settings");
        assert_eq!(acme.profile.as_deref(), Some("tlsserver"));

        for invalid in [
            "\"\"",
            "\"has space\"",
            "\"bad/slash\"",
            &format!("\"{}\"", "a".repeat(65)),
        ] {
            let yaml = format!(
                "tls:\n  acme:\n    enabled: true\n    domains: [example.com]\n    profile: {invalid}\n"
            );
            let error = parse_with(BASE, &yaml).expect_err("invalid profile must be rejected");
            assert!(
                error.to_string().contains("tls.acme.profile"),
                "unexpected error for {invalid}: {error}"
            );
        }
    }

    #[test]
    fn acme_staging_directory_resolution() {
        let config = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: [example.com], staging: true } }\n",
        )
        .expect("valid config");
        let acme = config.tls.expect("tls block").acme.expect("acme settings");
        assert_eq!(acme.directory, crate::acme::LETS_ENCRYPT_STAGING_DIRECTORY);

        let config = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    directory: https://acme.internal:14000/dir
    cache_dir: /srv/kunato/acme
",
        )
        .expect("valid config");
        let acme = config.tls.expect("tls block").acme.expect("acme settings");
        assert_eq!(acme.directory, "https://acme.internal:14000/dir");
        assert_eq!(acme.cache_dir, PathBuf::from("/srv/kunato/acme"));

        let error = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    staging: true
    directory: https://acme.internal:14000/dir
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("staging cannot be combined"));

        let error = parse_with(
            BASE,
            "tls:
  acme:
    enabled: true
    domains: [example.com]
    directory: http://acme.internal:14000/dir
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("https"));
    }

    #[test]
    fn rejects_acme_without_domains() {
        let error = parse_with(BASE, "tls: { acme: { enabled: true } }\n").expect_err("must fail");
        assert!(error.to_string().contains("tls.acme.domains"));
    }

    #[test]
    fn rejects_invalid_acme_allowed_origins() {
        for origin in [
            "http://cdn.example.com",
            "https://cdn.example.com/path",
            "https://user@cdn.example.com",
            "https://cdn.example.com?query",
        ] {
            let yaml = format!(
                "tls: {{ acme: {{ enabled: true, domains: [example.com], allowed_origins: ['{origin}'] }} }}\n"
            );
            let error = parse_with(BASE, &yaml).expect_err("must fail");
            assert!(
                error.to_string().contains("allowed_origins"),
                "unexpected error for {origin}: {error}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_acme_domains_case_insensitively() {
        let error = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: [example.com, Example.com] } }\n",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn rejects_acme_wildcards_and_invalid_domains() {
        let error = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: ['*.example.com'] } }\n",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("wildcard"));

        let error = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: [192.0.2.1] } }\n",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("IP address"));

        let error = parse_with(
            BASE,
            "tls: { acme: { enabled: true, domains: ['exa mple.com'] } }\n",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("characters"));
    }

    #[test]
    fn rejects_acme_with_static_certificate() {
        let error = parse_with(
            BASE,
            "tls:
  cert_file: cert.pem
  key_file: key.pem
  acme: { enabled: true, domains: [example.com] }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("cannot be combined"));
    }

    #[test]
    fn disabled_acme_falls_back_to_static_certificate() {
        let config = parse_with(
            BASE,
            "tls:
  cert_file: cert.pem
  key_file: key.pem
  acme: { enabled: false, domains: [example.com] }
",
        )
        .expect("valid config");
        let tls = config.tls.expect("tls block");
        assert!(tls.acme.is_none());
        assert_eq!(tls.cert_file.as_deref(), Some(Path::new("cert.pem")));
    }

    #[test]
    fn parses_http3_block() {
        let config = parse_with(
            BASE,
            "tls: { cert_file: cert.pem, key_file: key.pem }
http3: { enabled: true, listen: 127.0.0.1:8443 }
",
        )
        .expect("valid config");
        assert!(config.http3.enabled);
        assert_eq!(config.http3.listen.map(|addr| addr.port()), Some(8443));
    }

    #[test]
    fn http3_is_enabled_by_default_when_tls_is_configured() {
        let config = parse_with(BASE, "tls: { cert_file: cert.pem, key_file: key.pem }\n")
            .expect("valid config");
        assert!(config.http3.enabled);
    }

    #[test]
    fn http3_explicit_false_stays_disabled_with_tls() {
        let config = parse_with(
            BASE,
            "tls: { cert_file: cert.pem, key_file: key.pem }\nhttp3: { enabled: false }\n",
        )
        .expect("valid config");
        assert!(!config.http3.enabled);
    }

    #[test]
    fn http3_is_disabled_by_default() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(!config.http3.enabled);
        assert!(config.http3.listen.is_none());
    }

    #[test]
    fn rejects_http3_without_tls() {
        let error = parse_with(BASE, "http3: { enabled: true }\n").expect_err("must fail");
        assert!(error.to_string().contains("http3 requires a tls block"));
    }

    #[test]
    fn parses_and_applies_response_header_policy() {
        let config = parse_with(
            BASE,
            "response_headers:
  remove: [Server, X-Powered-By]
  set: { X-Served-By: kunato }
",
        )
        .expect("valid config");

        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("nginx/1.27"));
        headers.insert("x-powered-by", HeaderValue::from_static("php"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        config.response_headers.apply(&mut headers);

        assert!(!headers.contains_key("server"));
        assert!(!headers.contains_key("x-powered-by"));
        assert!(headers.contains_key("content-type"));
        assert_eq!(
            headers.get("x-served-by").map(|value| value.as_bytes()),
            Some(b"kunato".as_slice())
        );
    }

    #[test]
    fn response_headers_remove_banners_by_default() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("nginx/1.27"));
        headers.insert("x-powered-by", HeaderValue::from_static("php"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        config.response_headers.apply(&mut headers);

        assert!(!headers.contains_key("server"));
        assert!(!headers.contains_key("x-powered-by"));
        assert!(headers.contains_key("content-type"));
    }

    #[test]
    fn response_header_set_wins_over_remove() {
        let config = parse_with(
            BASE,
            "response_headers: { remove: [server], set: { server: hidden } }\n",
        )
        .expect("valid config");

        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("nginx"));
        config.response_headers.apply(&mut headers);

        assert_eq!(
            headers.get("server").map(|value| value.as_bytes()),
            Some(b"hidden".as_slice())
        );
    }

    #[test]
    fn rejects_invalid_response_header_policy() {
        let error = parse_with(BASE, "response_headers: { remove: ['bad header'] }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("invalid header name"));

        let error =
            parse_with(BASE, "response_headers: { set: { server: '' } }\n").expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"));

        let error = parse_with(BASE, "response_headers: { remove: [connection] }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("managed by the proxy"));
    }

    #[test]
    fn example_configuration_is_valid() {
        let config = parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must stay valid");
        assert!(!config.categories.is_empty());
        assert!(config.admin.enabled);
        let behavior = &config.protection.behavior;
        assert_eq!(behavior.enumeration.action, BehaviorAction::Block);
        assert_eq!(behavior.auth.action, BehaviorAction::Block);
        assert_eq!(behavior.global_auth.action, BehaviorAction::Block);
        assert!(behavior.scraping.enabled);
        assert_eq!(behavior.scraping.action, BehaviorAction::Block);
        assert!(behavior.sequence.enabled);
        assert_eq!(behavior.sequence.action, BehaviorAction::Block);
    }

    #[test]
    fn example_configuration_blocks_vcs_metadata_with_trailing_dots_and_spaces() {
        use crate::request_view::RequestView;

        let config =
            parse(include_str!("../../rules.example.yaml")).expect("example configuration");
        let category = config
            .categories
            .iter()
            .find(|category| category.name == "sensitive-files")
            .expect("sensitive-files category");
        let rule = category
            .rules
            .iter()
            .find(|rule| rule.name == "credentials-and-config")
            .expect("credentials-and-config rule");
        let headers = HeaderMap::new();
        let check = |path: &str, expected: bool| {
            let uri: Uri = path.parse().expect("valid URI");
            let view = RequestView::new(
                &Method::GET,
                &uri,
                &headers,
                b"",
                "127.0.0.1".parse().expect("valid IP"),
            );
            assert_eq!(rule.matcher.matches(&view), expected, "{path}");
        };

        for path in [
            "/.git/HEAD",
            "/.git./HEAD",
            "/.git%20/HEAD",
            "/.git%2e/HEAD",
            "/.git.../HEAD",
            "/nested/.svn./entries",
            "/.hg.%20/HEAD",
            "/.aws./config",
            "/.ssh./config",
        ] {
            check(path, true);
        }
        for path in ["/.gitignore", "/.github/workflows", "/.gitlab-ci.yml"] {
            check(path, false);
        }
    }

    #[test]
    fn parses_response_phase_rules() {
        let config = parse_with(
            BASE,
            "categories:
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: server-errors
        match: { status: [500-599], response_headers: { Server: '(?i)apache' } }
      - name: leaked-secret
        match: { regex: 'BEGIN RSA PRIVATE KEY', in: [response_body] }
      - name: default-target
        match: { regex: 'stack trace' }
",
        )
        .expect("valid config");
        let category = &config.categories[0];
        assert_eq!(category.phase, Phase::Response);
        assert!(config.has_response_rules());
        assert_eq!(category.rules[0].matcher.statuses.len(), 1);
        assert!(category.rules[0].matcher.statuses[0].contains(503));
        assert_eq!(category.rules[0].matcher.response_headers.len(), 1);
        assert_eq!(
            category.rules[1]
                .matcher
                .payload
                .as_ref()
                .map(|p| p.targets),
            Some(TARGET_RESPONSE_BODY)
        );
        assert_eq!(
            category.rules[2]
                .matcher
                .payload
                .as_ref()
                .map(|p| p.targets),
            Some(TARGET_RESPONSE_BODY)
        );
    }

    #[test]
    fn request_only_config_has_no_response_rules() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(!config.has_response_rules());
    }

    #[test]
    fn rejects_response_conditions_in_request_phase() {
        for match_spec in [
            "status: [500]",
            "response_headers: { Server: nginx }",
            "regex: leak, in: [response_body]",
        ] {
            let error = parse_with(
                BASE,
                &format!(
                    "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: {{ {match_spec} }}
"
                ),
            )
            .expect_err("must fail");
            assert!(
                error.to_string().contains("phase: response"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn rejects_invalid_status_matchers() {
        for status in ["[99]", "[600]", "[500-400]", "[nope]", "[5xy]"] {
            let error = parse_with(
                BASE,
                &format!(
                    "categories:
  - name: broken
    phase: response
    action: BLOCK
    rules:
      - name: rule
        match: {{ status: {status} }}
"
                ),
            )
            .expect_err("must fail");
            assert!(
                error.to_string().contains("status"),
                "unexpected error for {status}: {error}"
            );
        }
    }

    #[test]
    fn parses_status_classes_and_scalars() {
        let config = parse_with(
            BASE,
            "categories:
  - name: errors
    phase: response
    action: LOG
    rules:
      - name: class
        match: { status: 5xx }
      - name: scalar
        match: { status: 404 }
",
        )
        .expect("valid config");
        let class = &config.categories[0].rules[0].matcher.statuses[0];
        assert_eq!((class.start, class.end), (500, 599));
        let scalar = &config.categories[0].rules[1].matcher.statuses[0];
        assert_eq!((scalar.start, scalar.end), (404, 404));
    }

    #[test]
    fn defaults_keep_response_inspection_smaller_than_request_inspection() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.limits.max_body_bytes, 8 * 1024 * 1024);
        assert_eq!(config.limits.websocket_message_bytes, 1024 * 1024);
        assert_eq!(config.limits.max_response_body_bytes, 1024 * 1024);

        let error =
            parse_with(BASE, "limits: { max_response_body_bytes: 0 }\n").expect_err("must fail");
        assert!(error.to_string().contains("max_response_body_bytes"));
    }

    #[test]
    fn rejects_invalid_websocket_message_limits() {
        for value in [0, MAX_BODY_BYTES_LIMIT + 1] {
            let error = parse_with(
                BASE,
                &format!("limits: {{ websocket_message_bytes: {value} }}\n"),
            )
            .expect_err("invalid WebSocket message limit must fail");
            assert!(error.to_string().contains("websocket_message_bytes"));
        }

        let config = parse_with(BASE, "limits: { websocket_message_bytes: 4096 }\n")
            .expect("valid WebSocket message limit");
        assert_eq!(config.limits.websocket_message_bytes, 4096);
    }

    #[test]
    fn parses_body_inspection_policy() {
        let config =
            parse_with(BASE, "limits: { body_inspection: stream }\n").expect("valid config");
        assert_eq!(config.limits.body_inspection, BodyInspection::Stream);

        let error = parse_with(BASE, "limits: { body_inspection: lenient }\n")
            .expect_err("unknown policy must fail");
        assert!(matches!(error, Error::ConfigParse(_)));

        let error = parse_with(BASE, "limits: { body_inspection: Strict }\n")
            .expect_err("policy names are lower case");
        assert!(matches!(error, Error::ConfigParse(_)));
    }

    #[test]
    fn parses_upload_inspection_policy() {
        let config = parse_with(BASE, "").expect("valid config");
        assert_eq!(config.limits.upload_inspection, UploadInspection::Strict);

        let config =
            parse_with(BASE, "limits: { upload_inspection: strict }\n").expect("valid config");
        assert_eq!(config.limits.upload_inspection, UploadInspection::Strict);

        let config =
            parse_with(BASE, "limits: { upload_inspection: off }\n").expect("valid config");
        assert_eq!(config.limits.upload_inspection, UploadInspection::Off);

        let error = parse_with(BASE, "limits: { upload_inspection: permissive }\n")
            .expect_err("unknown policy must fail");
        assert!(matches!(error, Error::ConfigParse(_)));
    }

    #[test]
    fn parses_upload_expansion_limits() {
        let config = parse_with(BASE, "").expect("valid config");
        assert!(config.limits.upload_expansion.enabled);
        assert_eq!(config.limits.upload_expansion.max_bytes, 64 * 1024 * 1024);
        assert_eq!(
            config.limits.upload_expansion.max_total_bytes,
            64 * 1024 * 1024
        );
        assert_eq!(config.limits.upload_expansion.max_entries, 4096);

        let config = parse_with(
            BASE,
            "limits:\n  upload_expansion:\n    max_bytes: 1024\n    max_total_bytes: 2048\n    max_entries: 8\n",
        )
        .expect("valid config");
        assert_eq!(config.limits.upload_expansion.max_bytes, 1024);
        assert_eq!(config.limits.upload_expansion.max_total_bytes, 2048);
        assert_eq!(config.limits.upload_expansion.max_entries, 8);

        let error = parse_with(BASE, "limits: { upload_expansion: { max_bytes: 0 } }\n")
            .expect_err("zero budget must fail");
        assert!(error.to_string().contains("upload_expansion.max_bytes"));

        let error = parse_with(BASE, "limits: { upload_expansion: { max_entries: 0 } }\n")
            .expect_err("zero entries must fail");
        assert!(error.to_string().contains("upload_expansion.max_entries"));

        let error = parse_with(
            BASE,
            "limits: { upload_expansion: { max_total_bytes: 0 } }\n",
        )
        .expect_err("zero total budget must fail");
        assert!(
            error
                .to_string()
                .contains("upload_expansion.max_total_bytes")
        );

        let error = parse_with(
            BASE,
            "limits: { upload_expansion: { max_total_bytes: 1099511627777 } }\n",
        )
        .expect_err("oversized total budget must fail");
        assert!(
            error
                .to_string()
                .contains("upload_expansion.max_total_bytes")
        );
    }

    #[test]
    fn parses_and_validates_upload_image_limits() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.limits.upload_image.max_width, 16_384);
        assert_eq!(config.limits.upload_image.max_height, 16_384);
        assert_eq!(config.limits.upload_image.max_pixels, 64_000_000);

        let config = parse_with(
            BASE,
            "limits:\n  upload_image:\n    max_width: 100\n    max_height: 200\n    max_pixels: 300\n",
        )
        .expect("valid config");
        assert_eq!(config.limits.upload_image.max_width, 100);
        assert_eq!(config.limits.upload_image.max_height, 200);
        assert_eq!(config.limits.upload_image.max_pixels, 300);

        let config = parse_with(
            BASE,
            "limits:\n  upload_image:\n    max_width: 0\n    max_height: 0\n    max_pixels: 0\n",
        )
        .expect("zero limits disable the checks");
        assert_eq!(config.limits.upload_image.max_width, 0);

        let error = parse_with(
            BASE,
            &format!(
                "limits:\n  upload_image:\n    max_width: {}\n",
                MAX_UPLOAD_IMAGE_DIMENSION + 1
            ),
        )
        .expect_err("oversized width must fail");
        assert!(error.to_string().contains("upload_image.max_width"));

        let error = parse_with(
            BASE,
            &format!(
                "limits:\n  upload_image:\n    max_pixels: {}\n",
                MAX_UPLOAD_IMAGE_PIXELS + 1
            ),
        )
        .expect_err("oversized pixel budget must fail");
        assert!(error.to_string().contains("upload_image.max_pixels"));
    }

    #[test]
    fn stream_mode_warns_for_body_rules_and_uploads() {
        let config =
            parse_with(BASE, "limits: { body_inspection: stream }\n").expect("valid config");
        let warning = config.body_inspection_warning().expect("warning");
        assert!(warning.contains("multipart uploads"), "{warning}");

        let config = parse_with(
            BASE,
            "limits: { body_inspection: stream, upload_inspection: off }\n",
        )
        .expect("valid config");
        assert!(config.body_inspection_warning().is_none());

        let config = parse_with(
            BASE,
            "limits: { body_inspection: stream, upload_inspection: off, max_body_bytes: 4096 }
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union
        match: { regex: 'union select', in: [body] }
",
        )
        .expect("valid config");
        let warning = config.body_inspection_warning().expect("warning");
        assert!(warning.contains("stream"), "{warning}");
        assert!(warning.contains("4096"), "{warning}");
        assert!(!warning.contains("uploads"), "{warning}");

        let config = parse_with(
            BASE,
            "limits: { body_inspection: stream, max_body_bytes: 4096 }
categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union
        match: { regex: 'union select', in: [body] }
",
        )
        .expect("valid config");
        let warning = config.body_inspection_warning().expect("warning");
        assert!(
            warning.contains("body rules and multipart uploads"),
            "{warning}"
        );

        let config =
            parse_with(BASE, "limits: { upload_inspection: off }\n").expect("valid config");
        assert_eq!(config.limits.body_inspection, BodyInspection::Strict);
        assert!(config.body_inspection_warning().is_none());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2_000 {
            let length = (next_random(&mut state) % 512) as usize;
            let bytes: Vec<u8> = (0..length)
                .map(|_| (next_random(&mut state) & 0xff) as u8)
                .collect();
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse(&text);
        }
    }

    #[test]
    fn arbitrary_token_streams_never_panic() {
        const TOKENS: [&str; 24] = [
            "listen:",
            "127.0.0.1:8080",
            "upstream:",
            "http://127.0.0.1:3000",
            "categories:",
            "-",
            "name:",
            "action:",
            "BLOCK",
            "ALLOW",
            "LOG",
            "match:",
            "{",
            "}",
            "regex:",
            "path:",
            "in:",
            "[",
            "]",
            ",",
            "enabled:",
            "false",
            "response:",
            "timeouts:",
        ];

        let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
        for _ in 0..500 {
            let count = (next_random(&mut state) % 40) as usize;
            let mut text = String::new();
            for _ in 0..count {
                text.push_str(TOKENS[(next_random(&mut state) % TOKENS.len() as u64) as usize]);
                text.push(if next_random(&mut state).is_multiple_of(5) {
                    '\n'
                } else {
                    ' '
                });
            }
            let _ = parse(&text);
        }
    }

    fn next_random(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state ^ (*state >> 33)
    }

    #[test]
    fn rejects_invalid_protection_values() {
        let error =
            parse_with(BASE, "protection: { requests_per_second: 0 }\n").expect_err("must fail");
        assert!(error.to_string().contains("requests_per_second"));

        let error = parse_with(BASE, "protection: { allowlist: [nope] }\n").expect_err("must fail");
        assert!(error.to_string().contains("allowlist"));

        let error =
            parse_with(BASE, "protection: { aggregate_ipv6_prefix: 0 }\n").expect_err("must fail");
        assert!(error.to_string().contains("aggregate_ipv6_prefix"));

        let error = parse_with(BASE, "protection: { aggregate_ipv6_prefix: 129 }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("aggregate_ipv6_prefix"));
    }

    #[test]
    fn parses_aggregate_ipv6_prefix() {
        let config =
            parse_with(BASE, "protection: { aggregate_ipv6_prefix: 48 }\n").expect("valid config");
        assert_eq!(config.protection.aggregate_ipv6_prefix, 48);
    }

    #[test]
    fn body_rule_detection_reports_targets() {
        let config = parse_with(
            BASE,
            "categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union
        match: { regex: 'union select', in: [body] }
",
        )
        .expect("valid config");
        assert!(config.has_body_target_rules());
        assert!(!config.has_response_body_rules());
        assert!(!config.response_targets_request_body());

        let config = parse_with(
            BASE,
            "categories:
  - name: leaks
    phase: response
    action: BLOCK
    rules:
      - name: stack
        match: { regex: 'stack trace', in: [response_body] }
",
        )
        .expect("valid config");
        assert!(!config.has_body_target_rules());
        assert!(config.has_response_body_rules());
        assert!(!config.response_targets_request_body());

        let config = parse_with(
            BASE,
            "categories:
  - name: response-body
    phase: response
    action: BLOCK
    rules:
      - name: marker
        match: { regex: marker, in: [body] }
",
        )
        .expect("valid config");
        assert!(config.response_targets_request_body());
    }

    #[test]
    fn rejects_https_upstream() {
        let error = parse("listen: 127.0.0.1:8080\nupstream: https://example.com\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("only http"));
    }

    #[test]
    fn rejects_in_without_regex() {
        let error = parse_with(
            BASE,
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: { in: [query], path: / }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("`in` requires `regex`"));
    }

    #[test]
    fn rejects_oversized_response_body() {
        let body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1);
        let error = parse_with(
            BASE,
            &format!(
                "categories:
  - name: big
    action: BLOCK
    response: {{ status: 403, body: '{body}' }}
    rules:
      - name: rule
        match: {{ path: / }}
"
            ),
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("response body exceeds"));
    }

    #[test]
    fn sandbox_defaults_to_auto_when_omitted() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert_eq!(config.sandbox.mode, SandboxMode::Auto);
        assert_eq!(config.sandbox.network, SandboxNetworkMode::Auto);
        assert_eq!(config.sandbox.seccomp, SandboxSeccompMode::Auto);
    }

    #[test]
    fn sandbox_mode_parses_and_rejects_unknown_or_contradictory_values() {
        let config = parse_with(
            BASE,
            "sandbox: { mode: require, network: require, seccomp: allowlist }\ncategories: []\n",
        )
        .expect("valid sandbox");
        assert_eq!(config.sandbox.mode, SandboxMode::Require);
        assert_eq!(config.sandbox.network, SandboxNetworkMode::Require);
        assert_eq!(config.sandbox.seccomp, SandboxSeccompMode::Allowlist);

        let error = parse_with(BASE, "sandbox: { mode: strict }\ncategories: []\n")
            .expect_err("unknown mode");
        assert!(error.to_string().contains("unknown variant"), "{error}");

        let conflict = parse_with(
            BASE,
            "sandbox: { mode: off, network: require }\ncategories: []\n",
        )
        .expect_err("off + network require must fail");
        assert!(
            conflict.to_string().contains("sandbox.network"),
            "{conflict}"
        );
    }

    #[test]
    fn prepared_spec_resolves_all_relative_paths_without_reading_external_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kunato.yaml");
        std::fs::write(
            &path,
            format!(
                "{BASE}rules_file: missing-rules.yaml\n\
                 geoip: {{ database: missing.mmdb }}\n\
                 tls: {{ cert_file: tls/cert.pem, key_file: tls/key.pem }}\n\
                 console: {{ enabled: true, storage_dir: state/console }}\n\
                 categories: []\n"
            ),
        )
        .expect("write config");

        let prepared = PreparedSpec::read(&path).expect("read spec");
        let inputs = prepared
            .sandbox_inputs()
            .expect("path discovery must not open external files");
        assert_eq!(inputs.sandbox.mode, SandboxMode::Auto);
        assert_eq!(
            inputs.rules_file.as_deref(),
            Some(dir.path().join("missing-rules.yaml").as_path())
        );
        assert_eq!(
            inputs.geoip_database.as_deref(),
            Some(dir.path().join("missing.mmdb").as_path())
        );
        assert_eq!(
            inputs.tls.as_ref().and_then(|t| t.cert_file.as_deref()),
            Some(dir.path().join("tls/cert.pem").as_path())
        );
        assert_eq!(inputs.console.storage_dir, dir.path().join("state/console"));
    }

    #[test]
    fn rules_update_is_disabled_by_default() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(!config.rules_update.enabled);
        assert_eq!(config.rules_update.interval, Duration::from_secs(24 * 3600));
        assert_eq!(config.rules_update.jitter_percent, 10);
        assert!(config.rules_file.is_none());
        assert!(config.overrides_file.is_none());
    }

    fn update_block(url: &str, checksum_url: &str) -> String {
        format!(
            "rules_file: /var/lib/kunato/rules/rules.yaml
rules_update:
  enabled: true
  url: {url}
  checksum_url: {checksum_url}
  interval: 24h
  jitter_percent: 10
  max_bytes: 1048576
"
        )
    }

    #[test]
    fn rules_update_defaults_targets_and_rejects_invalid_urls() {
        let config = parse_with(BASE, "rules_update: { enabled: true }\n").expect("valid config");
        assert!(config.rules_update.enabled);
        assert_eq!(
            config.rules_update.url.as_ref().map(ToString::to_string),
            Some(DEFAULT_RULES_URL.to_owned())
        );
        assert_eq!(
            config
                .rules_update
                .checksum_url
                .as_ref()
                .map(ToString::to_string),
            Some(DEFAULT_RULES_CHECKSUM_URL.to_owned())
        );
        assert_eq!(
            config.rules_file.as_deref(),
            Some(Path::new(DEFAULT_RULES_FILE))
        );

        let error = parse_with(
            BASE,
            "rules_update: { enabled: true, url: 'ftp://example.com/rules.yaml' }\n",
        )
        .expect_err("unsupported scheme");
        assert!(error.to_string().contains("rules_update.url"));
    }

    #[test]
    fn accepts_https_and_gates_loopback_http_update_urls() {
        let config = parse_with(
            BASE,
            &update_block(
                "https://example.com/rules.yaml",
                "https://example.com/rules.yaml.sha256",
            ),
        )
        .expect("valid config");
        assert!(config.rules_update.enabled);
        assert!(!config.rules_update.allow_unsigned);
        assert_eq!(config.rules_update.max_bytes, 1048576);

        let loopback = update_block(
            "http://127.0.0.1:8080/rules.yaml",
            "http://127.0.0.1:8080/rules.yaml.sha256",
        );
        let error = parse_with(BASE, &loopback).expect_err("unsigned loopback must be gated");
        assert!(error.to_string().contains("allow_unsigned"));

        let opted_in =
            loopback.replace("  interval: 24h", "  allow_unsigned: true\n  interval: 24h");
        let config =
            parse_with(BASE, &opted_in).expect("loopback http with explicit opt-in is allowed");
        assert!(config.rules_update.allow_unsigned);
    }

    #[test]
    fn rejects_plain_http_update_urls_for_remote_hosts() {
        let error = parse_with(
            BASE,
            &update_block(
                "http://example.com/rules.yaml",
                "http://example.com/rules.yaml.sha256",
            ),
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("must use https"));
    }

    #[test]
    fn rejects_invalid_update_limits() {
        let error = parse_with(
            BASE,
            "rules_file: rules.yaml
rules_update:
  enabled: true
  url: https://example.com/rules.yaml
  checksum_url: https://example.com/rules.yaml.sha256
  interval: 0s
  jitter_percent: 60
  max_bytes: 0
",
        )
        .expect_err("must fail");
        let message = error.to_string();
        assert!(message.contains("interval must be greater than zero"));
        assert!(message.contains("jitter_percent must be at most 50"));
        assert!(message.contains("max_bytes must be between"));
    }

    fn write(path: &Path, contents: &str) {
        std::fs::write(path, contents).expect("write file");
    }

    #[test]
    fn load_merges_overrides_main_and_rules_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            &dir.path().join("overrides.yaml"),
            "categories:
  - name: overrides
    action: ALLOW
    rules:
      - name: trusted
        match: { source_ip: 127.0.0.1/32 }
disabled_rules: [auto-block]
",
        );
        write(
            &dir.path().join("rules.yaml"),
            "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: auto-block
        match: { path: ^/ }
      - name: other
        match: { path: ^/other }
",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
categories:
  - name: inline
    action: LOG
    rules:
      - name: inline-rule
        match: { path: ^/inline }
rules_file: rules.yaml
overrides_file: overrides.yaml
",
        );

        let config = load(&main).expect("valid config");
        let names: Vec<&str> = config
            .categories
            .iter()
            .map(|category| category.name.as_str())
            .collect();
        assert_eq!(names, ["overrides", "inline", "auto"]);

        let auto = config
            .categories
            .iter()
            .find(|category| category.name == "auto")
            .expect("auto category");
        assert_eq!(auto.rules.len(), 1);
        assert_eq!(auto.rules[0].name, "other");
        assert!(config.rules_file.is_some());
        assert!(config.overrides_file.is_some());
    }

    #[test]
    fn rules_file_rejects_disabled_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            &dir.path().join("rules.yaml"),
            "categories: []\ndisabled_rules: [something]\n",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: rules.yaml
",
        );
        let error = load(&main).expect_err("must fail");
        assert!(
            error
                .to_string()
                .contains("only supported in the overrides file")
        );
    }

    #[test]
    fn missing_rules_file_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: missing.yaml
",
        );
        let error = load(&main).expect_err("must fail");
        assert!(matches!(error, Error::ConfigRead { .. }));
    }

    #[test]
    fn parse_rules_validates_matchers() {
        let error = parse_rules(
            "categories:
  - name: broken
    action: BLOCK
    rules:
      - name: rule
        match: { path: '(' }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("invalid regex"));

        let rules = parse_rules(
            "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: catch-all
        match: { path: ^/ }
",
        )
        .expect("valid rules");
        assert_eq!(rules.categories.len(), 1);
        assert_eq!(rules.categories[0].rules.len(), 1);
    }

    #[test]
    fn dist_rules_match_example_configuration() {
        let example = parse(include_str!("../../rules.example.yaml")).expect("example is valid");
        let dist = parse_rules(include_str!("../../dist/rules.yaml")).expect("dist is valid");
        assert_eq!(
            format!("{:?}", example.categories),
            format!("{:?}", dist.categories),
            "dist/rules.yaml has drifted from rules.example.yaml; run scripts/update-dist-rules.sh"
        );
    }

    #[test]
    fn dist_rules_checksum_matches() {
        let rules = include_bytes!("../../dist/rules.yaml");
        let expected = include_str!("../../dist/rules.yaml.sha256")
            .split_whitespace()
            .next()
            .expect("checksum file is not empty")
            .to_owned();
        assert_eq!(expected, crate::rules_update::sha256_hex(rules));
    }

    #[test]
    fn rejects_durations_that_overflow_their_unit() {
        let error = parse_with(BASE, "timeouts: { header_read: 18446744073709551615h }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("overflows"), "{error}");
        let error = parse_with(BASE, "timeouts: { body_read: 18446744073709551615m }\n")
            .expect_err("must fail");
        assert!(error.to_string().contains("overflows"), "{error}");
    }

    #[test]
    fn rejects_durations_beyond_the_cap() {
        for value in ["999999999999999s", "1000000000000s", "8761h"] {
            let error = parse_with(BASE, &format!("timeouts: {{ header_read: {value} }}\n"))
                .expect_err("must fail");
            assert!(
                error.to_string().contains("365 days"),
                "unexpected error for {value}: {error}"
            );
        }
        for value in [3600u64, 86400] {
            parse_with(BASE, &format!("timeouts: {{ header_read: {value} }}\n"))
                .expect("ordinary durations are accepted");
        }
        parse_with(BASE, "timeouts: { header_read: 364d }\n").expect_err("unknown unit suffix");
    }

    #[test]
    fn rejects_non_finite_protection_rates() {
        for field in ["requests_per_second", "global_requests_per_second", "burst"] {
            let yaml = format!("protection: {{ {field}: 1e400 }}\n");
            assert!(
                parse_with(BASE, &yaml).is_err(),
                "{field} must reject non-finite values"
            );
        }
    }

    #[test]
    fn tiny_finite_rates_are_accepted() {
        parse_with(
            BASE,
            "protection: { requests_per_second: 1e-300, burst: 1 }\n",
        )
        .expect("tiny finite rates are accepted");
    }

    #[test]
    fn rejects_empty_header_and_cookie_pattern_lists() {
        let error = parse_with(
            BASE,
            "categories:
  - name: c
    action: BLOCK
    rules:
      - name: r
        match: { headers: { x-required: [] } }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: c
    action: BLOCK
    rules:
      - name: r
        match: { cookies: { session: [] } }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"), "{error}");

        let error = parse_with(
            BASE,
            "categories:
  - name: c
    phase: response
    action: BLOCK
    rules:
      - name: r
        match: { response_headers: { server: [] } }
",
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("must not be empty"), "{error}");
    }

    #[test]
    fn rule_limit_keys_use_full_identity() {
        let config = parse_with(
            BASE,
            "categories:
  - name: c
    action: BLOCK
    rules:
      - name: r95977
        limit: { requests: 1, window: 1h }
        match: { path: ^/a }
      - name: r353080
        limit: { requests: 1, window: 1h }
        match: { path: ^/b }
",
        )
        .expect("valid config");
        let first = &config.categories[0].rules[0];
        let second = &config.categories[0].rules[1];
        assert_ne!(first.limit_key, second.limit_key);
    }

    #[test]
    fn overrides_disabled_rules_do_not_drop_overrides_own_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            &dir.path().join("overrides.yaml"),
            "categories:
  - name: local
    action: ALLOW
    rules:
      - name: shared
        match: { path: ^/shared }
disabled_rules: [shared]
",
        );
        write(
            &dir.path().join("rules.yaml"),
            "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: shared
        match: { path: ^/shared }
      - name: other
        match: { path: ^/other }
",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: rules.yaml
overrides_file: overrides.yaml
",
        );

        let config = load(&main).expect("valid config");
        let local = config
            .categories
            .iter()
            .find(|category| category.name == "local")
            .expect("local category");
        assert_eq!(local.rules.len(), 1);
        assert_eq!(local.rules[0].name, "shared");
        let auto = config
            .categories
            .iter()
            .find(|category| category.name == "auto")
            .expect("auto category");
        assert_eq!(auto.rules.len(), 1);
        assert_eq!(auto.rules[0].name, "other");
    }

    #[test]
    fn candidate_rules_validate_against_inline_and_overrides_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            &dir.path().join("overrides.yaml"),
            "categories:
  - name: local
    action: ALLOW
    rules:
      - name: trusted
        match: { source_ip: 127.0.0.1/32 }
",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: rules.yaml
overrides_file: overrides.yaml
categories:
  - name: inline
    action: LOG
    rules:
      - name: inline-rule
        match: { path: ^/inline }
",
        );

        let candidate = "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: catch-all
        match: { path: ^/ }
";
        let compiled = load_with_rules_candidate(&main, candidate)
            .expect("candidate compiles without the file");
        assert_eq!(compiled.categories.len(), 3);

        let conflicting = "categories:
  - name: inline
    action: BLOCK
    rules:
      - name: duplicated
        match: { path: ^/dup }
";
        let error = load_with_rules_candidate(&main, conflicting)
            .expect_err("duplicate category must fail");
        assert!(error.to_string().contains("duplicate category"), "{error}");
    }

    #[test]
    fn allow_regex_must_be_anchored() {
        let unanchored = "categories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: marker\n        match: { regex: tokenfree, in: [query] }\n";
        let error = parse_with(BASE, unanchored).expect_err("unanchored ALLOW regex must fail");
        assert!(error.to_string().contains("anchor the pattern"), "{error}");

        let anchored = "categories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: marker\n        match: { regex: '^q=tokenfree$', in: [query] }\n";
        parse_with(BASE, anchored).expect("anchored ALLOW regex is valid");

        // A top-level alternation or an escaped dollar sign only looks
        // anchored: the first branch matches a prefix and `\$` is a literal.
        for unsafe_pattern in ["^q=tokenfree|q=abc$", r"^cost=\$"] {
            let yaml = format!(
                "categories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: marker\n        match: {{ regex: '{unsafe_pattern}', in: [query] }}\n"
            );
            parse_with(BASE, &yaml).expect_err("partially anchored ALLOW regex must fail");
        }

        // The same unanchored pattern is fine for a rule the operator wrote to
        // block or log.
        let blocking = "categories:\n  - name: scanners\n    action: BLOCK\n    rules:\n      - name: marker\n        match: { regex: tokenfree, in: [query] }\n";
        parse_with(BASE, blocking).expect("BLOCK keeps any-form regex semantics");
    }

    #[test]
    fn allow_header_and_cookie_patterns_must_be_anchored() {
        let unanchored = "categories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: marker\n        match: { headers: { x-marker: tokenfree } }\n";
        let error = parse_with(BASE, unanchored).expect_err("unanchored ALLOW header must fail");
        assert!(error.to_string().contains("header `x-marker`"), "{error}");

        let anchored = "categories:\n  - name: trusted\n    action: ALLOW\n    rules:\n      - name: marker\n        match: { headers: { x-marker: '^tokenfree$' }, cookies: { session: '^admin$' } }\n";
        parse_with(BASE, anchored).expect("anchored ALLOW header and cookie are valid");

        // BLOCK rules keep the any-substring semantics for their patterns.
        let blocking = "categories:\n  - name: scanners\n    action: BLOCK\n    rules:\n      - name: marker\n        match: { headers: { x-marker: tokenfree } }\n";
        parse_with(BASE, blocking).expect("BLOCK keeps any-form header semantics");
    }

    #[test]
    fn fully_anchored_patterns_are_recognized() {
        assert!(is_fully_anchored("^tokenfree$"));
        assert!(is_fully_anchored("(?i)^tokenfree$"));
        assert!(is_fully_anchored(r"\Atokenfree\z"));
        assert!(is_fully_anchored("^(?:a|b)$"));
        assert!(is_fully_anchored("(?:^tokenfree$)"));
        assert!(is_fully_anchored("^a$|^b$"));
        assert!(is_fully_anchored("^(?:a$|b$)"));
        assert!(!is_fully_anchored("^tokenfree"));
        assert!(!is_fully_anchored("tokenfree$"));
        assert!(!is_fully_anchored("tokenfree"));
        assert!(!is_fully_anchored("(?m)^tokenfree$"));
        assert!(!is_fully_anchored("(?i)^tokenfree"));
        assert!(!is_fully_anchored("^q=tokenfree|q=abc$"));
        assert!(!is_fully_anchored(r"^cost=\$"));
        assert!(!is_fully_anchored(r"^tokenfree\\z"));
        assert!(!is_fully_anchored("^a(?m)$"));
        assert!(!is_fully_anchored("^a$|b"));
    }

    #[test]
    fn graphql_limits_have_bounded_defaults() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(config.limits.graphql.enabled);
        assert_eq!(config.limits.graphql.max_depth, 20);
        assert_eq!(config.limits.graphql.max_fields, 1000);
        assert!(config.limits.graphql.paths.is_empty());
    }

    #[test]
    fn parses_graphql_limits_and_custom_paths() {
        let config = parse_with(
            BASE,
            "limits:\n  graphql:\n    paths: [/query, /v2/exec]\n    max_depth: 8\n    max_fields: 40\n",
        )
        .expect("valid config");
        assert_eq!(config.limits.graphql.max_depth, 8);
        assert_eq!(config.limits.graphql.max_fields, 40);
        assert!(config.limits.graphql.matches_path("/query"));
        assert!(config.limits.graphql.matches_path("/query;v=1"));
        assert!(config.limits.graphql.matches_path("/v2/exec/"));
        assert!(!config.limits.graphql.matches_path("/exec"));
    }

    #[test]
    fn recognizes_a_root_graphql_endpoint() {
        let config =
            parse_with(BASE, "limits:\n  graphql:\n    paths: [/]\n").expect("valid config");
        assert!(config.limits.graphql.matches_path("/"));
        assert!(!config.limits.graphql.matches_path("/other"));
    }

    #[test]
    fn recognizes_common_graphql_paths() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        let graphql = &config.limits.graphql;
        assert!(graphql.matches_path("/graphql"));
        assert!(graphql.matches_path("/graphql/"));
        assert!(graphql.matches_path("/api/graphql"));
        assert!(graphql.matches_path("/v1/GraphQL"));
        assert!(graphql.matches_path("/gql"));
        assert!(graphql.matches_path("/graphql;jsessionid=abc"));
        assert!(!graphql.matches_path("/graphqlql"));
        assert!(!graphql.matches_path("/graphql-assets"));
        assert!(!graphql.matches_path("/"));
    }

    #[test]
    fn jwt_policy_is_disabled_by_default() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(!config.limits.jwt.enabled);
        assert!(config.limits.jwt.allowed_algorithms.is_empty());
        assert!(config.limits.jwt.allowed().is_empty());
        assert!(config.limits.jwt.scalar_identity_claims);
        assert!(config.limits.jwt.algorithm_confusion);
        assert!(config.limits.jwt.is_active());
    }

    #[test]
    fn jwt_policy_is_enabled_by_presence() {
        let config = parse_with(BASE, "limits:\n  jwt:\n    allowed_algorithms: [RS256]\n")
            .expect("valid config");
        assert!(config.limits.jwt.enabled);
        assert_eq!(config.limits.jwt.allowed(), &["RS256".to_owned()]);
        assert!(config.limits.jwt.scalar_identity_claims);
        assert!(config.limits.jwt.algorithm_confusion);

        let config = parse_with(
            BASE,
            "limits:\n  jwt:\n    enabled: false\n    allowed_algorithms: [RS256]\n",
        )
        .expect("valid config");
        assert!(!config.limits.jwt.enabled);
        assert!(config.limits.jwt.scalar_identity_claims);
        assert!(config.limits.jwt.algorithm_confusion);
        assert!(config.limits.jwt.is_active());

        let config = parse_with(
            BASE,
            "limits:\n  jwt:\n    scalar_identity_claims: false\n    algorithm_confusion: false\n",
        )
        .expect("valid config");
        assert!(!config.limits.jwt.enabled);
        assert!(!config.limits.jwt.scalar_identity_claims);
        assert!(!config.limits.jwt.algorithm_confusion);
        assert!(!config.limits.jwt.is_active());
    }

    #[test]
    fn response_dlp_credit_card_defaults_to_block_and_validates() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        let cc = &config.limits.response_dlp.credit_card;
        assert_eq!(cc.mode, ResponseDlpMode::Block);
        assert!(cc.is_active());
        assert_eq!(cc.bulk_threshold, 5);
        assert!((cc.min_luhn_ratio - 0.7).abs() < f64::EPSILON);
        assert!(cc.exclude_paths.is_empty());

        let custom = parse_with(
            BASE,
            "limits:\n  response_dlp:\n    credit_card:\n      mode: log\n      bulk_threshold: 8\n      min_luhn_ratio: 0.8\n      exclude_paths: ['^/docs/stripe-test-cards$']\n",
        )
        .expect("valid custom response_dlp");
        let cc = &custom.limits.response_dlp.credit_card;
        assert_eq!(cc.mode, ResponseDlpMode::Log);
        assert_eq!(cc.bulk_threshold, 8);
        assert!(cc.is_path_excluded("/docs/stripe-test-cards"));
        assert!(!cc.is_path_excluded("/docs/stripe-test-cards/../api/cards"));

        assert!(
            parse_with(
                BASE,
                "limits:\n  response_dlp:\n    credit_card:\n      bulk_threshold: 0\n"
            )
            .is_err()
        );
        assert!(
            parse_with(
                BASE,
                "limits:\n  response_dlp:\n    credit_card:\n      min_luhn_ratio: 0.05\n"
            )
            .is_err()
        );
    }

    #[test]
    fn response_dlp_email_defaults_to_tiered_block_and_validates() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        let email = &config.limits.response_dlp.email;
        assert_eq!(email.mode, ResponseDlpMode::Block);
        assert_eq!(email.scope, EmailDlpScope::Tiered);
        assert!(email.exempt_operators);
        assert!(email.is_active());
        assert_eq!(email.min_unique, 5);
        assert!(email.include_probing);
        assert!(email.include_sqlite_dump);
        assert!(email.exclude_paths.is_empty());
        assert!(email.drip.enabled);
        assert!(email.drip.is_active());
        assert_eq!(email.drip.window, Duration::from_secs(15 * 60));
        assert_eq!(email.drip.source_min_unique, 10);
        assert_eq!(email.drip.route_min_unique, 30);
        assert_eq!(email.drip.route_min_sources, 3);
        assert_eq!(email.drip.route_duration, Duration::from_secs(15 * 60));

        let custom = parse_with(
            BASE,
            "limits:\n  response_dlp:\n    email:\n      mode: log\n      scope: all\n      exempt_operators: false\n      min_unique: 12\n      include_probing: false\n      include_sqlite_dump: false\n      exclude_paths: ['^/public/directory$']\n      drip:\n        enabled: true\n        window: 30m\n        source_min_unique: 20\n        route_min_unique: 60\n        route_min_sources: 5\n        route_duration: 10m\n",
        )
        .expect("valid custom email response_dlp");
        let email = &custom.limits.response_dlp.email;
        assert_eq!(email.mode, ResponseDlpMode::Log);
        assert_eq!(email.scope, EmailDlpScope::All);
        assert!(!email.exempt_operators);
        assert_eq!(email.min_unique, 12);
        assert!(!email.include_probing);
        assert!(!email.include_sqlite_dump);
        assert!(email.is_path_excluded("/public/directory"));
        assert!(!email.is_path_excluded("/public/directory/../api/Users"));
        assert_eq!(email.drip.window, Duration::from_secs(30 * 60));
        assert_eq!(email.drip.source_min_unique, 20);
        assert_eq!(email.drip.route_min_unique, 60);
        assert_eq!(email.drip.route_min_sources, 5);
        assert_eq!(email.drip.route_duration, Duration::from_secs(10 * 60));

        let drip_off = parse_with(
            BASE,
            "limits:\n  response_dlp:\n    email:\n      drip:\n        source_min_unique: 0\n        route_min_unique: 0\n",
        )
        .expect("valid disabled drip");
        assert!(!drip_off.limits.response_dlp.email.drip.is_active());

        for bad in [
            "limits:\n  response_dlp:\n    email:\n      drip:\n        window: 5s\n",
            "limits:\n  response_dlp:\n    email:\n      drip:\n        window: 25h\n",
            "limits:\n  response_dlp:\n    email:\n      drip:\n        source_min_unique: 1001\n",
            "limits:\n  response_dlp:\n    email:\n      drip:\n        route_min_unique: 5001\n",
            "limits:\n  response_dlp:\n    email:\n      drip:\n        route_min_sources: 0\n",
            "limits:\n  response_dlp:\n    email:\n      drip:\n        route_duration: 5s\n",
        ] {
            assert!(parse_with(BASE, bad).is_err(), "expected error for: {bad}");
        }

        let engaged = parse_with(
            BASE,
            "limits:\n  response_dlp:\n    email:\n      scope: engaged\n",
        )
        .expect("valid engaged scope");
        assert_eq!(
            engaged.limits.response_dlp.email.scope,
            EmailDlpScope::Engaged
        );

        assert!(
            parse_with(
                BASE,
                "limits:\n  response_dlp:\n    email:\n      min_unique: 0\n"
            )
            .is_err()
        );
        assert!(
            parse_with(
                BASE,
                "limits:\n  response_dlp:\n    email:\n      min_unique: 1001\n"
            )
            .is_err()
        );
        assert!(
            parse_with(
                BASE,
                "limits:\n  response_dlp:\n    email:\n      exclude_paths: ['[unclosed']\n"
            )
            .is_err()
        );
    }

    #[test]
    fn response_dlp_user_directory_defaults_to_tiered_block_and_validates() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        let policy = &config.limits.response_dlp.user_directory;
        assert_eq!(policy.mode, ResponseDlpMode::Block);
        assert_eq!(policy.scope, EmailDlpScope::Tiered);
        assert!(policy.exempt_operators);
        assert_eq!(policy.min_records, 100);
        assert!(policy.include_probing);
        assert!(policy.exclude_paths.is_empty());
        assert!(policy.is_active());

        let custom = parse_with(
            BASE,
            "limits:\n  response_dlp:\n    user_directory:\n      mode: log\n      scope: engaged\n      exempt_operators: false\n      min_records: 25\n      include_probing: false\n      exclude_paths: ['^/admin/directory$']\n",
        )
        .expect("valid custom user_directory response_dlp");
        let policy = &custom.limits.response_dlp.user_directory;
        assert_eq!(policy.mode, ResponseDlpMode::Log);
        assert_eq!(policy.scope, EmailDlpScope::Engaged);
        assert!(!policy.exempt_operators);
        assert_eq!(policy.min_records, 25);
        assert!(!policy.include_probing);
        assert!(policy.is_path_excluded("/admin/directory"));
        assert!(!policy.is_path_excluded("/admin/directory/../api/Users"));

        for bad in [
            "limits:\n  response_dlp:\n    user_directory:\n      min_records: 1\n",
            "limits:\n  response_dlp:\n    user_directory:\n      min_records: 10001\n",
            "limits:\n  response_dlp:\n    user_directory:\n      exclude_paths: ['[unclosed']\n",
        ] {
            assert!(parse_with(BASE, bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn parses_and_normalizes_a_jwt_policy() {
        let config = parse_with(
            BASE,
            "limits:\n  jwt:\n    enabled: true\n    allowed_algorithms: [rs256, ES256]\n",
        )
        .expect("valid config");
        assert!(config.limits.jwt.enabled);
        assert_eq!(
            config.limits.jwt.allowed(),
            &["RS256".to_owned(), "ES256".to_owned()]
        );
    }

    #[test]
    fn hardening_defaults_enable_duplicate_and_cache_deception_checks() {
        let config = parse_with(BASE, "categories: []\n").expect("valid config");
        assert!(!config.limits.hardening.ssrf.enabled);
        assert!(config.limits.hardening.duplicates.enabled);
        assert!(!config.limits.hardening.duplicates.strict);
        assert!(config.limits.hardening.cache.enabled);
        assert!(!config.limits.hardening.redirects.enabled);
        assert!(config.limits.graphql.block_introspection);
    }

    #[test]
    fn ssrf_and_redirects_are_enabled_by_presence() {
        let config = parse_with(
            BASE,
            "limits:\n  hardening:\n    ssrf: { internal_hosts: [vuln.corp] }\n    redirects: { allowed_hosts: [app.test] }\n",
        )
        .expect("valid config");
        assert!(config.limits.hardening.ssrf.enabled);
        assert!(config.limits.hardening.redirects.enabled);

        let config = parse_with(
            BASE,
            "limits:\n  hardening:\n    ssrf: { enabled: false, internal_hosts: [vuln.corp] }\n    redirects: { enabled: false, allowed_hosts: [app.test] }\n",
        )
        .expect("valid config");
        assert!(!config.limits.hardening.ssrf.enabled);
        assert!(!config.limits.hardening.redirects.enabled);
    }

    #[test]
    fn parses_hardening_policy() {
        let config = parse_with(
            BASE,
            "limits:\n  hardening:\n    ssrf: { enabled: true, internal_hosts: [VULN.CORP], internal_suffixes: [.corp] }\n    duplicate_parameters: { enabled: true, strict: true, allow_parameters: [Tag] }\n    cache_deception: { enabled: true, static_suffixes: [.avif], auth_cookies: [Session] }\n    redirects: { enabled: true, allowed_hosts: [App.Test], parameters: [redirect_uri] }\n",
        )
        .expect("valid config");
        let hardening = &config.limits.hardening;
        assert!(hardening.ssrf.enabled);
        assert_eq!(hardening.ssrf.internal_hosts, vec!["vuln.corp".to_owned()]);
        assert_eq!(hardening.ssrf.internal_suffixes, vec!["corp".to_owned()]);
        assert!(hardening.duplicates.enabled);
        assert!(hardening.duplicates.strict);
        assert_eq!(
            hardening.duplicates.allow_parameters,
            vec!["tag".to_owned()]
        );
        assert!(hardening.cache.enabled);
        assert_eq!(hardening.cache.static_suffixes, vec![".avif".to_owned()]);
        assert_eq!(hardening.cache.auth_cookies, vec!["session".to_owned()]);
        assert!(
            hardening
                .cache
                .exempt_prefixes
                .iter()
                .any(|prefix| prefix == "/_next/static/"),
            "default exempt_prefixes should include SPA build directories"
        );
        assert!(hardening.redirects.enabled);
        assert_eq!(
            hardening.redirects.allowed_hosts,
            vec!["app.test".to_owned()]
        );

        let custom_cache = parse_with(
            BASE,
            "limits:\n  hardening:\n    cache_deception: { exempt_prefixes: [/CDN-Assets/] }\n",
        )
        .expect("valid custom exempt_prefixes");
        assert_eq!(
            custom_cache.limits.hardening.cache.exempt_prefixes,
            vec!["/cdn-assets/".to_owned()]
        );

        let empty_cache = parse_with(
            BASE,
            "limits:\n  hardening:\n    cache_deception: { exempt_prefixes: [] }\n",
        )
        .expect("empty exempt_prefixes disables default prefix exemptions");
        assert!(
            empty_cache
                .limits
                .hardening
                .cache
                .exempt_prefixes
                .is_empty()
        );
    }

    #[test]
    fn duplicate_signing_parameters_default_and_custom() {
        let default = parse_with(
            BASE,
            "limits: { hardening: { duplicate_parameters: {} } }\n",
        )
        .expect("valid config");
        assert_eq!(
            default.limits.hardening.duplicates.signing_parameters,
            vec!["_hash".to_owned()]
        );
        let custom = parse_with(
            BASE,
            "limits: { hardening: { duplicate_parameters: { signing_parameters: [Custom_Sig] } } }\n",
        )
        .expect("valid config");
        assert_eq!(
            custom.limits.hardening.duplicates.signing_parameters,
            vec!["Custom_Sig".to_owned()]
        );
    }

    #[test]
    fn rejects_invalid_hardening_policies() {
        for (body, expected) in [
            (
                "limits: { hardening: { ssrf: { enabled: true } } }\n",
                "requires at least one",
            ),
            (
                "limits: { hardening: { redirects: { enabled: true } } }\n",
                "requires at least one allowed host",
            ),
            (
                "limits: { hardening: { cache_deception: { enabled: true, static_suffixes: ['bad suffix'] } } }\n",
                "not a valid suffix",
            ),
            (
                "limits: { hardening: { cache_deception: { exempt_prefixes: ['/'] } } }\n",
                "exempt_prefix",
            ),
            (
                "limits: { hardening: { cache_deception: { exempt_prefixes: ['/_next/../admin/'] } } }\n",
                "exempt_prefix",
            ),
            (
                "limits: { hardening: { duplicate_parameters: { signing_parameters: ['bad name'] } } }\n",
                "not a valid parameter name",
            ),
        ] {
            let error = parse_with(BASE, body).expect_err("invalid hardening policy must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn parses_graphql_introspection_policy() {
        let config = parse_with(BASE, "limits: { graphql: { block_introspection: true } }\n")
            .expect("valid config");
        assert!(config.limits.graphql.block_introspection);
    }

    #[test]
    fn rejects_invalid_jwt_policies() {
        for (body, expected) in [
            ("limits: { jwt: { enabled: true } }\n", "must not be empty"),
            (
                "limits: { jwt: { enabled: true, allowed_algorithms: ['bad algorithm'] } }\n",
                "must be 1-32",
            ),
            (
                "limits: { jwt: { enabled: true, allowed_algorithms: [''] } }\n",
                "must be 1-32",
            ),
        ] {
            let error = parse_with(BASE, body).expect_err("invalid jwt policy must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_invalid_graphql_limits() {
        for (body, expected) in [
            ("limits: { graphql: { max_depth: 0 } }\n", "max_depth"),
            ("limits: { graphql: { max_depth: 1001 } }\n", "max_depth"),
            ("limits: { graphql: { max_fields: 0 } }\n", "max_fields"),
            ("limits: { graphql: { max_fields: 10001 } }\n", "max_fields"),
            ("limits: { graphql: { paths: [query] } }\n", "must start"),
            ("limits: { graphql: { paths: [/graphql?x=1] } }\n", "query"),
        ] {
            let error = parse_with(BASE, body).expect_err("invalid graphql limit must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn form_limits_default_to_bounded_origin_facing_inspection() {
        let config = parse(BASE).expect("config");
        assert!(config.limits.form.enabled);
        assert_eq!(config.limits.form.max_parts, 64);
        assert_eq!(config.limits.form.max_headers_per_part, 16);
        assert_eq!(config.limits.form.max_part_header_bytes, 8192);
        assert_eq!(config.limits.form.max_nesting_depth, 16);
        assert!(!config.php.enabled);
        let config = parse_with(BASE, "limits: { form: { enabled: false, max_parts: 8 } }\n")
            .expect("config");
        assert!(!config.limits.form.enabled);
        assert_eq!(config.limits.form.max_parts, 8);
    }

    #[test]
    fn saml_limits_default_to_strict_bounded_inspection() {
        let config = parse(BASE).expect("config");
        assert_eq!(config.limits.saml.mode, SamlInspection::Strict);
        assert_eq!(config.limits.saml.max_decoded_bytes, 1024 * 1024);

        let config = parse_with(
            BASE,
            "limits: { saml: { mode: log, max_decoded_bytes: 2048, multi_assertion: block, unsigned: block } }\n",
        )
        .expect("config");
        assert_eq!(config.limits.saml.mode, SamlInspection::Log);
        assert_eq!(config.limits.saml.max_decoded_bytes, 2048);
        assert_eq!(config.limits.saml.multi_assertion, SamlFindingAction::Block);
        assert_eq!(config.limits.saml.unsigned, SamlFindingAction::Block);
    }

    #[test]
    fn rejects_unbounded_saml_message_limits() {
        for (body, expected) in [
            (
                "limits: { saml: { max_decoded_bytes: 0 } }\n",
                "max_decoded_bytes",
            ),
            (
                "limits: { saml: { max_decoded_bytes: 8388609 } }\n",
                "max_decoded_bytes",
            ),
            ("limits: { saml: { mode: sometimes } }\n", "unknown variant"),
        ] {
            let error = parse_with(BASE, body).expect_err("invalid saml limit must fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_unbounded_form_resource_settings() {
        for (name, max) in [
            ("max_parts", 64),
            ("max_headers_per_part", 128),
            ("max_part_header_bytes", 65536),
            ("max_field_name_bytes", 4096),
            ("max_nesting_depth", 64),
            ("max_fields", 10000),
            ("max_empty_files", 64),
            ("max_complexity", 100000),
        ] {
            for value in [0, max + 1] {
                let error = parse_with(
                    BASE,
                    &format!("limits: {{ form: {{ {name}: {value} }} }}\n"),
                )
                .expect_err("invalid");
                assert!(
                    error.to_string().contains(&format!("limits.form.{name}")),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn php_profile_requires_an_explicit_scope_and_valid_session_policy() {
        for (body, expected) in [
            ("enabled: true", "requires hosts or paths"),
            ("hosts: []", "must not be empty"),
            ("hosts: [bad/host]", "php.hosts"),
            ("paths: [relative]", "absolute path"),
            ("paths: ['/x/../php']", "normalized"),
            ("paths: ['/%70hp']", "encoding"),
            ("session_cookies: []", "session_cookies"),
            (
                "upload_progress_names: ['bad name']",
                "upload_progress_names",
            ),
            ("max_session_id_bytes: 0", "max_session_id_bytes"),
            ("max_session_id_bytes: 4097", "max_session_id_bytes"),
            ("session_id_pattern: 'unanchored'", "fully anchored"),
            ("session_id_pattern: '^[$'", "session_id_pattern"),
        ] {
            let error = parse_with(BASE, &format!("php: {{ {body} }}\n")).expect_err("invalid");
            assert!(error.to_string().contains(expected), "{error}");
        }
        let config = parse_with(BASE, "php: { enabled: true, paths: [/], session_cookies: [SID], upload_progress_names: [PROGRESS] }\n").expect("valid");
        assert!(config.php.enabled);
        assert_eq!(config.php.session_cookies, ["SID"]);
        assert_eq!(config.php.upload_progress_names, ["PROGRESS"]);
    }

    #[test]
    fn php_profile_is_enabled_by_presence() {
        let config = parse_with(BASE, "php: { paths: [/php] }\n").expect("valid config");
        assert!(config.php.enabled);

        let config =
            parse_with(BASE, "php: { enabled: false, paths: [/php] }\n").expect("valid config");
        assert!(!config.php.enabled);
    }

    #[test]
    fn console_defaults_are_enabled_and_loopback() {
        let config = parse_with(BASE, "").expect("valid config");
        assert!(config.console.enabled);
        assert_eq!(config.console.listen, "127.0.0.1:9091".parse().unwrap());
        assert_eq!(config.console.source, "127.0.0.1:9090".parse().unwrap());
        assert_eq!(config.console.instance, "local-waf");
        assert_eq!(
            config.console.storage_dir,
            std::path::PathBuf::from("/var/lib/kunato/console")
        );
        assert_eq!(config.console.max_bytes, 1024 * 1024 * 1024);
        assert_eq!(config.console.event_retention, Duration::from_secs(604_800));
        assert!(config.console.allowed_clients.is_empty());
        assert!(config.console.allowed_hosts.is_none());
        assert!(config.console.auth.is_none());
        assert!(config.console.tls.is_none());
        assert!(config.console.edr.enabled);
        assert_eq!(config.console.edr.window, Duration::from_secs(3600));
        assert_eq!(config.console.edr.baseline, Duration::from_secs(168 * 3600));
        assert!(config.console.ip_info.asn_database.is_none());
        assert!(config.console.ip_info.rdap.enabled);
        assert_eq!(config.console.ip_info.rdap.timeout, Duration::from_secs(4));
        assert_eq!(
            config.console.ip_info.rdap.cache_ttl,
            Duration::from_secs(24 * 60 * 60)
        );
        assert_eq!(config.console.ip_info.rdap.cache_entries, 256);
    }

    #[test]
    fn console_rdap_parses_and_validates_its_bounds() {
        let config = parse_with(
            BASE,
            "console: { enabled: true, ip_info: { rdap: { enabled: true, timeout: 5s, cache_ttl: 48h, cache_entries: 512 } } }
",
        )
        .expect("valid RDAP config");
        assert!(config.console.ip_info.rdap.enabled);
        assert_eq!(config.console.ip_info.rdap.timeout, Duration::from_secs(5));
        assert_eq!(
            config.console.ip_info.rdap.cache_ttl,
            Duration::from_secs(48 * 60 * 60)
        );
        assert_eq!(config.console.ip_info.rdap.cache_entries, 512);

        let disabled = parse_with(
            BASE,
            "console: { enabled: false, ip_info: { rdap: { enabled: true } } }
",
        )
        .expect("disabled console");
        assert!(!disabled.console.enabled);
        assert!(!disabled.console.ip_info.rdap.enabled);

        for (body, expected) in [
            ("enabled: true, timeout: 0s", "rdap.timeout"),
            ("enabled: true, timeout: 16s", "rdap.timeout"),
            ("enabled: true, cache_ttl: 30s", "rdap.cache_ttl"),
            ("enabled: true, cache_ttl: 745h", "rdap.cache_ttl"),
            ("enabled: true, cache_entries: 8", "rdap.cache_entries"),
            ("enabled: true, cache_entries: 2048", "rdap.cache_entries"),
        ] {
            let error = parse_with(
                BASE,
                &format!("console: {{ enabled: true, ip_info: {{ rdap: {{ {body} }} }} }}\n"),
            )
            .expect_err("invalid RDAP setting");
            assert!(error.to_string().contains(expected), "{body}: {error}");
        }
    }

    #[test]
    fn console_ip_info_accepts_an_external_asn_database() {
        let config = parse_with(
            BASE,
            "console: { enabled: true, ip_info: { asn_database: /var/lib/kunato/asn.mmdb } }
",
        )
        .expect("valid external ASN database");
        assert_eq!(
            config.console.ip_info.asn_database,
            Some(std::path::PathBuf::from("/var/lib/kunato/asn.mmdb"))
        );

        let error = parse_with(
            BASE,
            "console: { enabled: true, ip_info: { asn_database: '' } }
",
        )
        .expect_err("empty ASN database path");
        assert!(
            error.to_string().contains("console.ip_info.asn_database"),
            "{error}"
        );
    }

    #[test]
    fn console_ip_info_resolves_a_relative_database_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kunato.yaml");
        std::fs::write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
console:
  enabled: false
  ip_info:
    asn_database: asn.mmdb
",
        )
        .expect("write config");
        let config = load_settings(&path).expect("load config");
        assert_eq!(
            config.console.ip_info.asn_database,
            Some(dir.path().join("asn.mmdb"))
        );
    }

    #[test]
    fn console_edr_parses_and_validates_its_window() {
        let config = parse_with(
            BASE,
            "console: { enabled: true, edr: { enabled: true, window: 6h, baseline: 24h } }
",
        )
        .expect("valid console EDR");
        assert!(config.console.edr.enabled);
        assert_eq!(config.console.edr.window, Duration::from_secs(6 * 3600));
        assert_eq!(config.console.edr.baseline, Duration::from_secs(24 * 3600));

        let error = parse_with(
            BASE,
            "console: { enabled: true, edr: { enabled: true, window: 25h } }
",
        )
        .expect_err("oversized window");
        assert!(error.to_string().contains("console.edr.window"), "{error}");

        let disabled = parse_with(
            BASE,
            "console: { enabled: false, edr: { enabled: true } }
",
        )
        .expect("disabled console");
        assert!(!disabled.console.enabled);
        assert!(!disabled.console.edr.enabled);
    }

    #[test]
    fn console_defaults_the_source_to_the_admin_listener() {
        let config = parse_with(
            BASE,
            "admin: { listen: 127.0.0.1:9191 }
console: { enabled: true }
",
        )
        .expect("valid config");
        assert_eq!(config.console.source, "127.0.0.1:9191".parse().unwrap());
        assert!(config.console.auth.is_none());
    }

    #[test]
    fn a_disabled_admin_listener_makes_the_console_inert_with_a_warning() {
        let config = parse_with(
            BASE,
            "admin: { enabled: false }
console: { enabled: true }
",
        )
        .expect("valid config");
        assert!(config.console.enabled);
        assert!(!config.admin.enabled);
        let warning = config.console_warning().expect("warning");
        assert!(warning.contains("admin listener is disabled"), "{warning}");
    }

    #[test]
    fn a_disabled_console_has_no_warning_without_an_admin_listener() {
        let config = parse_with(
            BASE,
            "admin: { enabled: false }\nconsole: { enabled: false }\n",
        )
        .expect("valid config");
        assert!(!config.console.enabled);
        assert!(config.console_warning().is_none());
    }

    #[test]
    fn console_source_must_be_loopback_with_a_port() {
        for source in ["192.0.2.1:9090", "127.0.0.1:0"] {
            let error = parse_with(
                BASE,
                &format!("console: {{ enabled: true, source: {source} }}\n"),
            )
            .expect_err("invalid source");
            let text = error.to_string();
            assert!(text.contains("console.source"), "{source}: {error}");
        }
    }

    #[test]
    fn console_rejects_invalid_clients_and_instances() {
        let error = parse_with(
            BASE,
            "console: { enabled: true, allowed_clients: ['not-an-address'] }
",
        )
        .expect_err("invalid client");
        assert!(
            error.to_string().contains("console.allowed_clients"),
            "{error}"
        );

        let error = parse_with(
            BASE,
            "console: { enabled: true, instance: 'bad instance' }
",
        )
        .expect_err("invalid instance");
        assert!(error.to_string().contains("console.instance"), "{error}");
    }

    #[test]
    fn console_refuses_a_capacity_below_schema_initialization() {
        let error = parse_with(BASE, "console: { enabled: true, max_bytes: 262144 }\n")
            .expect_err("capacity below the schema minimum");
        assert!(error.to_string().contains("512 KiB"), "{error}");
    }

    #[test]
    fn remote_console_requires_every_access_control() {
        let base = "console:
  enabled: true
  listen: 0.0.0.0:9091
";
        let error = parse_with(BASE, base).expect_err("remote without controls");
        let text = error.to_string();
        for expected in [
            "console.tls is required",
            "console.allowed_clients must not be empty",
            "console.allowed_hosts is required",
        ] {
            assert!(text.contains(expected), "{expected}: {error}");
        }
        assert!(
            !text.contains("console.auth.enabled is required"),
            "{error}"
        );

        let error = parse_with(
            BASE,
            &format!(
                "{base}  allowed_clients: ['127.0.0.1/32']
  allowed_hosts: ['console.example.com']
  auth: {{ enabled: true, token_file: /tmp/token }}
  tls: {{ cert_file: /tmp/cert.pem }}
"
            ),
        );
        assert!(error.is_ok(), "{:?}", error.err());
    }

    #[test]
    fn console_tls_accepts_a_combined_bundle() {
        let config = parse_with(
            BASE,
            "console:
  enabled: true
  tls:
    cert_file: /etc/kunato/acme/cert.pem
",
        )
        .expect("combined bundle");
        let tls = config.console.tls.expect("tls");
        assert_eq!(
            tls.cert_file,
            std::path::PathBuf::from("/etc/kunato/acme/cert.pem")
        );
        assert!(tls.key_file.is_none());
    }

    #[test]
    fn console_auth_defaults_the_token_file_into_storage() {
        let config = parse_with(
            BASE,
            "console:
  enabled: true
  storage_dir: /var/lib/kunato/console
  auth: { enabled: true }
",
        )
        .expect("auth");
        assert_eq!(
            config.console.auth.expect("auth").token_file,
            std::path::PathBuf::from("/var/lib/kunato/console/console-token")
        );
    }

    #[test]
    fn phase7_multi_agent_defense_defaults_and_bounds() {
        let cfg = parse_with(BASE, "").expect("default config");
        assert_eq!(cfg.error_page.mode, ErrorPageMode::Branded);
        assert!(cfg.error_page.stealth_for_engaged);
        assert!(cfg.protection.ban.obfuscate_retry_after);
        assert_eq!(cfg.protection.ban.retry_after_min, Duration::from_secs(30));
        assert_eq!(cfg.protection.ban.retry_after_max, Duration::from_secs(90));
        assert_eq!(cfg.protection.ban.probe_extension, Duration::from_secs(15));
        assert!(cfg.protection.behavior.probing.enabled);
        assert_eq!(cfg.protection.behavior.probing.min_blocks, 8);
        assert_eq!(cfg.protection.behavior.probing.min_rules, 2);
        assert!(cfg.protection.behavior.under_fire.enabled);
        assert_eq!(
            cfg.protection.behavior.under_fire.window,
            Duration::from_secs(300)
        );
        assert_eq!(cfg.protection.behavior.under_fire.min_blocks, 8);
        assert_eq!(cfg.protection.behavior.under_fire.min_sources, 2);
        assert_eq!(
            cfg.protection.behavior.session.taint_ttl,
            Duration::from_secs(15 * 60)
        );
        assert_eq!(cfg.protection.behavior.session.taint_fast_ban_blocks, 3);
        assert!(cfg.protection.behavior.session.track_bearer);
        assert!(cfg.protection.behavior.session.propagate_decoy_coupling);
        assert_eq!(
            cfg.protection.behavior.session.retroactive_taint_window,
            Duration::from_secs(5 * 60)
        );
        assert!(cfg.limits.hardening.sql_concat);

        let custom = parse_with(
            BASE,
            "error_page: { mode: stealth, stealth_for_engaged: false }
protection:
  ban:
    obfuscate_retry_after: false
    retry_after_min: 10s
    retry_after_max: 45s
    probe_extension: 0s
  behavior:
    session: { taint_ttl: 0s, taint_fast_ban_blocks: 5, track_bearer: false, propagate_decoy_coupling: false, retroactive_taint_window: 0s }
    probing: { enabled: true, action: LOG, window: 60s, min_blocks: 5, min_rules: 1, ban: 90s }
    under_fire: { enabled: true, action: LOG, window: 30s, min_blocks: 6, min_sources: 3, ban: 60s }
limits:
  hardening:
    sql_concat: false
",
        )
        .expect("custom phase 7 config");
        assert_eq!(custom.error_page.mode, ErrorPageMode::Stealth);
        assert!(!custom.error_page.stealth_for_engaged);
        assert!(!custom.protection.ban.obfuscate_retry_after);
        assert_eq!(custom.protection.ban.probe_extension, Duration::ZERO);
        assert_eq!(custom.protection.behavior.session.taint_ttl, Duration::ZERO);
        assert_eq!(custom.protection.behavior.session.taint_fast_ban_blocks, 5);
        assert!(!custom.protection.behavior.session.track_bearer);
        assert!(!custom.protection.behavior.session.propagate_decoy_coupling);
        assert_eq!(
            custom.protection.behavior.session.retroactive_taint_window,
            Duration::ZERO
        );
        assert!(!custom.limits.hardening.sql_concat);
        assert_eq!(
            custom.protection.behavior.probing.action,
            BehaviorAction::Log
        );
        assert_eq!(custom.protection.behavior.under_fire.min_sources, 3);

        for invalid in [
            "error_page: { mode: unknown }\n",
            "protection: { ban: { retry_after_min: 0s } }\n",
            "protection: { ban: { retry_after_min: 60s, retry_after_max: 30s } }\n",
            "protection: { ban: { probe_extension: 11m } }\n",
            "protection: { behavior: { session: { taint_ttl: 25h } } }\n",
            "protection: { behavior: { session: { taint_fast_ban_blocks: 101 } } }\n",
            "protection: { behavior: { session: { retroactive_taint_window: 2h } } }\n",
            "protection: { behavior: { probing: { window: 5s } } }\n",
            "protection: { behavior: { probing: { min_blocks: 1 } } }\n",
            "protection: { behavior: { probing: { min_rules: 0 } } }\n",
            "protection: { behavior: { probing: { ban: 0s } } }\n",
            "protection: { behavior: { under_fire: { window: 5s } } }\n",
            "protection: { behavior: { under_fire: { min_blocks: 1 } } }\n",
            "protection: { behavior: { under_fire: { min_sources: 0 } } }\n",
            "protection: { behavior: { under_fire: { ban: 2h } } }\n",
        ] {
            assert!(parse_with(BASE, invalid).is_err(), "accepted: {invalid}");
        }
    }

    #[test]
    fn rules_file_rejects_enabled_allow_category_and_rule_level_allow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rules_path = dir.path().join("rules.yaml");
        let config_path = dir.path().join("kunato.yaml");
        std::fs::write(
            &config_path,
            format!(
                "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nrules_file: {}\ncategories: []\n",
                rules_path.display()
            ),
        )
        .expect("write config");

        // Enabled ALLOW category in rules_file must be rejected.
        std::fs::write(
            &rules_path,
            "categories:\n  - name: bypass\n    enabled: true\n    action: ALLOW\n    rules:\n      - name: all\n        match: { path: ^/ }\n",
        )
        .expect("write rules");
        let err = load(&config_path).expect_err("enabled ALLOW in rules_file must be rejected");
        assert!(err.to_string().contains("ALLOW"), "unexpected error: {err}");

        // Rule-level ALLOW in rules_file (even inside a disabled category) must be rejected.
        std::fs::write(
            &rules_path,
            "categories:\n  - name: sneaky\n    enabled: false\n    action: BLOCK\n    rules:\n      - name: allow-me\n        action: ALLOW\n        match: { path: ^/ }\n",
        )
        .expect("write rules");
        let err = load(&config_path).expect_err("rule-level ALLOW in rules_file must be rejected");
        assert!(err.to_string().contains("ALLOW"), "unexpected error: {err}");

        // Disabled ALLOW category (like shipped trusted-sources) stays accepted for compatibility.
        std::fs::write(
            &rules_path,
            "categories:\n  - name: trusted-sources\n    enabled: false\n    action: ALLOW\n    rules:\n      - name: internal\n        match: { source_ip: 127.0.0.1/32 }\n",
        )
        .expect("write rules");
        load(&config_path).expect("disabled ALLOW category in rules_file must stay accepted");
    }

    #[test]
    fn managed_rules_and_example_rules_satisfy_allow_policy_via_runtime_parser() {
        let example_text = include_str!("../../rules.example.yaml");
        let dist_text = include_str!("../../dist/rules.yaml");
        let example_spec: ConfigSpec =
            crate::yaml::from_str(example_text).expect("parse rules.example.yaml with crate::yaml");
        let dist_spec: RulesFileSpec =
            crate::yaml::from_str(dist_text).expect("parse dist/rules.yaml with crate::yaml");

        let allowlist_text = include_str!("../../.github/rules-policy-allowlist");
        let allowed_categories: BTreeSet<&str> = allowlist_text
            .lines()
            .filter_map(|line| {
                let line = line.split('#').next().unwrap_or("").trim();
                line.strip_prefix("category ").map(str::trim)
            })
            .collect();

        for (label, categories) in [
            ("rules.example.yaml", example_spec.categories.as_slice()),
            ("dist/rules.yaml", dist_spec.categories.as_slice()),
        ] {
            for category in categories {
                if category.action == Some(Action::Allow) {
                    assert!(
                        allowed_categories.contains(category.name.as_str()),
                        "{label}: category `{}` uses ALLOW without allowlist entry",
                        category.name
                    );
                    assert!(
                        !category.enabled,
                        "{label}: ALLOW category `{}` must stay disabled",
                        category.name
                    );
                }
                for rule in &category.rules {
                    assert_ne!(
                        rule.action,
                        Some(Action::Allow),
                        "{label}: rule `{}/{}` uses forbidden rule-level ALLOW",
                        category.name,
                        rule.name
                    );
                }
            }
        }

        // Compiled categories of rules.example.yaml and dist/rules.yaml must match.
        let example_names: Vec<&str> = example_spec
            .categories
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        let dist_names: Vec<&str> = dist_spec
            .categories
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            example_names, dist_names,
            "rules.example.yaml and dist/rules.yaml categories diverged"
        );
    }

    #[test]
    fn reload_rejects_missing_default_rules_file_instead_of_installing_empty_rules() {
        // Only run the missing-path assertions when DEFAULT_RULES_FILE is absent
        // in the test environment (the normal dev/CI case).
        if Path::new(DEFAULT_RULES_FILE).exists() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let default_cfg = dir.path().join("default-host.yaml");
        std::fs::write(&default_cfg, "host: example.test\n").expect("write");
        let prepared = PreparedSpec::read(&default_cfg).expect("read");
        assert!(prepared.rules_file_defaulted);
        // Initial boot with defaulted rules_file succeeds empty before first download.
        let initial = prepared.clone().compile_full().expect("initial boot");
        assert!(initial.categories.is_empty());
        // Hot reload must fail closed instead of silently replacing live rules with 0 rules.
        assert!(
            prepared.compile_for_reload().is_err(),
            "hot reload must fail closed when DEFAULT_RULES_FILE is missing"
        );

        // An explicitly written rules_file pointing at DEFAULT_RULES_FILE must
        // fail closed even on initial boot.
        let explicit_cfg = dir.path().join("explicit.yaml");
        std::fs::write(
            &explicit_cfg,
            format!("host: example.test\nrules_file: {DEFAULT_RULES_FILE}\n"),
        )
        .expect("write");
        let explicit = PreparedSpec::read(&explicit_cfg).expect("read");
        assert!(!explicit.rules_file_defaulted);
        assert!(explicit.compile_full().is_err());
    }

    #[test]
    fn content_route_does_not_exempt_segment_noise_traversal_outside_route() {
        let config = parse_with(
            BASE,
            "content_routes:\n  - path: ^/admin/posts(?:/|$)\n    methods: [POST]\n",
        )
        .expect("valid config");
        let benign: http::Uri = "/admin/posts/edit".parse().unwrap();
        assert!(config.is_content_route(&Method::POST, &benign));
        for noisy in [
            "/admin/posts/..%20/secret",
            "/admin/posts/.%2e%20/secret",
            "/admin/posts/..%09/secret",
        ] {
            let uri: http::Uri = noisy.parse().unwrap();
            assert!(
                !config.is_content_route(&Method::POST, &uri),
                "segment-noise traversal must not get content_route exemption: {noisy}"
            );
        }
    }

    #[test]
    fn allow_rule_path_must_be_anchored_at_start() {
        let err = parse_with(
            BASE,
            "categories:\n  - name: allow-health\n    action: ALLOW\n    rules:\n      - name: unanchored\n        match:\n          path: '/health'\n",
        )
        .expect_err("unanchored ALLOW path must be rejected");
        assert!(err.to_string().contains("anchor"), "{err}");

        let ok = parse_with(
            BASE,
            "categories:\n  - name: allow-health\n    action: ALLOW\n    rules:\n      - name: anchored\n        match:\n          path: '^/health(?:/|$)'\n",
        );
        assert!(ok.is_ok(), "{ok:?}");
    }
}
