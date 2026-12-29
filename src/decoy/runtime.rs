use std::fmt;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

use http::StatusCode;
use http::header::{HeaderMap, SERVER};

use super::config::{Issuance, Verification};
use super::token::{self, Invalid, Key};

/// Observed ETag validator style on real upstream responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum EtagStyle {
    #[default]
    None,
    Weak,
    Strong,
}

/// Passively observed 2xx JSON collection response envelope shape. Only
/// structural key names and short fixed status literals (`ok`/`success`) are
/// stored; upstream response values are never retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonCollectionShape {
    /// Top-level JSON array (`[...]`).
    BareArray,
    /// Top-level JSON object wrapping a collection array field, for example
    /// `{"status":"success","data":[...]}` or `{"items":[...],"total":0}`.
    Wrapped {
        status_field: Option<(String, String)>,
        collection_key: String,
        total_key: Option<String>,
    },
}

/// Passive server/runtime, structural response-header, and JSON envelope
/// metadata observed from real upstream responses prior to
/// `response_headers.remove`. Used under `camouflage.mode: origin` so
/// diagnostic lures (`phpinfo()`, `server-status`) and degraded oracle
/// responses agree with the real stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OriginFingerprint {
    pub php_version: Option<String>,
    pub apache_version: Option<String>,
    pub server_os: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub cache_control: Option<String>,
    pub pragma: Option<String>,
    pub expires: Option<String>,
    pub vary: Option<String>,
    pub has_csp: bool,
    pub has_request_id: bool,
    pub content_type_options: Option<String>,
    pub frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub feature_policy: Option<String>,
    pub api_vary: Option<String>,
    pub allow_origin_wildcard: bool,
    pub etag_style: EtagStyle,
    /// Bounded set (up to 4) of short, non-sensitive, static custom headers
    /// observed with identical values across at least two distinct 2xx origin
    /// paths.
    pub static_custom_headers: Vec<(String, String)>,
    pub json_collection: Option<JsonCollectionShape>,
    pub json_has_request_id: bool,
}

#[derive(Debug, Default)]
struct OriginObserverState {
    fingerprint: OriginFingerprint,
    custom_paths: Vec<u64>,
    custom_candidates: Vec<CustomHeaderCandidate>,
    json_observations: u8,
}

#[derive(Debug)]
struct CustomHeaderCandidate {
    name: String,
    value: String,
    first_path: u64,
    confirmed: bool,
    rejected: bool,
}

const MAX_STATIC_CUSTOM_HEADERS: usize = 4;
const MAX_CUSTOM_CANDIDATES: usize = 16;
const MAX_CUSTOM_PATHS: usize = 8;
const MAX_JSON_OBSERVATIONS: u8 = 8;
const JSON_PREFIX_SCAN_BYTES: usize = 4096;

const FP_SERVER: u16 = 1 << 0;
const FP_POWERED_BY: u16 = 1 << 1;
const FP_HTML_META: u16 = 1 << 2;
const FP_CSP: u16 = 1 << 3;
const FP_REQUEST_ID: u16 = 1 << 4;
const FP_API_SEC: u16 = 1 << 5;
const FP_CORS_WILDCARD: u16 = 1 << 6;
const FP_ETAG: u16 = 1 << 7;
const FP_CUSTOM_DONE: u16 = 1 << 8;
const FP_JSON_DONE: u16 = 1 << 9;
const FP_HAS_DATA: u16 = 1 << 10;
const FP_ALL_HEADERS: u16 = FP_SERVER
    | FP_POWERED_BY
    | FP_HTML_META
    | FP_CSP
    | FP_REQUEST_ID
    | FP_API_SEC
    | FP_CORS_WILDCARD
    | FP_ETAG
    | FP_CUSTOM_DONE;

fn sanitize_banner(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'/' | b'.' | b'-' | b'_' | b'(' | b')' | b'+' | b':' | b','
                )
        })
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_cache_control(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b',' | b'-' | b'=' | b'_'))
    {
        return None;
    }
    let mut has_non_shared_guard = false;
    for directive in trimmed.split(',') {
        let token = directive.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let (name, arg) = match token.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (token.as_str(), None),
        };
        if matches!(
            name,
            "public" | "immutable" | "s-maxage" | "stale-while-revalidate" | "stale-if-error"
        ) {
            return None;
        }
        if name == "max-age" && arg != Some("0") {
            return None;
        }
        if arg.is_none() && matches!(name, "no-store" | "no-cache" | "private") {
            has_non_shared_guard = true;
        }
    }
    if !has_non_shared_guard {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_pragma(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_expires(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b',' | b':' | b'-'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_vary(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b',' | b'-' | b'_'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_content_type_options(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    trimmed
        .eq_ignore_ascii_case("nosniff")
        .then(|| trimmed.to_owned())
}

fn sanitize_frame_options(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("DENY") || trimmed.eq_ignore_ascii_case("SAMEORIGIN") {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn sanitize_referrer_policy(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return None;
    }
    for token in trimmed.split(',') {
        let token = token.trim().to_ascii_lowercase();
        if !matches!(
            token.as_str(),
            "no-referrer"
                | "no-referrer-when-downgrade"
                | "origin"
                | "origin-when-cross-origin"
                | "same-origin"
                | "strict-origin"
                | "strict-origin-when-cross-origin"
                | "unsafe-url"
        ) {
            return None;
        }
    }
    Some(trimmed.to_owned())
}

fn sanitize_policy_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b','
                        | b';'
                        | b'='
                        | b'('
                        | b')'
                        | b'-'
                        | b'_'
                        | b'\''
                        | b'*'
                        | b'/'
                        | b':'
                        | b'.'
                )
        })
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn detect_etag_style(raw: &str) -> Option<EtagStyle> {
    let trimmed = raw.trim();
    if trimmed.starts_with("W/\"") && trimmed.ends_with('"') && trimmed.len() >= 4 {
        Some(EtagStyle::Weak)
    } else if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Some(EtagStyle::Strong)
    } else {
        None
    }
}

fn is_static_custom_header_allowed(name: &str) -> bool {
    if !(2..=32).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    if matches!(
        name,
        "server"
            | "x-powered-by"
            | "date"
            | "content-type"
            | "content-length"
            | "content-encoding"
            | "content-disposition"
            | "content-range"
            | "content-language"
            | "content-location"
            | "content-security-policy"
            | "content-security-policy-report-only"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "www-authenticate"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "cache-control"
            | "pragma"
            | "expires"
            | "age"
            | "vary"
            | "etag"
            | "last-modified"
            | "accept-ranges"
            | "location"
            | "refresh"
            | "link"
            | "allow"
            | "retry-after"
            | "strict-transport-security"
            | "x-content-type-options"
            | "x-frame-options"
            | "referrer-policy"
            | "permissions-policy"
            | "feature-policy"
            | "cross-origin-opener-policy"
            | "cross-origin-embedder-policy"
            | "cross-origin-resource-policy"
            | "timing-allow-origin"
            | "server-timing"
            | "alt-svc"
            | "via"
            | "nel"
            | "report-to"
            | "reporting-endpoints"
            | "expect-ct"
            | "traceparent"
            | "tracestate"
            | "x-robots-tag"
            | "x-xss-protection"
            | "x-dns-prefetch-control"
            | "x-download-options"
            | "x-permitted-cross-domain-policies"
            | "x-runtime"
            | "x-response-time"
            | "x-served-by"
            | "x-timer"
            | "x-cache"
            | "x-cache-hits"
            | "x-varnish"
            | "x-envoy-upstream-service-time"
            | "ratelimit-limit"
            | "ratelimit-remaining"
            | "ratelimit-reset"
    ) {
        return false;
    }
    const EXCLUDED_PREFIXES: &[&str] = &[
        "access-control-",
        "sec-",
        "cf-",
        "x-cf-",
        "x-amz-",
        "x-amzn-",
        "x-goog-",
        "x-cloud-",
        "x-ms-",
        "x-csrf",
        "x-xsrf",
        "x-nonce",
        "x-auth",
        "x-token",
        "x-session",
        "x-api-key",
        "x-secret",
        "x-signature",
        "x-forwarded-",
        "x-real-",
        "x-ratelimit",
        "x-trace",
        "x-request",
        "x-correlation",
        "x-b3-",
        "x-sentry",
        "x-datadog",
        "x-newrelic",
        "x-github-",
        "x-gitlab-",
        "x-vercel-",
        "x-netlify-",
        "x-heroku-",
        "fly-",
        "x-ops-",
        "x-diagnostic-",
        "x-api-schema",
    ];
    !EXCLUDED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn has_token_like_run(value: &str) -> bool {
    let mut run_len = 0usize;
    let mut has_digit = false;
    let mut has_alpha = false;
    let mut hex_len = 0usize;
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
            run_len += 1;
            has_digit |= b.is_ascii_digit();
            has_alpha |= b.is_ascii_alphabetic();
            if b.is_ascii_hexdigit() {
                hex_len += 1;
            } else {
                hex_len = 0;
            }
            if (run_len >= 20 && has_digit && has_alpha) || hex_len >= 24 {
                return true;
            }
        } else {
            run_len = 0;
            has_digit = false;
            has_alpha = false;
            hex_len = 0;
        }
    }
    false
}

fn sanitize_static_custom_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b))
        || trimmed.contains(['<', '>'])
        || (trimmed.contains(';') && trimmed.contains('='))
        || trimmed.contains("eyJ")
        || trimmed.contains("kdt1")
        || trimmed.contains("ksh1_")
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") || lower.starts_with("basic ") || has_token_like_run(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn path_fingerprint(path: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in path.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            media == "application/json" || media.ends_with("+json")
        })
}

struct JsonPrefixObservation {
    collection: Option<JsonCollectionShape>,
    has_request_id: bool,
}

fn is_valid_json_key(key: &str) -> bool {
    (1..=24).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_preferred_collection_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "data"
            | "items"
            | "results"
            | "records"
            | "rows"
            | "entries"
            | "list"
            | "objects"
            | "values"
            | "hits"
    )
}

fn parse_json_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        match b {
            b'"' => return Some(out),
            b'\\' => {
                if *pos >= bytes.len() {
                    return None;
                }
                let esc = bytes[*pos];
                *pos += 1;
                if out.len() < 48 {
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc as char),
                        _ => return None,
                    }
                }
            }
            0x20..=0x7e => {
                if out.len() < 48 {
                    out.push(b as char);
                }
            }
            _ => return None,
        }
    }
    None
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

/// Skip a JSON value starting at `*pos` inside a bounded prefix. Returns
/// `false` if the prefix ends before the value finishes.
fn skip_json_value(bytes: &[u8], pos: &mut usize) -> bool {
    skip_ws(bytes, pos);
    if *pos >= bytes.len() {
        return false;
    }
    match bytes[*pos] {
        b'"' => {
            *pos += 1;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                if b == b'\\' {
                    if *pos >= bytes.len() {
                        return false;
                    }
                    *pos += 1;
                } else if b == b'"' {
                    return true;
                }
            }
            false
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut in_str = false;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                if in_str {
                    if b == b'\\' {
                        if *pos >= bytes.len() {
                            return false;
                        }
                        *pos += 1;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            false
        }
        _ => {
            while *pos < bytes.len()
                && !matches!(
                    bytes[*pos],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                *pos += 1;
            }
            *pos < bytes.len()
        }
    }
}

/// Inspect only the leading bounded prefix of a 2xx JSON response to detect its
/// top-level collection envelope shape (`[...]` vs `{"status":"success","data":[...]}`).
/// Never retains arbitrary data values and never panics on truncated prefixes.
fn parse_json_envelope_prefix(body: &[u8]) -> Option<JsonPrefixObservation> {
    let slice = &body[..body.len().min(JSON_PREFIX_SCAN_BYTES)];
    let mut pos = 0;
    skip_ws(slice, &mut pos);
    if pos >= slice.len() {
        return None;
    }
    if slice[pos] == b'[' {
        return Some(JsonPrefixObservation {
            collection: Some(JsonCollectionShape::BareArray),
            has_request_id: false,
        });
    }
    if slice[pos] != b'{' {
        return None;
    }
    pos += 1;

    let mut status_field: Option<(String, String)> = None;
    let mut collection_key: Option<String> = None;
    let mut preferred_collection = false;
    let mut total_key: Option<String> = None;
    let mut has_request_id = false;
    let mut fields_seen = 0usize;

    while pos < slice.len() && fields_seen < 24 {
        skip_ws(slice, &mut pos);
        if pos >= slice.len() || slice[pos] == b'}' {
            break;
        }
        if slice[pos] == b',' {
            pos += 1;
            continue;
        }
        let Some(key) = parse_json_string(slice, &mut pos) else {
            break;
        };
        fields_seen += 1;
        skip_ws(slice, &mut pos);
        if pos >= slice.len() || slice[pos] != b':' {
            break;
        }
        pos += 1;
        skip_ws(slice, &mut pos);
        if pos >= slice.len() {
            break;
        }

        if key == "request_id" || key == "requestId" {
            has_request_id = true;
        }
        match slice[pos] {
            b'[' => {
                if is_valid_json_key(&key) {
                    let preferred = is_preferred_collection_key(&key);
                    if collection_key.is_none() || (preferred && !preferred_collection) {
                        collection_key = Some(key);
                        preferred_collection = preferred;
                    }
                }
                if !skip_json_value(slice, &mut pos) {
                    break;
                }
            }
            b'"' => {
                let is_status_key = matches!(key.as_str(), "status" | "result" | "state");
                if is_status_key && status_field.is_none() {
                    if let Some(val) = parse_json_string(slice, &mut pos) {
                        if matches!(val.as_str(), "ok" | "OK" | "success" | "SUCCESS") {
                            status_field = Some((key, val));
                        }
                    } else {
                        break;
                    }
                } else if !skip_json_value(slice, &mut pos) {
                    break;
                }
            }
            b'0'..=b'9' => {
                if total_key.is_none()
                    && matches!(
                        key.as_str(),
                        "total" | "count" | "totalCount" | "total_count"
                    )
                {
                    total_key = Some(key);
                }
                if !skip_json_value(slice, &mut pos) {
                    break;
                }
            }
            _ => {
                if !skip_json_value(slice, &mut pos) {
                    break;
                }
            }
        }
    }

    let collection = collection_key.map(|key| JsonCollectionShape::Wrapped {
        status_field,
        collection_key: key,
        total_key,
    });
    Some(JsonPrefixObservation {
        collection,
        has_request_id,
    })
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn parse_dotted_version(raw: &str) -> Option<String> {
    let token = raw
        .split(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .next()
        .unwrap_or_default()
        .trim_matches('.');
    let mut parts = token.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some()
        || major.is_empty()
        || major.len() > 2
        || minor.is_empty()
        || minor.len() > 2
        || patch.is_empty()
        || patch.len() > 3
    {
        return None;
    }
    Some(token.to_owned())
}

fn parse_php_version(header: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let idx = lower.find("php/")?;
    parse_dotted_version(&header[idx + 4..])
}

fn parse_apache_banner(header: &str) -> (Option<String>, Option<String>) {
    let lower = header.to_ascii_lowercase();
    let Some(idx) = lower.find("apache/") else {
        return (None, None);
    };
    let rest = &header[idx + 7..];
    let version = parse_dotted_version(rest);
    let os = rest.find('(').and_then(|open| {
        let after = &rest[open + 1..];
        let close = after.find(')')?;
        let candidate = after[..close].trim();
        if candidate.is_empty()
            || candidate.len() > 24
            || !candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.' | b'/'))
        {
            return None;
        }
        Some(candidate.to_owned())
    });
    (version, os)
}

#[derive(Clone, Copy)]
pub(crate) struct QuotaPolicy {
    generation: u64,
    effective: Instant,
    rate: f64,
    capacity: u32,
}

impl QuotaPolicy {
    fn new(rate: f64, capacity: u32, now: Instant) -> Self {
        Self {
            generation: 0,
            effective: now,
            rate,
            capacity,
        }
    }

    fn update(&mut self, rate: f64, capacity: u32, now: Instant) {
        self.generation = self.generation.saturating_add(1);
        self.effective = now;
        self.rate = rate;
        self.capacity = capacity;
    }
}

pub(crate) struct Bucket {
    policy: QuotaPolicy,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(crate) fn new(policy: QuotaPolicy, now: Instant) -> Self {
        Self {
            tokens: f64::from(policy.capacity),
            policy,
            last: now,
        }
    }

    fn refill(&mut self, until: Instant) {
        self.tokens = (self.tokens
            + until.saturating_duration_since(self.last).as_secs_f64() * self.policy.rate)
            .min(f64::from(self.policy.capacity));
        self.last = self.last.max(until);
    }

    pub(crate) fn take(&mut self, policy: QuotaPolicy, now: Instant) -> bool {
        if policy.generation > self.policy.generation {
            if policy.generation == self.policy.generation.saturating_add(1) {
                self.refill(policy.effective);
            }
            self.tokens = self.tokens.min(f64::from(policy.capacity));
            self.last = self.last.max(policy.effective);
            self.policy = policy;
        }
        self.refill(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

struct Global {
    issuance: Issuance,
    verification: Verification,
    issue: Bucket,
    verify: Bucket,
    source: QuotaPolicy,
    logs: [Bucket; 3],
}

pub struct Runtime {
    started: Instant,
    key: OnceLock<Key>,
    initialize: Mutex<()>,
    global: Mutex<Global>,
    origin_flags: AtomicU16,
    origin_fingerprint: Mutex<OriginObserverState>,
    oracle_salt: u64,
    oracle_seq: AtomicU64,
    #[cfg(test)]
    failures: [std::sync::atomic::AtomicBool; 2],
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecoyRuntime")
            .field("key_ready", &self.key.get().is_some())
            .finish_non_exhaustive()
    }
}

impl Runtime {
    pub fn new(issuance: Issuance, verification: Verification) -> Self {
        let now = Instant::now();
        let policy = |rate, capacity| QuotaPolicy::new(rate, capacity, now);
        let salt_seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64 ^ (d.as_nanos() >> 64) as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        Self {
            #[cfg(test)]
            failures: Default::default(),
            started: now,
            key: OnceLock::new(),
            initialize: Mutex::new(()),
            origin_flags: AtomicU16::new(0),
            origin_fingerprint: Mutex::new(OriginObserverState::default()),
            oracle_salt: splitmix64(salt_seed),
            oracle_seq: AtomicU64::new(1),
            global: Mutex::new(Global {
                issuance,
                verification,
                issue: Bucket::new(
                    policy(f64::from(issuance.per_minute) / 60.0, issuance.burst),
                    now,
                ),
                verify: Bucket::new(
                    policy(f64::from(verification.per_second), verification.burst),
                    now,
                ),
                source: policy(
                    f64::from(issuance.per_source_per_minute) / 60.0,
                    issuance.per_source_burst,
                ),
                logs: [
                    Bucket::new(policy(1.0, 10), now),
                    Bucket::new(policy(1.0, 10), now),
                    Bucket::new(policy(1.0 / 60.0, 1), now),
                ],
            }),
        }
    }

    pub fn ensure_key(&self) -> Result<(), &'static str> {
        let _guard = self
            .initialize
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.key.get().is_none() {
            #[cfg(test)]
            if self.failures[0].load(std::sync::atomic::Ordering::Relaxed) {
                return Err("injected key entropy failure");
            }
            let key = Key::generate()?;
            let _ = self.key.set(key);
        }
        Ok(())
    }

    pub(super) fn key(&self) -> Option<&Key> {
        self.key.get()
    }
    pub fn elapsed(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Return a strictly unique, non-repeating 64-bit nonce for each degraded
    /// oracle response so consecutive blocks on the same route never emit
    /// identical `X-Request-Id` headers.
    pub(super) fn next_oracle_nonce(&self) -> u64 {
        let seq = self.oracle_seq.fetch_add(1, Ordering::Relaxed);
        splitmix64(
            self.oracle_salt
                .wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        )
    }

    #[cfg(test)]
    pub(super) fn mint(
        &self,
        prefix: &str,
        site: [u8; 16],
        ttl: u64,
    ) -> Result<String, &'static str> {
        #[cfg(test)]
        if self.failures[1].load(std::sync::atomic::Ordering::Relaxed) {
            return Err("injected nonce entropy failure");
        }
        self.key()
            .ok_or("signing key unavailable")?
            .mint(prefix, site, self.elapsed(), ttl)
    }

    pub(super) fn mint_stable(
        &self,
        prefix: &str,
        site: [u8; 16],
        ttl: u64,
    ) -> Result<String, &'static str> {
        #[cfg(test)]
        if self.failures[1].load(std::sync::atomic::Ordering::Relaxed) {
            return Err("injected token failure");
        }
        self.key()
            .ok_or("signing key unavailable")?
            .mint_stable(prefix, site, self.elapsed(), ttl)
    }

    pub(super) fn mint_phantom_stable(
        &self,
        prefix: &str,
        site: [u8; 16],
        ttl: u64,
    ) -> Result<String, &'static str> {
        #[cfg(test)]
        if self.failures[1].load(std::sync::atomic::Ordering::Relaxed) {
            return Err("injected token failure");
        }
        self.key()
            .ok_or("signing key unavailable")?
            .mint_stable_purpose(
                prefix,
                site,
                self.elapsed(),
                ttl,
                token::TokenPurpose::Phantom,
            )
    }

    pub(super) fn mint_jwt_stable(
        &self,
        site: [u8; 16],
        ttl: u64,
        issuer: &str,
    ) -> Result<String, &'static str> {
        self.key()
            .ok_or("signing key unavailable")?
            .mint_jwt_stable(site, token::unix_now(), ttl, issuer)
    }

    pub(super) fn verify_jwt(&self, raw: &[u8], site: [u8; 16]) -> Result<u64, Invalid> {
        self.key()
            .ok_or(Invalid::Syntax)?
            .verify_jwt(raw, site, token::unix_now())
    }

    #[cfg(test)]
    pub(super) fn fail_entropy(&self, key: bool) {
        self.failures[if key { 0 } else { 1 }].store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn install(&self, issuance: Issuance, verification: Verification) {
        let now = Instant::now();
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        if global.issuance != issuance {
            let mut policy = global.issue.policy;
            policy.update(f64::from(issuance.per_minute) / 60.0, issuance.burst, now);
            global.issue.refill(now);
            global.issue.tokens = global.issue.tokens.min(f64::from(policy.capacity));
            global.issue.policy = policy;
            global.source.update(
                f64::from(issuance.per_source_per_minute) / 60.0,
                issuance.per_source_burst,
                now,
            );
            global.issuance = issuance;
        }
        if global.verification != verification {
            let mut policy = global.verify.policy;
            policy.update(f64::from(verification.per_second), verification.burst, now);
            global.verify.refill(now);
            global.verify.tokens = global.verify.tokens.min(f64::from(policy.capacity));
            global.verify.policy = policy;
            global.verification = verification;
        }
    }

    pub(crate) fn issue_quota(&self) -> Option<QuotaPolicy> {
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        let policy = global.issue.policy;
        global
            .issue
            .take(policy, Instant::now())
            .then_some(global.source)
    }

    pub(crate) fn verification_quota(&self) -> bool {
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        let policy = global.verify.policy;
        global.verify.take(policy, Instant::now())
    }

    pub(crate) fn log_quota(&self, kind: usize) -> bool {
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = &mut global.logs[kind];
        bucket.take(bucket.policy, Instant::now())
    }

    /// Passively record non-sensitive structural headers from real upstream
    /// responses before `response_headers.remove` strips banners. Uses an
    /// atomic bitmask fast path so steady-state proxying takes zero locks once
    /// observed.
    #[cfg(test)]
    pub(crate) fn observe_origin_headers(&self, headers: &HeaderMap) {
        self.observe_origin_response_headers(StatusCode::OK, "/", headers);
    }

    pub(crate) fn observe_origin_response_headers(
        &self,
        status: StatusCode,
        path: &str,
        headers: &HeaderMap,
    ) {
        let flags = self.origin_flags.load(Ordering::Relaxed);
        if flags & FP_ALL_HEADERS == FP_ALL_HEADERS {
            return;
        }
        let mut new_php = None;
        let mut new_powered_by = None;
        if flags & FP_POWERED_BY == 0
            && let Some(raw) = headers.get("x-powered-by").and_then(|v| v.to_str().ok())
        {
            new_php = parse_php_version(raw);
            new_powered_by = sanitize_banner(raw, 96);
        }
        let mut new_apache = None;
        let mut new_os = None;
        let mut new_server = None;
        if flags & FP_SERVER == 0
            && let Some(raw) = headers.get(SERVER).and_then(|v| v.to_str().ok())
        {
            let (ver, os) = parse_apache_banner(raw);
            new_apache = ver;
            new_os = os;
            new_server = sanitize_banner(raw, 96);
        }
        let is_html = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/html"));
        let is_json = is_json_content_type(headers);
        let mut new_cache_control = None;
        let mut new_pragma = None;
        let mut new_expires = None;
        let mut new_vary = None;
        if flags & FP_HTML_META == 0 && is_html {
            new_cache_control = headers
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_cache_control);
            new_pragma = headers
                .get(http::header::PRAGMA)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_pragma);
            new_expires = headers
                .get(http::header::EXPIRES)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_expires);
            new_vary = headers
                .get(http::header::VARY)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_vary);
        }
        let saw_csp =
            flags & FP_CSP == 0 && headers.contains_key(http::header::CONTENT_SECURITY_POLICY);
        let saw_request_id = flags & FP_REQUEST_ID == 0 && headers.contains_key("x-request-id");

        let mut new_cto = None;
        let mut new_frame = None;
        let mut new_referrer = None;
        let mut new_permissions = None;
        let mut new_feature = None;
        let mut new_api_vary = None;
        if status.is_success() && flags & FP_API_SEC == 0 && (is_json || is_html) {
            new_cto = headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_content_type_options);
            new_frame = headers
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_frame_options);
            new_referrer = headers
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_referrer_policy);
            new_permissions = headers
                .get("permissions-policy")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_policy_header);
            new_feature = headers
                .get("feature-policy")
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_policy_header);
            if is_json {
                new_api_vary = headers
                    .get(http::header::VARY)
                    .and_then(|v| v.to_str().ok())
                    .and_then(sanitize_vary);
            }
        }
        let saw_cors_wildcard = status.is_success()
            && flags & FP_CORS_WILDCARD == 0
            && (is_json || is_html)
            && headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "*")
            && !headers.contains_key("access-control-allow-credentials");
        let new_etag_style = if status.is_success() && flags & FP_ETAG == 0 && is_json {
            headers
                .get(http::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .and_then(detect_etag_style)
        } else {
            None
        };
        let has_custom_candidates = status.is_success()
            && flags & FP_CUSTOM_DONE == 0
            && (is_json || is_html)
            && headers
                .keys()
                .any(|name| is_static_custom_header_allowed(name.as_str()));

        let has_html_meta = new_cache_control.is_some()
            || new_pragma.is_some()
            || new_expires.is_some()
            || new_vary.is_some();
        let has_api_sec = new_cto.is_some()
            || new_frame.is_some()
            || new_referrer.is_some()
            || new_permissions.is_some()
            || new_feature.is_some()
            || new_api_vary.is_some();
        if new_php.is_none()
            && new_powered_by.is_none()
            && new_apache.is_none()
            && new_os.is_none()
            && new_server.is_none()
            && !has_html_meta
            && !saw_csp
            && !saw_request_id
            && !has_api_sec
            && !saw_cors_wildcard
            && new_etag_style.is_none()
            && !has_custom_candidates
        {
            return;
        }
        let mut state = self
            .origin_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let fp = &mut state.fingerprint;
        let mut updated_flags = flags;
        if new_php.is_some() || new_powered_by.is_some() {
            if let Some(php) = new_php
                && fp.php_version.is_none()
            {
                fp.php_version = Some(php);
            }
            if let Some(powered_by) = new_powered_by
                && fp.powered_by.is_none()
            {
                fp.powered_by = Some(powered_by);
            }
            updated_flags |= FP_POWERED_BY | FP_HAS_DATA;
        }
        if new_apache.is_some() || new_server.is_some() {
            if let Some(apache) = new_apache
                && fp.apache_version.is_none()
            {
                fp.apache_version = Some(apache);
            }
            if let Some(os) = new_os
                && fp.server_os.is_none()
            {
                fp.server_os = Some(os);
            }
            if let Some(server) = new_server
                && fp.server.is_none()
            {
                fp.server = Some(server);
            }
            updated_flags |= FP_SERVER | FP_HAS_DATA;
        }
        if has_html_meta {
            if let Some(cc) = new_cache_control
                && fp.cache_control.is_none()
            {
                fp.cache_control = Some(cc);
            }
            if let Some(pragma) = new_pragma
                && fp.pragma.is_none()
            {
                fp.pragma = Some(pragma);
            }
            if let Some(expires) = new_expires
                && fp.expires.is_none()
            {
                fp.expires = Some(expires);
            }
            if let Some(vary) = new_vary
                && fp.vary.is_none()
            {
                fp.vary = Some(vary);
            }
            updated_flags |= FP_HTML_META | FP_HAS_DATA;
        }
        if saw_csp {
            fp.has_csp = true;
            updated_flags |= FP_CSP | FP_HAS_DATA;
        }
        if saw_request_id {
            fp.has_request_id = true;
            updated_flags |= FP_REQUEST_ID | FP_HAS_DATA;
        }
        if has_api_sec {
            if let Some(cto) = new_cto
                && fp.content_type_options.is_none()
            {
                fp.content_type_options = Some(cto);
            }
            if let Some(frame) = new_frame
                && fp.frame_options.is_none()
            {
                fp.frame_options = Some(frame);
            }
            if let Some(referrer) = new_referrer
                && fp.referrer_policy.is_none()
            {
                fp.referrer_policy = Some(referrer);
            }
            if let Some(perms) = new_permissions
                && fp.permissions_policy.is_none()
            {
                fp.permissions_policy = Some(perms);
            }
            if let Some(feat) = new_feature
                && fp.feature_policy.is_none()
            {
                fp.feature_policy = Some(feat);
            }
            if let Some(api_vary) = new_api_vary
                && fp.api_vary.is_none()
            {
                fp.api_vary = Some(api_vary);
            }
            if fp.api_vary.is_some() || is_json {
                updated_flags |= FP_API_SEC;
            }
            updated_flags |= FP_HAS_DATA;
        }
        if saw_cors_wildcard {
            fp.allow_origin_wildcard = true;
            updated_flags |= FP_CORS_WILDCARD | FP_HAS_DATA;
        }
        if let Some(style) = new_etag_style {
            fp.etag_style = style;
            updated_flags |= FP_ETAG | FP_HAS_DATA;
        }
        if has_custom_candidates {
            let OriginObserverState {
                fingerprint,
                custom_paths,
                custom_candidates,
                ..
            } = &mut *state;
            let p_hash = path_fingerprint(path);
            if !custom_paths.contains(&p_hash) {
                custom_paths.push(p_hash);
            }
            for (name, raw_value) in headers {
                let name_str = name.as_str();
                if !is_static_custom_header_allowed(name_str) {
                    continue;
                }
                let Some(val) = raw_value
                    .to_str()
                    .ok()
                    .and_then(sanitize_static_custom_value)
                else {
                    if let Some(existing) =
                        custom_candidates.iter_mut().find(|c| c.name == name_str)
                    {
                        existing.rejected = true;
                    }
                    continue;
                };
                if let Some(existing) = custom_candidates.iter_mut().find(|c| c.name == name_str) {
                    if existing.rejected {
                        continue;
                    }
                    if existing.value != val {
                        existing.rejected = true;
                        existing.confirmed = false;
                        fingerprint
                            .static_custom_headers
                            .retain(|(n, _)| n != name_str);
                    } else if !existing.confirmed
                        && existing.first_path != p_hash
                        && fingerprint.static_custom_headers.len() < MAX_STATIC_CUSTOM_HEADERS
                    {
                        existing.confirmed = true;
                        fingerprint
                            .static_custom_headers
                            .push((existing.name.clone(), existing.value.clone()));
                        updated_flags |= FP_HAS_DATA;
                    }
                } else if custom_candidates.len() < MAX_CUSTOM_CANDIDATES {
                    custom_candidates.push(CustomHeaderCandidate {
                        name: name_str.to_owned(),
                        value: val,
                        first_path: p_hash,
                        confirmed: false,
                        rejected: false,
                    });
                }
            }
            if custom_paths.len() >= MAX_CUSTOM_PATHS
                || fingerprint.static_custom_headers.len() >= MAX_STATIC_CUSTOM_HEADERS
            {
                updated_flags |= FP_CUSTOM_DONE;
            }
        }
        self.origin_flags.store(updated_flags, Ordering::Relaxed);
    }

    /// Passively observe the top-level JSON envelope structure of a 2xx
    /// upstream JSON response (bounded prefix scan, zero data retention).
    pub(crate) fn observe_origin_json_body(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
        body: &[u8],
    ) {
        if !status.is_success() || body.is_empty() {
            return;
        }
        let flags = self.origin_flags.load(Ordering::Relaxed);
        if flags & FP_JSON_DONE != 0 || !is_json_content_type(headers) {
            return;
        }
        let Some(obs) = parse_json_envelope_prefix(body) else {
            return;
        };
        let mut state = self
            .origin_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.json_observations = state.json_observations.saturating_add(1);
        let mut updated_flags = flags;
        if obs.has_request_id {
            state.fingerprint.json_has_request_id = true;
            updated_flags |= FP_HAS_DATA;
        }
        if let Some(shape) = obs.collection {
            let should_replace = matches!(
                (&state.fingerprint.json_collection, &shape),
                (None, _)
                    | (
                        Some(JsonCollectionShape::Wrapped {
                            status_field: None,
                            ..
                        }),
                        JsonCollectionShape::Wrapped {
                            status_field: Some(_),
                            ..
                        },
                    )
            );
            if should_replace {
                state.fingerprint.json_collection = Some(shape);
                updated_flags |= FP_HAS_DATA;
            }
        }
        if state.json_observations >= MAX_JSON_OBSERVATIONS
            || (state.fingerprint.json_collection.is_some() && state.json_observations >= 4)
        {
            updated_flags |= FP_JSON_DONE;
        }
        self.origin_flags.store(updated_flags, Ordering::Relaxed);
    }

    pub(crate) fn origin_fingerprint(&self) -> Option<OriginFingerprint> {
        if self.origin_flags.load(Ordering::Relaxed) & FP_HAS_DATA == 0 {
            return None;
        }
        Some(
            self.origin_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .fingerprint
                .clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn quota_reload_does_not_create_bursts_or_retroactive_credit() {
        let now = Instant::now();
        let mut policy = QuotaPolicy::new(1.0, 2, now);
        let mut bucket = Bucket::new(policy, now);
        assert!(bucket.take(policy, now));
        assert!(bucket.take(policy, now));
        assert!(!bucket.take(policy, now));
        policy.update(100.0, 10, now);
        assert!(!bucket.take(policy, now));
        policy.update(100.0, 1, now + Duration::from_secs(1));
        policy.update(100.0, 10, now + Duration::from_secs(2));
        assert!(!bucket.take(policy, now + Duration::from_secs(2)));
        assert!(bucket.take(policy, now + Duration::from_secs(3)));
    }

    #[test]
    fn runtime_keeps_key_and_spent_global_capacity_on_policy_changes() {
        let runtime = Runtime::new(
            Issuance {
                burst: 10,
                ..Issuance::default()
            },
            Verification::default(),
        );
        runtime.ensure_key().unwrap();
        let key = runtime.key().unwrap() as *const Key;
        for _ in 0..10 {
            assert!(runtime.issue_quota().is_some());
        }
        assert!(runtime.issue_quota().is_none());
        runtime.install(
            Issuance {
                burst: 20,
                ..Issuance::default()
            },
            Verification::default(),
        );
        assert!(runtime.issue_quota().is_none());
        runtime.ensure_key().unwrap();
        assert_eq!(runtime.key().unwrap() as *const Key, key);
    }

    #[test]
    fn origin_fingerprint_parses_apache_and_php_banners_safely() {
        let runtime = Runtime::new(Issuance::default(), Verification::default());
        assert!(runtime.origin_fingerprint().is_none());

        let mut headers = HeaderMap::new();
        headers.insert(SERVER, "Apache/2.4.68 (Debian)".parse().unwrap());
        headers.insert("x-powered-by", "PHP/8.4.14".parse().unwrap());
        runtime.observe_origin_headers(&headers);

        let fp = runtime.origin_fingerprint().expect("fingerprint");
        assert_eq!(fp.apache_version.as_deref(), Some("2.4.68"));
        assert_eq!(fp.server_os.as_deref(), Some("Debian"));
        assert_eq!(fp.php_version.as_deref(), Some("8.4.14"));

        // Invalid or injected values are ignored.
        let runtime2 = Runtime::new(Issuance::default(), Verification::default());
        let mut bad = HeaderMap::new();
        bad.insert(SERVER, "Apache/2.4.68 (<script>)".parse().unwrap());
        bad.insert("x-powered-by", "PHP/notaversion".parse().unwrap());
        runtime2.observe_origin_headers(&bad);
        let fp2 = runtime2.origin_fingerprint().expect("apache only");
        assert_eq!(fp2.apache_version.as_deref(), Some("2.4.68"));
        assert!(fp2.server_os.is_none());
        assert!(fp2.server.is_none());
        assert!(fp2.php_version.is_none());
    }

    #[test]
    fn origin_fingerprint_captures_html_headers_and_rejects_unsafe_values() {
        let runtime = Runtime::new(Issuance::default(), Verification::default());

        // Non-HTML static asset caching headers must not pollute HTML cache metadata.
        let mut asset = HeaderMap::new();
        asset.insert(http::header::CONTENT_TYPE, "image/png".parse().unwrap());
        asset.insert(
            http::header::CACHE_CONTROL,
            "private, max-age=3600".parse().unwrap(),
        );
        runtime.observe_origin_headers(&asset);
        assert!(runtime.origin_fingerprint().is_none());

        // Public caching directives are rejected so degraded responses never become publicly cacheable.
        let mut public_html = HeaderMap::new();
        public_html.insert(
            http::header::CONTENT_TYPE,
            "text/html; charset=utf-8".parse().unwrap(),
        );
        public_html.insert(
            http::header::CACHE_CONTROL,
            "public, max-age=300".parse().unwrap(),
        );
        runtime.observe_origin_headers(&public_html);
        assert!(runtime.origin_fingerprint().is_none());

        // Realistic HTML response without CSP or X-Request-Id.
        let mut html = HeaderMap::new();
        html.insert(SERVER, "Apache/2.4.68 (Debian)".parse().unwrap());
        html.insert("x-powered-by", "PHP/8.5.11".parse().unwrap());
        html.insert(
            http::header::CONTENT_TYPE,
            "text/html; charset=utf-8".parse().unwrap(),
        );
        html.insert(
            http::header::CACHE_CONTROL,
            "no-cache, must-revalidate".parse().unwrap(),
        );
        html.insert(http::header::PRAGMA, "no-cache".parse().unwrap());
        html.insert(
            http::header::EXPIRES,
            "Tue, 23 Jun 2009 12:00:00 GMT".parse().unwrap(),
        );
        html.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());
        runtime.observe_origin_headers(&html);

        let fp = runtime.origin_fingerprint().expect("html fingerprint");
        assert_eq!(fp.server.as_deref(), Some("Apache/2.4.68 (Debian)"));
        assert_eq!(fp.powered_by.as_deref(), Some("PHP/8.5.11"));
        assert_eq!(
            fp.cache_control.as_deref(),
            Some("no-cache, must-revalidate")
        );
        assert_eq!(fp.pragma.as_deref(), Some("no-cache"));
        assert_eq!(fp.expires.as_deref(), Some("Tue, 23 Jun 2009 12:00:00 GMT"));
        assert_eq!(fp.vary.as_deref(), Some("Accept-Encoding"));
        assert!(!fp.has_csp);
        assert!(!fp.has_request_id);

        // Later origin response emitting CSP + X-Request-Id updates those flags cleanly.
        let mut with_csp = HeaderMap::new();
        with_csp.insert(
            http::header::CONTENT_SECURITY_POLICY,
            "default-src 'self'".parse().unwrap(),
        );
        with_csp.insert("x-request-id", "orig-123".parse().unwrap());
        runtime.observe_origin_headers(&with_csp);
        let fp_after = runtime.origin_fingerprint().expect("updated fingerprint");
        assert!(fp_after.has_csp);
        assert!(fp_after.has_request_id);
    }

    #[test]
    fn shared_cacheable_cache_control_headers_are_rejected() {
        for shared in [
            "max-age=0, s-maxage=3600",
            "must-revalidate, s-maxage=86400",
            "no-cache, s-maxage=60",
            "no-cache, s-maxage = 60",
            "no-cache=\"Set-Cookie\", max-age=0",
            "private=\"Set-Cookie\", max-age=0",
            "private, max-age=60",
            "private, public",
            "max-age=0",
            "must-revalidate",
            "private, stale-while-revalidate=60",
            "private, immutable",
        ] {
            assert_eq!(
                sanitize_cache_control(shared),
                None,
                "shared-cacheable Cache-Control must be rejected: {shared}"
            );
        }
        for safe in [
            "no-store",
            "private, no-cache",
            "no-cache, must-revalidate",
            "private, max-age=0, must-revalidate",
        ] {
            assert!(
                sanitize_cache_control(safe).is_some(),
                "safe Cache-Control must stay accepted: {safe}"
            );
        }
    }

    #[test]
    fn origin_fingerprint_learns_api_headers_static_custom_headers_and_rejects_secrets() {
        let runtime = Runtime::new(Issuance::default(), Verification::default());

        let mut resp1 = HeaderMap::new();
        resp1.insert(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        resp1.insert("access-control-allow-origin", "*".parse().unwrap());
        resp1.insert("x-content-type-options", "nosniff".parse().unwrap());
        resp1.insert("x-frame-options", "SAMEORIGIN".parse().unwrap());
        resp1.insert("feature-policy", "payment 'self'".parse().unwrap());
        resp1.insert(http::header::VARY, "Accept-Encoding".parse().unwrap());
        resp1.insert(http::header::ETAG, "W/\"14-abcdef\"".parse().unwrap());
        resp1.insert("x-recruiting", "/#/jobs".parse().unwrap());
        resp1.insert("x-build-nonce", "build-1".parse().unwrap());
        resp1.insert("x-csrf-token", "static-looking".parse().unwrap());
        resp1.insert(
            "x-custom-jwt",
            "eyJhbGciOiJSUzI1NiJ9.aaa.bbb".parse().unwrap(),
        );
        resp1.insert("x-custom-rand", "a1b2c3d4e5f6g7h8i9j0k1l2".parse().unwrap());
        runtime.observe_origin_response_headers(
            StatusCode::OK,
            "/rest/admin/application-version",
            &resp1,
        );

        // Single path must NOT yet promote custom static headers.
        let fp1 = runtime.origin_fingerprint().expect("api fingerprint");
        assert!(fp1.allow_origin_wildcard);
        assert_eq!(fp1.etag_style, EtagStyle::Weak);
        assert_eq!(fp1.content_type_options.as_deref(), Some("nosniff"));
        assert_eq!(fp1.frame_options.as_deref(), Some("SAMEORIGIN"));
        assert_eq!(fp1.feature_policy.as_deref(), Some("payment 'self'"));
        assert_eq!(fp1.api_vary.as_deref(), Some("Accept-Encoding"));
        assert!(fp1.static_custom_headers.is_empty());

        // Second distinct 2xx path confirms identical x-recruiting and rejects changing x-build-nonce.
        let mut resp2 = resp1.clone();
        resp2.insert("x-build-nonce", "build-2".parse().unwrap());
        runtime.observe_origin_response_headers(StatusCode::OK, "/rest/products/search", &resp2);

        let fp2 = runtime.origin_fingerprint().expect("confirmed fingerprint");
        assert_eq!(
            fp2.static_custom_headers,
            vec![("x-recruiting".to_owned(), "/#/jobs".to_owned())]
        );
        assert!(!fp2.has_request_id);

        // Credentialed wildcard CORS must never be learned.
        let rt_cred = Runtime::new(Issuance::default(), Verification::default());
        let mut cred = HeaderMap::new();
        cred.insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        cred.insert("access-control-allow-origin", "*".parse().unwrap());
        cred.insert("access-control-allow-credentials", "true".parse().unwrap());
        rt_cred.observe_origin_response_headers(StatusCode::OK, "/api/me", &cred);
        assert!(rt_cred.origin_fingerprint().is_none());
    }

    #[test]
    fn origin_fingerprint_parses_json_collection_envelopes_from_bounded_prefix() {
        let runtime = Runtime::new(Issuance::default(), Verification::default());
        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );

        // Non-collection object first does not prevent learning the real collection shape next.
        runtime.observe_origin_json_body(StatusCode::OK, &json_hdrs, br#"{"version":"17.0.0"}"#);
        assert!(runtime.origin_fingerprint().is_none());

        // Large truncated 2xx JSON collection (Juice Shop envelope).
        let mut large = br#"{"status":"success","data":[{"id":1,"name":"Apple Juice"}"#.to_vec();
        large.extend(std::iter::repeat_n(b' ', 6000));
        runtime.observe_origin_json_body(StatusCode::OK, &json_hdrs, &large);
        let fp = runtime.origin_fingerprint().expect("json envelope");
        assert_eq!(
            fp.json_collection,
            Some(JsonCollectionShape::Wrapped {
                status_field: Some(("status".to_owned(), "success".to_owned())),
                collection_key: "data".to_owned(),
                total_key: None,
            })
        );
        assert!(!fp.json_has_request_id);

        // Paginated shape with total and request_id.
        let rt_pag = Runtime::new(Issuance::default(), Verification::default());
        rt_pag.observe_origin_json_body(
            StatusCode::OK,
            &json_hdrs,
            br#"{"items":[{"id":1}],"total":42,"request_id":"req_abc"}"#,
        );
        let fp_pag = rt_pag.origin_fingerprint().expect("paginated envelope");
        assert_eq!(
            fp_pag.json_collection,
            Some(JsonCollectionShape::Wrapped {
                status_field: None,
                collection_key: "items".to_owned(),
                total_key: Some("total".to_owned()),
            })
        );
        assert!(fp_pag.json_has_request_id);

        // Bare top-level JSON array.
        let rt_arr = Runtime::new(Issuance::default(), Verification::default());
        rt_arr.observe_origin_json_body(StatusCode::OK, &json_hdrs, br#"  [{"id":1}]"#);
        let fp_arr = rt_arr.origin_fingerprint().expect("array envelope");
        assert_eq!(fp_arr.json_collection, Some(JsonCollectionShape::BareArray));
        assert!(!fp_arr.json_has_request_id);
    }
}
